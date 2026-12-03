"""Bounded scan orchestration and evidence parsing."""
import json
import re
import socket
import ssl
import time
import ipaddress
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

from .email_posture import collect_email_posture, is_registrable_root_domain, normalize_dkim_selectors
from .scope import in_scope, normalize_scope, url_in_scope, resolve_public
from .storage import timestamp
from .tooling import run_tool

COMMON_SERVICES = {21:"FTP",22:"SSH",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",143:"IMAP",443:"HTTPS",445:"SMB",465:"SMTPS",587:"SMTP submission",993:"IMAPS",995:"POP3S",1433:"MSSQL",3306:"MySQL",3389:"RDP",5432:"PostgreSQL",5900:"VNC",8080:"HTTP alternate",8443:"HTTPS alternate"}


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.scripts = [], []
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("href"): self.links.append(attrs["href"])
        if tag == "script" and attrs.get("src"): self.scripts.append(attrs["src"])


def _json_lines(output: str) -> list[dict]:
    rows=[]
    for line in output.splitlines():
        try:
            item=json.loads(line)
            if isinstance(item,dict): rows.append(item)
        except json.JSONDecodeError:
            continue
    return rows


def _annotate_module_coverage(modules: dict) -> None:
    for details in modules.values():
        status = details.get("status", "unknown")
        details.setdefault("execution_status", status)
        details.setdefault("reason_code", details.get("reason_code") or status)
        count = next((details[key] for key in ("port_evidence_count", "records", "pages", "candidates", "candidate_count", "open_ports") if isinstance(details.get(key), int)), None)
        details.setdefault("evidence_availability", "observed" if count and count > 0 else
            "response_observed_no_matching_records" if status in {"absent", "empty"} else
            "no_per_item_evidence" if status in {"completed", "incomplete"} else "not_collected")
        details.setdefault("evaluated_items", details.get("scanned_hosts", details.get("evaluated_addresses", details.get("records", details.get("candidate_count", 0)))))
        details.setdefault("discovered_items", details.get("candidate_count", details.get("candidates", details.get("records", 0))))
        details.setdefault("not_evaluated_items", details.get("unevaluated_addresses", 0))
        details.setdefault("coverage_limitations", details.get("detail") or details.get("error") or "")


def build_scan_plan(scopes: list[dict], discoveries: dict[str, dict], exclusions: list[dict] | None = None,
                    program_exclusions: list[dict] | None = None, unverified_candidates: list[str] | None = None) -> dict:
    """Filter passive candidates against only the explicitly selected scopes."""
    discovered: dict[str, set[str]] = {}
    for domain, data in discoveries.items():
        for host in data.get("hosts", []):
            try:
                normalized = normalize_scope(host, "hostname")["value"]
            except ValueError:
                continue
            discovered.setdefault(normalized, set()).add(domain)
    exclusions = exclusions or []
    excluded_host = lambda host: any(in_scope(host, item) for item in exclusions)
    program_exclusions = program_exclusions or []
    program_excluded_host = lambda host: any(in_scope(host, item) for item in program_exclusions)
    scope_hosts = {}
    authorized_candidates = set()
    explicit_hosts = set()
    for scope in scopes:
        kind, value = scope["type"], scope["value"]
        if kind == "wildcard":
            allowed = {host for host in discovered if in_scope(host, scope) and not excluded_host(host) and not program_excluded_host(host)}
            authorized_candidates.update(allowed)
        else:
            host = urlparse(value).hostname if kind == "url" else value
            allowed = set() if excluded_host(host) or program_excluded_host(host) else {host}
            if allowed: explicit_hosts.add(host)
            if host in discovered:
                authorized_candidates.add(host)
        scope_hosts[scope.get("id", value)] = sorted(allowed)
    discovered_hosts = set(discovered)
    authorized_hosts = explicit_hosts | authorized_candidates
    explicitly_excluded = {host for host in discovered_hosts if excluded_host(host)}
    program_excluded = {host for host in discovered_hosts if program_excluded_host(host)}
    outside_scope = discovered_hosts - authorized_candidates - explicitly_excluded - program_excluded
    unverified = set()
    for candidate in unverified_candidates or []:
        try:
            normalized = normalize_scope(candidate, "hostname")["value"]
        except ValueError:
            continue
        if normalized in discovered_hosts and normalized not in authorized_candidates | explicitly_excluded | program_excluded:
            unverified.add(normalized)
    outside_scope -= unverified
    excluded = outside_scope | explicitly_excluded | program_excluded | unverified
    candidate_states = {host: ("PROGRAM_EXCLUDED" if host in program_excluded else
        "EXPLICITLY_EXCLUDED" if host in explicitly_excluded else
        "AUTHORIZED" if host in authorized_candidates else
        "UNVERIFIED_CANDIDATE" if host in unverified else "OUTSIDE_SELECTED_SCOPE")
        for host in discovered_hosts}
    root_hosts = {scope["value"] for scope in scopes if scope["type"] == "root_domain"}
    crawl_starts = len(root_hosts & authorized_hosts)
    port_targets = len(root_hosts & authorized_hosts)
    active_counts = {
        "DNS resolution": len(authorized_hosts),
        "HTTP probes": len(authorized_hosts),
        "HTTP snapshot and TLS": len(root_hosts & authorized_hosts),
        "crawl starts": crawl_starts,
        "TCP port targets": port_targets,
    }
    if len(authorized_hosts) > 200:
        raise ValueError("More than 200 hosts match the selected scopes. Narrow the scope before preparing active checks.")
    return {
        "discovered_hosts": sorted(discovered_hosts),
        "authorized_candidates": sorted(authorized_candidates),
        "excluded_candidates": sorted(excluded),
        "explicitly_excluded_candidates": sorted(explicitly_excluded),
        "program_excluded_candidates": sorted(program_excluded),
        "outside_selected_scope_candidates": sorted(outside_scope),
        "unverified_candidates": sorted(unverified),
        "candidate_states": candidate_states,
        "authorized_hosts": sorted(authorized_hosts),
        "scope_hosts": scope_hosts,
        "counts": {"discovered": len(discovered_hosts), "authorized": len(authorized_candidates),
                   "excluded": len(excluded), "active_hosts": len(authorized_hosts),
                   "explicitly_excluded": len(explicitly_excluded), "program_excluded": len(program_excluded),
                   "outside_selected_scope": len(outside_scope), "unverified": len(unverified)},
        "active_requests": active_counts,
        "discoveries": discoveries,
    }


def discover_candidates(scopes: list[dict], progress=None) -> dict:
    """Run only passive candidate sources; no DNS resolution or active probes."""
    domains = sorted({scope["value"][2:] if scope["type"] == "wildcard" else scope["value"]
                      for scope in scopes if scope.get("type") in {"root_domain", "wildcard"}})
    discoveries = {}
    for domain in domains:
        hosts, modules = set(), {}
        ct_error = None
        for attempt in range(2):
            try:
                request = Request("https://crt.sh/?q=%25." + domain + "&output=json", headers={"User-Agent": "ReconDeck/0.3"})
                with urlopen(request, timeout=8) as response:
                    records = json.loads(response.read(2_000_000).decode("utf-8", "replace"))
                for row in records:
                    for name in row.get("name_value", "").splitlines():
                        candidate = name.strip().lower().rstrip(".")
                        if candidate.startswith("*."):
                            continue
                        try:
                            hosts.add(normalize_scope(candidate, "hostname")["value"])
                        except ValueError:
                            continue
                modules["certificate_transparency"] = {"status": "completed" if hosts else "empty", "provider": "crt.sh", "attempts": attempt + 1, "candidate_count": len(hosts)}
                ct_error = None
                break
            except HTTPError as exc:
                body = exc.read(500).decode("utf-8", "replace") if hasattr(exc, "read") else ""
                ct_error = {"status": "provider_error", "provider": "crt.sh", "reason_code": f"http_{exc.code}",
                            "attempts": attempt + 1, "detail": f"Certificate transparency provider returned HTTP {exc.code}.", "error": body[:240]}
                if exc.code < 500 or attempt == 1:
                    break
            except Exception as exc:
                status = "timeout" if isinstance(exc, (TimeoutError,)) else "unavailable"
                ct_error = {"status": status, "provider": "crt.sh", "reason_code": "timeout" if status == "timeout" else "provider_unavailable",
                            "attempts": attempt + 1, "detail": f"{type(exc).__name__}: {str(exc)[:240]}"}
                if attempt == 1:
                    break
        if ct_error:
            modules["certificate_transparency"] = ct_error
        sub = run_tool("subfinder", ["-d", domain, "-silent"], timeout=150)
        sub_hosts = set()
        if sub.get("status") == "completed":
            for line in sub.get("output", "").splitlines():
                try:
                    sub_hosts.add(normalize_scope(line.strip(), "hostname")["value"])
                except ValueError:
                    continue
            hosts.update(sub_hosts)
        modules["subfinder"] = {"status": sub.get("status", "unavailable"), "runtime": sub.get("runtime"),
                                 "error": sub.get("error", ""), "candidate_count": len(sub_hosts)}
        discoveries[domain] = {"hosts": sorted(hosts), "modules": modules,
                               "raw": {"subfinder": sub.get("output", "")[:500_000]}}
        if progress:
            cert_status = modules.get("certificate_transparency", {}).get("status")
            partial = cert_status in {"provider_error", "timeout", "unavailable"}
            progress("discovery", "partial" if partial else "completed",
                     f"Passive discovery for {domain}: {len(hosts)} candidate hostname(s)." +
                     (" Certificate transparency provider failed; inventory is partial." if partial else ""))
    return discoveries


def prepare_scan(scopes: list[dict], progress=None, exclusions: list[dict] | None = None,
                 program_exclusions: list[dict] | None = None, unverified_candidates: list[str] | None = None) -> dict:
    return build_scan_plan(scopes, discover_candidates(scopes, progress), exclusions, program_exclusions, unverified_candidates)


def _scoped_http_request(initial_url: str, allowed_url, timeout: float = 7, max_redirects: int = 5) -> dict:
    """Capture each redirect response and only follow destinations in the approved boundary."""
    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, new_url):
            return None
    opener = build_opener(NoRedirect)
    current, visited, hops = initial_url, set(), 0
    while True:
        if current in visited:
            return {"status": None, "final_url": current, "headers": {}, "error": "Redirect loop detected.", "redirect_reason": "loop"}
        visited.add(current)
        try:
            response = opener.open(Request(current, headers={"User-Agent": "ReconDeck/0.3 (authorized inventory)", "Accept": "text/html,*/*"}), timeout=timeout)
        except HTTPError as exc:
            response = exc
        except Exception as exc:
            return {"status": None, "final_url": current, "headers": {}, "error": f"{type(exc).__name__}: {exc}", "redirect_reason": "transport_failure"}
        try:
            status = getattr(response, "status", None) or getattr(response, "code", None)
            headers_obj = response.headers
            headers = {k: v[:500] for k, v in headers_obj.items() if k.lower() in {
                "server", "content-type", "strict-transport-security", "content-security-policy",
                "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy",
                "access-control-allow-origin", "location"}}
            result = {"status": status, "final_url": current, "headers": headers, "server": headers_obj.get("Server", ""),
                      "cookies": headers_obj.get_all("Set-Cookie", []) or [], "redirect_followed": hops > 0}
            if status not in {301, 302, 303, 307, 308}:
                reader = getattr(response, "read", None)
                result["body_sample"] = reader(500_000).decode("utf-8", "replace") if reader else ""
                return result
            location = headers_obj.get("Location")
            if not location:
                result["redirect_reason"] = "missing_location"
                return result
            destination = urljoin(current, location)
            parsed = urlparse(destination)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                result["redirect_reason"] = "malformed_location"
                return result
            if not allowed_url(destination):
                result.update(redirect_reason="unauthorized_destination", redirect_destination=destination,
                             redirect_detail="Redirect destination is outside the selected authorization scope and was not followed.")
                return result
            if destination in visited:
                result["redirect_reason"] = "loop"
                return result
            if hops >= max_redirects:
                result["redirect_reason"] = "redirect_limit"
                return result
            hops += 1
            current = destination
        finally:
            try:
                close = getattr(response, "close", None)
                if close: close()
            except OSError: pass


def _http_snapshot(host_scope: str) -> dict:
    for initial in ("https://" + host_scope + "/", "http://" + host_scope + "/"):
        result = _scoped_http_request(initial, lambda url: in_scope(urlparse(url).hostname or "", host_scope))
        if result.get("status") is not None or result.get("redirect_reason") not in {None, "transport_failure"}:
            return result
    return result


def _parse_nmap(output: str) -> list[dict]:
    ports=[]
    try:
        root=ET.fromstring(output)
        for host in root.findall("host"):
            address=next((a.get("addr") for a in host.findall("address") if a.get("addrtype") in ("ipv4","ipv6")),"")
            for port in host.findall(".//port"):
                state=port.find("state")
                if state is None or state.get("state")!="open": continue
                service=port.find("service")
                ports.append({"ip":address,"port":int(port.get("portid","0")),
                    "protocol":port.get("protocol","tcp"),"service":(service.get("name") if service is not None else "unknown")})
    except (ET.ParseError,ValueError):
        pass
    return ports


def _narrow_scan(scope: dict, progress=None, dkim_selectors=None) -> dict:
    """One-host inventory for exact host and URL scopes; no discovery tools run."""
    value = scope["value"]
    parsed = urlparse(value if scope["type"] == "url" else "https://" + value)
    host_scope = parsed.hostname or value
    result = {"scanned_at": timestamp(), "status": "partial", "scopes": [scope],
        "dns": {"ips": []}, "hosts": [], "tls": {}, "http": {}, "pages": [],
        "endpoints": [], "ports": [], "modules": {}, "raw": {}, "assistant": []}
    def emit(module, status, detail=""):
        if progress: progress(module, status, detail)
    try:
        ips = resolve_public(host_scope)
        result["dns"]["ips"] = ips
        result["hosts"] = [{"host": host_scope, "ips": ips, "source": "selected scope", "dns_error": "" if ips else "No public address resolved."}]
        result["modules"]["dns"] = {"status": "completed" if ips else "empty", "detail": f"{len(ips)} public address(es)."}
        emit("DNS", result["modules"]["dns"]["status"], result["modules"]["dns"]["detail"])
    except Exception as exc:
        result["modules"]["dns"] = {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
        emit("DNS", "error", result["modules"]["dns"]["error"])
    request_url = value if scope["type"] == "url" else "https://" + host_scope + "/"
    allowed = lambda url: url_in_scope(url, scope) if scope["type"] == "url" else in_scope(urlparse(url).hostname or "", scope)
    http_result = _scoped_http_request(request_url, allowed)
    result["http"] = http_result
    if http_result.get("status") is not None:
        code = http_result["status"]
        http_status = "blocked" if code in {401, 403, 429} else "completed"
        detail = f"HTTP {code}"
        if http_result.get("redirect_reason") == "unauthorized_destination":
            detail += "; redirect not followed because its destination is outside the selected scope."
        elif http_result.get("redirect_reason"):
            detail += f"; redirect handling stopped: {http_result['redirect_reason']}."
        result["modules"]["http"] = {"status": http_status, "detail": detail, "reason_code": http_result.get("redirect_reason")}
        emit("HTTP", http_status, detail)
        result["pages"] = [http_result.get("final_url", request_url)]
    else:
        error_text = http_result.get("error", "HTTP request returned no response.")
        error_status = "timeout" if "Timeout" in error_text else "error"
        result["modules"]["http"] = {"status": error_status, "error": error_text}
        emit("HTTP", error_status, error_text)
    for name in ("certificate_transparency", "subfinder", "dnsx", "httpx", "katana", "nmap"):
        result["modules"][name] = {"status": "not_run", "detail": "Skipped for this exact host/URL scope to prevent scope expansion."}
        emit(name, "not_run", result["modules"][name]["detail"])
    result["email_posture"] = {"status": "not_run", "queried_domain": "", "collected_at": timestamp(),
        "detail": "Not run for an exact-hostname or URL scope; mail DNS collection requires an authorized root-domain scope."}
    result["modules"]["email_posture"] = {"status": "not_run", "detail": result["email_posture"]["detail"]}
    emit("email_posture", "not_run", result["email_posture"]["detail"])
    result["assistant"].append("Exact host or URL scope selected. Discovery and port-scanning tools were skipped to keep requests within this boundary.")
    return result


def run_scan(target: dict, scopes: list[dict] | None = None, progress=None, dkim_selectors=None, authorization_plan=None) -> dict:
    selected = scopes or [{"type": "root_domain", "value": target["domain"]}]
    if len(selected) > 4:
        raise ValueError("Select no more than four scopes per scan.")
    if not authorization_plan:
        raise ValueError("Prepare and confirm the exact authorized host list before active checks.")
    for scope in selected:
        if scope.get("authorization_status") != "confirmed":
            raise ValueError("Every active scan scope must be explicitly confirmed.")
        if scope.get("type") == "root_domain" and not (scope.get("coverage_reviewed") is True and scope.get("coverage") == "exact"):
            raise ValueError(f"Review exact or wildcard coverage for {scope.get('value', 'this legacy scope')} before scanning.")
        if scope.get("type") == "wildcard" and not (scope.get("coverage_reviewed") is True and scope.get("coverage") == "wildcard"):
            raise ValueError(f"Review exact or wildcard coverage for {scope.get('value', 'this wildcard scope')} before scanning.")
    dkim_selectors = normalize_dkim_selectors([] if dkim_selectors is None else dkim_selectors)
    results = []
    for scope in selected:
        scope_id = scope.get("id", scope.get("value"))
        if scope.get("type") == "root_domain":
            results.append(_run_domain_scan(target, scope, progress, dkim_selectors, authorization_plan))
        elif scope.get("type") == "wildcard":
            hosts = [host for host in authorization_plan.get("scope_hosts", {}).get(scope_id, []) if in_scope(host, scope)]
            if not hosts:
                results.append({"scanned_at": timestamp(), "status": "empty", "scopes": [scope], "hosts": [], "pages": [],
                                "endpoints": [], "ports": [], "modules": {"active_checks": {"status": "not_run", "detail": "No discovered candidate matched this confirmed wildcard scope."}},
                                "authorization_plan": authorization_plan, "assistant": ["No active requests were sent for this wildcard scope because its authorized host list was empty."]})
            else:
                host_results = []
                for host in hosts:
                    exact_scope = {**scope, "type": "hostname", "value": host}
                    host_results.append(_narrow_scan(exact_scope, progress, dkim_selectors))
                combined = {"scanned_at": timestamp(), "status": "completed" if all(item.get("status") == "completed" for item in host_results) else "partial",
                            "scopes": [scope], "scope_results": host_results, "modules": {},
                            "hosts": [row for item in host_results for row in item.get("hosts", [])],
                            "pages": [row for item in host_results for row in item.get("pages", [])],
                            "endpoints": [row for item in host_results for row in item.get("endpoints", [])],
                            "ports": [], "http_records": [], "authorization_plan": authorization_plan,
                            "assistant": ["Only the prepared, matching discovered hostnames were checked under this wildcard scope."]}
                for item in host_results:
                    combined["http_records"].append(item.get("http", {}))
                    for key, value in item.get("modules", {}).items():
                        combined["modules"][f"{item.get('hosts', [{}])[0].get('host', 'host')} / {key}"] = value
                results.append(combined)
        else:
            exact_hosts = authorization_plan.get("scope_hosts", {}).get(scope_id, [])
            host = scope.get("value", "")
            parsed_host = urlparse(host).hostname if scope.get("type") == "url" else host
            if parsed_host not in exact_hosts:
                raise ValueError("The prepared host list does not authorize this scope.")
            results.append(_narrow_scan(scope, progress, dkim_selectors))
    if len(results) == 1:
        results[0]["authorization_plan"] = authorization_plan
        results[0]["scopes"] = selected
        _annotate_module_coverage(results[0].setdefault("modules", {}))
        return results[0]
    if len(results) > 1:
        modules = {}
        for scope_result in results:
            scope_name = scope_result.get("scopes", [{}])[0].get("value", "scope")
            for name, detail in scope_result.get("modules", {}).items():
                modules[f"{scope_name} · {name}"] = detail
        result = {"scanned_at": timestamp(), "status": "completed" if all(x.get("status") == "completed" for x in results) else "partial",
                  "scopes": selected, "scope_results": results, "modules": modules,
                  "dns": {"ips": list(dict.fromkeys(ip for item in results for ip in item.get("dns", {}).get("ips", [])))},
                  "tls": {}, "http": {},
                  "http_records": [row for item in results for row in item.get("http_records", [])],
                  "technologies": [row for item in results for row in item.get("technologies", [])],
                  "hosts": [row for item in results for row in item.get("hosts", [])],
                  "ports": [row for item in results for row in item.get("ports", [])],
                  "pages": [row for item in results for row in item.get("pages", [])],
                  "endpoints": [row for item in results for row in item.get("endpoints", [])],
                  "email_posture": {"status": "completed" if all((item.get("email_posture") or {}).get("status") in {"completed", "absent"} for item in results) else "partial",
                                    "scope_results": [item["email_posture"] for item in results if item.get("email_posture")],
                                    "detail": "Mail DNS evidence is listed separately for each selected scope; narrow scopes are not queried."},
                  "authorization_plan": authorization_plan,
                  "assistant": ["Each selected scope is reported separately; missing narrow-scope modules are marked not run."]}
        _annotate_module_coverage(result["modules"])
        return result
    raise ValueError("Select at least one confirmed scope.")


def _run_domain_scan(target: dict, selected_scope: dict, progress=None, dkim_selectors=None, authorization_plan=None) -> dict:
    host_scope=selected_scope["value"]
    boundary=selected_scope
    def emit(module, status, detail=""):
        if progress: progress(module, status, detail)
    result={"scanned_at":timestamp(),"status":"running","dns":{"ips":[]},"tls":{},"http":{},
        "hosts":[],"ports":[],"pages":[],"page_candidates":[],"endpoints":[],"libraries":[],"technologies":[],
        "dns_records":[],"assistant":[],"modules":{},"raw":{}}
    authorization_plan = authorization_plan or build_scan_plan([selected_scope], {})
    discovery = (authorization_plan.get("discoveries", {}).get(host_scope) or {})
    candidate_hosts = set(discovery.get("hosts", []))
    allowed_hosts = {host for host in authorization_plan.get("scope_hosts", {}).get(selected_scope.get("id", host_scope), [host_scope])
                     if in_scope(host, selected_scope)}
    allowed_hosts.intersection_update(authorization_plan.get("authorized_hosts", []))
    result["authorization_plan"] = {key: authorization_plan.get(key) for key in ("counts", "active_requests", "authorized_hosts", "excluded_candidates")}
    result["discovered_candidates"] = sorted(candidate_hosts)
    result["authorized_hosts"] = sorted(allowed_hosts)
    counts = authorization_plan.get("counts", {})
    result["inventory"] = {"discovered_candidates": len(candidate_hosts), "authorized_hosts": len(allowed_hosts),
        "program_excluded": counts.get("program_excluded", 0), "explicitly_excluded": counts.get("explicitly_excluded", 0),
        "outside_selected_scope": counts.get("outside_selected_scope", counts.get("excluded", 0)),
        "unverified_candidates": counts.get("unverified", 0), "display_limit": 200}
    if not is_registrable_root_domain(host_scope):
        detail = "Not run: the exact authorized hostname is not a recognized registrable root domain; email posture does not expand to its parent domain."
        result["email_posture"] = {"status": "not_applicable", "queried_domain": host_scope, "detail": detail}
        result["modules"]["email_posture"] = {"status": "not_applicable", "queried_domain": host_scope, "detail": detail}
    elif host_scope not in allowed_hosts:
        detail = "Not run: the exact root domain is excluded from active checks by the selected scope exclusions."
        result["email_posture"] = {"status": "not_run", "queried_domain": host_scope, "detail": detail}
        result["modules"]["email_posture"] = {"status": "not_run", "queried_domain": host_scope, "detail": detail}
    else:
        emit("email_posture", "running", f"Querying passive mail DNS for exact authorized root domain {host_scope}.")
        try:
            result["email_posture"] = collect_email_posture(host_scope, dkim_selectors)
            result["modules"]["email_posture"] = {"status": result["email_posture"]["status"],
                "queried_domain": host_scope, "detail": result["email_posture"]["detail"]}
        except Exception as exc:
            result["email_posture"] = {"status": "unavailable", "queried_domain": host_scope,
                "collected_at": timestamp(), "detail": f"Email posture collection failed: {type(exc).__name__}: {str(exc)[:240]}"}
            result["modules"]["email_posture"] = {"status": "unavailable", "queried_domain": host_scope,
                "detail": result["email_posture"]["detail"]}
    emit("email_posture", result["modules"]["email_posture"]["status"], result["modules"]["email_posture"]["detail"])
    result["modules"].update(discovery.get("modules", {}))
    result["raw"].update(discovery.get("raw", {}))
    result["modules"].setdefault("certificate_transparency", {"status": "unavailable", "detail": "Passive discovery was unavailable."})
    result["modules"].setdefault("subfinder", {"status": "unavailable", "detail": "Passive discovery was unavailable."})
    for module in ("certificate_transparency", "subfinder"):
        emit(module, result["modules"][module].get("status", "unavailable"), result["modules"][module].get("detail", ""))
    all_hosts = candidate_hosts | {host_scope}
    host_sources = {host_scope: {"explicit exact scope"}}
    for name in candidate_hosts:
        host_sources.setdefault(name, {"discovered candidate; unverified"})

    # Candidates are displayed as passive evidence, but only the prepared allowlist is resolved.
    host_rows=[]
    ordered_hosts = [host_scope, *sorted(allowed_hosts - {host_scope}), *sorted(all_hosts - allowed_hosts - {host_scope})]
    ordered_hosts = ordered_hosts[:200]
    result["inventory"]["displayed_candidates"] = len(ordered_hosts)
    result["inventory"]["not_displayed_candidates"] = max(0, len(all_hosts) - len(ordered_hosts))
    for name in ordered_hosts:
        if name not in allowed_hosts:
            classification = authorization_plan.get("candidate_states", {}).get(name, "OUTSIDE_SELECTED_SCOPE")
            reason = {"PROGRAM_EXCLUDED": "Program policy exclusion; not resolved or evaluated.",
                      "EXPLICITLY_EXCLUDED": "Explicit project exclusion; not resolved or evaluated.",
                      "UNVERIFIED_CANDIDATE": "Unverified imported candidate; not resolved or evaluated.",
                      "OUTSIDE_SELECTED_SCOPE": "Outside the selected scopes; not resolved or evaluated."}.get(classification, "Outside selected scope; not resolved or evaluated.")
            host_rows.append({"host": name, "ips": [], "source": ", ".join(sorted(host_sources.get(name, {"discovered candidate"}))),
                              "authorization_status": "excluded", "authorization_classification": classification, "dns_error": reason})
            continue
        try: ips=resolve_public(name)
        except OSError as exc: ips=[]; dns_error=f"{type(exc).__name__}: {exc}"
        else: dns_error=""
        host_rows.append({"host":name,"ips":ips,"source":", ".join(sorted(host_sources.get(name,{"authorized scope"}))),
                          "authorization_status": "authorized", "authorization_classification": "AUTHORIZED", "dns_error":dns_error})
    result["hosts"]=host_rows
    result["dns"]["ips"]=next((row["ips"] for row in host_rows if row["host"]==host_scope),[])
    dns_input="\n".join(sorted(allowed_hosts))
    dns=run_tool("dnsx",["-silent","-a","-aaaa","-cname","-json"],input_text=dns_input,timeout=90) if allowed_hosts else {"status":"not_run","runtime":"none","error":"No authorized hosts."}
    result["modules"]["dnsx"]={k:dns.get(k) for k in ("status","runtime","error")}
    result["raw"]["dnsx"]=dns.get("output","")[:500_000]
    result["dns_records"]=[row for row in _json_lines(dns.get("output",""))
                           if str(row.get("host") or row.get("input") or "").lower().rstrip(".") in allowed_hosts][:1000]
    if dns.get("status") == "completed" and not result["dns_records"]:
        result["modules"]["dnsx"]["status"] = "empty"
        result["modules"]["dnsx"]["detail"] = "No in-scope DNS record evidence was returned."
    emit("dnsx", result["modules"]["dnsx"].get("status", "unknown"),
         result["modules"]["dnsx"].get("error") or result["modules"]["dnsx"].get("detail", ""))
    host_index={row["host"]:row for row in host_rows}
    for record in result["dns_records"]:
        name=str(record.get("host") or record.get("input") or "").lower().rstrip(".")
        target_row=host_index.get(name)
        if not target_row: continue
        for field in ("a","aaaa"):
            values=record.get(field) or []
            if isinstance(values,str): values=values.split(",")
            for value in values:
                try: address=str(ipaddress.ip_address(str(value).strip()))
                except ValueError: continue
                if ipaddress.ip_address(address).is_global and address not in target_row["ips"]:
                    target_row["ips"].append(address)
        if target_row["ips"] and target_row["dns_error"]:
            target_row["dns_error"]="Resolved by dnsx; system resolver failed."
    result["dns"]["ips"]=host_index.get(host_scope,{}).get("ips",[])
    result["inventory"]["dns_resolved_hosts"] = sum(1 for row in host_rows if row["ips"])

    # Probe only hosts resolved to public addresses and discovered within scope.
    resolved=[row["host"] for row in host_rows if row["ips"] and row["host"] in allowed_hosts]
    result["inventory"]["hosts_evaluated"] = len(resolved)
    # Keep httpx redirect following disabled; Location clues are evidence only.
    http=run_tool("httpx",["-silent","-json","-status-code","-title","-tech-detect","-web-server","-ip","-tls-grab","-rate-limit","2","-threads","2"],
                  input_text="\n".join(resolved),timeout=180) if resolved else {"status":"not_run","runtime":"none","error":"No authorized host with a public address."}
    http_rows=_json_lines(http.get("output",""))
    live=[]
    for row in http_rows:
        parsed=urlparse(str(row.get("url") or row.get("input") or ""))
        hostname=(parsed.hostname or str(row.get("host") or "")).lower()
        if hostname not in allowed_hosts: continue
        live.append(row)
    result["http_records"]=live
    http_blocked = any(str(row.get("status_code", "")) in {"401", "403", "429"} for row in live)
    http_status = "partial" if http_blocked and http.get("status") == "completed" else http.get("status")
    if http.get("status") == "completed" and not live:
        http_status = "empty"
    result["modules"]["httpx"]={"status":http_status,"runtime":http.get("runtime"),
        "records":len(live),"error":http.get("error")}
    if http_status == "empty":
        result["modules"]["httpx"]["detail"] = "No in-scope HTTP records were returned."
    if http_blocked:
        result["modules"]["httpx"]["detail"]="One or more hosts returned an access-denied or rate-limit response (401/403/429); those responses are recorded as blocked evidence."
    result["raw"]["httpx"]=http.get("output","")[:1_000_000]
    emit("httpx", result["modules"]["httpx"].get("status", "unknown"),
         result["modules"]["httpx"].get("error") or result["modules"]["httpx"].get("detail", ""))
    for row in live:
        tech=row.get("tech") or row.get("technologies") or []
        if isinstance(tech,list):
            for technology in tech:
                result["technologies"].append({"host":row.get("host") or row.get("url"),"name":technology})

    # Nmap uses unprivileged TCP connect probes, only against root-host public IPs.
    root_ips=result["dns"]["ips"][:4]
    nmap_runs=[]; scanned_hosts=0; port_data_present=False; address_results=[]; port_evidence=[]
    for version in (4, 6):
        family_ips=[]
        for value in root_ips:
            try:
                if ipaddress.ip_address(value).version == version: family_ips.append(value)
            except ValueError:
                continue
        if not family_ips: continue
        args=["-sT","-Pn","-n","-T2","--top-ports","100","--max-retries","1",
            "--scan-delay","50ms","--host-timeout","45s","-oX","-"]
        if version == 6: args.append("-6")
        nmap_runs.append({"family": f"ipv{version}", "ips": family_ips,
            "result": run_tool("nmap", [*args, *family_ips], timeout=220)})
    result["ports"]=[]
    for run in nmap_runs:
        output=run["result"].get("output", "")
        result["ports"].extend(_parse_nmap(output))
        try:
            host_nodes=ET.fromstring(output).findall("host")
            for host_node in host_nodes:
                address = next((item.get("addr") for item in host_node.findall("address") if item.get("addrtype") in {"ipv4", "ipv6"}), "")
                state_node = host_node.find("status")
                port_nodes = host_node.findall(".//port")
                extra_nodes = host_node.findall(".//extraports")
                port_data_present = port_data_present or bool(port_nodes or extra_nodes)
                address_results.append({"ip": address, "host_state": state_node.get("state") if state_node is not None else "unknown",
                    "ports_reported": len(port_nodes), "aggregated_port_states": [{"state": node.get("state"), "count": node.get("count")} for node in extra_nodes]})
                for port_node in port_nodes:
                    state_node = port_node.find("state"); service_node = port_node.find("service")
                    port_evidence.append({"ip": address, "port": int(port_node.get("portid", "0")),
                        "protocol": port_node.get("protocol", "tcp"), "state": state_node.get("state", "unknown") if state_node is not None else "unknown",
                        "service": service_node.get("name", "unknown") if service_node is not None else "unknown"})
            scanned_hosts += len(host_nodes)
        except ET.ParseError:
            pass
    nmap_status = "not_run" if not nmap_runs else ("completed" if all(run["result"].get("status") == "completed" for run in nmap_runs) else "incomplete")
    nmap_runtime = ", ".join(dict.fromkeys(run["result"].get("runtime", "none") for run in nmap_runs)) or "none"
    nmap_error = "; ".join(f"{run['family']}: {run['result'].get('error')}" for run in nmap_runs if run["result"].get("error"))
    nmap_detail=f"Scanned {sum(len(run['ips']) for run in nmap_runs)} of {len(result['dns']['ips'])} resolved root IPs across separate IPv4/IPv6 invocations; top 100 TCP ports only."
    if nmap_status=="completed" and not port_data_present:
        nmap_status="incomplete"
        nmap_detail += " Nmap returned no per-port evidence, so zero open ports cannot be concluded."
    elif nmap_status=="completed" and scanned_hosts < sum(len(run['ips']) for run in nmap_runs):
        nmap_status="incomplete"
        nmap_detail += " Nmap did not return host and port evidence for every address supplied."
    elif nmap_status in {"completed", "incomplete"} and sum(len(run['ips']) for run in nmap_runs)<len(result["dns"]["ips"]):
        nmap_status="incomplete"
        nmap_detail += " Remaining resolved IPs were not scanned."
    result["modules"]["nmap"]={"status":nmap_status,"runtime":nmap_runtime,"open_ports":len(result["ports"]),"scanned_hosts":scanned_hosts,"evaluated_addresses":sum(len(run['ips']) for run in nmap_runs),"unevaluated_addresses":max(0,len(result["dns"]["ips"])-sum(len(run['ips']) for run in nmap_runs)),"detail":nmap_detail,"error":nmap_error}
    result["modules"]["nmap"].update(port_evidence_count=len(port_evidence), per_address=address_results,
        coverage_limitations="" if nmap_status == "completed" else nmap_detail,
        evidence_availability="observed" if port_data_present else "no_per_port_evidence")
    result["port_evidence"] = port_evidence
    result["raw"]["nmap"]=json.dumps([{**{key: run[key] for key in ("family", "ips")}, "output": run["result"].get("output", "")[:500_000]} for run in nmap_runs])[:1_000_000]
    emit("nmap", nmap_status, nmap_detail)

    # Crawl one canonical root URL with same-registrable-domain scope and strict request limits.
    root_live=next((r for r in live if (urlparse(str(r.get("url", ""))).hostname or "").lower()==host_scope),None)
    root_url=(root_live or {}).get("url") or "https://"+host_scope
    katana=run_tool("katana",["-u",root_url,"-d","2","-c","2","-rl","2","-fs","fqdn","-jc","-jsonl","-silent","-timeout","7","-ct","2m"],timeout=160)
    raw_pages=[]
    candidates=[]
    response_verified=0
    for line in katana.get("output","").splitlines():
        line=line.strip()
        if not line: continue
        try:
            item=json.loads(line)
            request_info=item.get("request") or {}
            response_info=item.get("response") or {}
            url=request_info.get("endpoint") or item.get("endpoint") or item.get("url") or ""
            status_code=response_info.get("status_code") or response_info.get("status")
            if status_code: response_verified += 1
        except json.JSONDecodeError:
            url=line
            status_code=None
        if url and in_scope(urlparse(url).hostname or "",boundary):
            candidates.append(url)
            if status_code: raw_pages.append(url)
    result["pages"]=list(dict.fromkeys(raw_pages))[:2000]
    result["page_candidates"]=list(dict.fromkeys(candidates))[:2000]
    katana_status=katana.get("status")
    katana_detail=f"{len(result['pages'])} response-verified pages; {len(result['page_candidates'])} URL candidates."
    if katana_status=="completed" and not result["pages"]:
        katana_status="incomplete"
        katana_detail += " No HTTP response evidence was returned; candidates are not counted as retrieved pages."
    result["modules"]["katana"]={"status":katana_status,"runtime":katana.get("runtime"),
        "pages":len(result["pages"]),"candidates":len(result["page_candidates"]),"detail":katana_detail,"error":katana.get("error")}
    result["raw"]["katana"]=katana.get("output","")[:1_000_000]
    emit("katana", katana_status, katana_detail)

    snapshot=_http_snapshot(host_scope)
    result["http" ]=snapshot
    snapshot_error = str(snapshot.get("error", ""))
    snapshot_status = "blocked" if snapshot.get("status") in {401, 403, 429} else ("completed" if snapshot.get("status") else ("timeout" if "timeout" in snapshot_error.lower() else "error"))
    snapshot_detail = f"HTTP {snapshot.get('status')}" if snapshot.get("status") else snapshot.get("error", "No HTTP response evidence.")
    if snapshot.get("redirect_reason") == "unauthorized_destination":
        snapshot_detail += "; redirect location recorded but not followed because it is outside the selected scope."
    elif snapshot.get("redirect_reason"):
        snapshot_detail += f"; redirect handling stopped: {snapshot['redirect_reason']}."
    result["modules"]["http_snapshot"] = {"status": snapshot_status, "reason_code": snapshot.get("redirect_reason"),
        "detail": snapshot_detail, "evidence_availability": "observed" if snapshot.get("status") else "not_collected"}
    emit("http_snapshot", snapshot_status, result["modules"]["http_snapshot"]["detail"])
    body=snapshot.pop("body_sample","")
    script_parser=LinkParser()
    if body:
        try: script_parser.feed(body)
        except Exception: pass
    result["scripts"]=[urljoin(snapshot.get("final_url") or root_url,src) for src in script_parser.scripts
        if in_scope(urlparse(urljoin(snapshot.get("final_url") or root_url,src)).hostname or "",boundary)]
    patterns=[("jQuery",r"jquery[.-]([0-9]+(?:\.[0-9]+){1,2})"),("Bootstrap",r"bootstrap[.-]([0-9]+(?:\.[0-9]+){1,2})"),
              ("React",r"react[.-]([0-9]+(?:\.[0-9]+){1,2})"),("Vue",r"vue[.-]([0-9]+(?:\.[0-9]+){1,2})"),
              ("Angular",r"angular[.-]([0-9]+(?:\.[0-9]+){1,2})")]
    for url in result["scripts"]:
        for name,pattern in patterns:
            match=re.search(pattern,url,re.I)
            if match: result["libraries"].append({"name":name,"version":match.group(1),"url":url,"evidence":"script URL"})
    endpoint_rx=re.compile(r"[\"'`](\/(?:api|graphql|v[0-9]+|rest)(?:\/[a-zA-Z0-9_?=&./{}-]*)?)",re.I)
    endpoint_paths=set()
    for page_url in result["pages"]:
        path=urlparse(page_url).path or "/"
        if re.search(r"/(?:api|graphql|v[0-9]+|rest)(?:/|$)",path,re.I): endpoint_paths.add(path)
        endpoint_paths.update(m.group(1) for m in endpoint_rx.finditer(page_url))
    result["endpoints"]=sorted(endpoint_paths)[:500]
    try:
        context=ssl.create_default_context()
        with socket.create_connection((host_scope,443),timeout=4) as raw:
            with context.wrap_socket(raw,server_hostname=host_scope) as secured:
                cert=secured.getpeercert()
                result["tls"]={"version":secured.version(),"cipher":(secured.cipher() or ("",))[0],
                    "not_after":cert.get("notAfter"),"subject":str(cert.get("subject",""))[:300]}
    except Exception as exc: result["tls"]={"error":f"{type(exc).__name__}: {exc}"}

    headers={key.lower():value for key,value in snapshot.get("headers",{}).items()}
    for key,title in (("strict-transport-security","HSTS was not observed in the root HTTP response."),
                      ("content-security-policy","CSP was not observed in the root HTTP response."),
                      ("x-content-type-options","X-Content-Type-Options was not observed in the root HTTP response.")):
        if snapshot.get("status") and key not in headers: result["assistant"].append(title)
    result["assistant"].append("Tool output is evidence, not a vulnerability verdict. Review raw output and validate findings manually.")
    required=("certificate_transparency","subfinder","dnsx","httpx","http_snapshot","nmap","katana","email_posture")
    result["status"]="completed" if all(result["modules"].get(key,{}).get("status")=="completed" for key in required) else "partial"
    for name, details in result["modules"].items():
        status = details.get("status", "unknown")
        details.setdefault("execution_status", status)
        details.setdefault("reason_code", details.get("reason_code") or status)
        count = next((details[key] for key in ("port_evidence_count", "records", "pages", "candidates", "candidate_count", "open_ports") if isinstance(details.get(key), int)), None)
        if not details.get("evidence_availability"):
            details["evidence_availability"] = ("observed" if count and count > 0 else
                "response_observed_no_matching_records" if status in {"absent", "empty"} else
                "no_per_item_evidence" if status in {"completed", "incomplete"} else "not_collected")
        details.setdefault("evaluated_items", details.get("scanned_hosts", details.get("evaluated_addresses", details.get("records", details.get("candidate_count", 0)))))
        details.setdefault("discovered_items", details.get("candidate_count", details.get("candidates", details.get("records", 0))))
        details.setdefault("not_evaluated_items", details.get("unevaluated_addresses", 0))
        details.setdefault("coverage_limitations", details.get("detail") or details.get("error") or "")
    result["scopes"]=[selected_scope]
    for name, details in result["modules"].items():
        if name not in {"certificate_transparency", "subfinder", "dnsx", "httpx", "nmap", "katana", "email_posture"}:
            emit(name, details.get("status", "completed"), details.get("detail", ""))
    return result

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
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

from .email_posture import collect_email_posture, normalize_dkim_selectors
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


def build_scan_plan(scopes: list[dict], discoveries: dict[str, dict]) -> dict:
    """Filter passive candidates against only the explicitly selected scopes."""
    discovered: dict[str, set[str]] = {}
    for domain, data in discoveries.items():
        for host in data.get("hosts", []):
            try:
                normalized = normalize_scope(host, "hostname")["value"]
            except ValueError:
                continue
            discovered.setdefault(normalized, set()).add(domain)
    scope_hosts = {}
    authorized_candidates = set()
    explicit_hosts = set()
    for scope in scopes:
        kind, value = scope["type"], scope["value"]
        if kind == "wildcard":
            allowed = {host for host in discovered if in_scope(host, scope)}
            authorized_candidates.update(allowed)
        else:
            host = urlparse(value).hostname if kind == "url" else value
            allowed = {host}
            explicit_hosts.add(host)
            if host in discovered:
                authorized_candidates.add(host)
        scope_hosts[scope.get("id", value)] = sorted(allowed)
    discovered_hosts = set(discovered)
    authorized_hosts = explicit_hosts | authorized_candidates
    excluded = discovered_hosts - authorized_candidates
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
        "authorized_hosts": sorted(authorized_hosts),
        "scope_hosts": scope_hosts,
        "counts": {"discovered": len(discovered_hosts), "authorized": len(authorized_candidates),
                   "excluded": len(excluded), "active_hosts": len(authorized_hosts)},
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
            modules["certificate_transparency"] = {"status": "completed" if hosts else "empty"}
        except Exception as exc:
            modules["certificate_transparency"] = {"status": "timeout" if isinstance(exc, TimeoutError) else "unavailable",
                                                    "detail": f"{type(exc).__name__}: {str(exc)[:240]}"}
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
            progress("discovery", "completed", f"Passive discovery for {domain}: {len(hosts)} candidate hostname(s).")
    return discoveries


def prepare_scan(scopes: list[dict], progress=None) -> dict:
    return build_scan_plan(scopes, discover_candidates(scopes, progress))


def _http_snapshot(host_scope: str) -> dict:
    result={"headers":{},"cookies":[],"status":None,"final_url":None,"error":None}
    for initial in ("https://"+host_scope+"/", "http://"+host_scope+"/"):
        try:
            request=Request(initial,headers={"User-Agent":"ReconDeck/0.2 (authorized inventory)","Accept":"text/html,*/*"})
            class ScopedRedirect(HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers, new_url):
                    if not in_scope(urlparse(new_url).hostname or "", host_scope):
                        return None
                    return super().redirect_request(req, fp, code, msg, headers, new_url)
            with build_opener(ScopedRedirect).open(request,timeout=7) as response:
                final=response.geturl(); final_host=(urlparse(final).hostname or "").lower()
                if not in_scope(final_host,host_scope):
                    result["error"]="Redirect left the approved domain scope; stopped following it."
                    return result
                headers=response.headers
                result.update(status=response.status,final_url=final,server=headers.get("Server",""),
                    headers={k:v[:500] for k,v in headers.items() if k.lower() in {
                        "server","content-type","strict-transport-security","content-security-policy",
                        "x-frame-options","x-content-type-options","referrer-policy","permissions-policy",
                        "access-control-allow-origin","location"}},
                    cookies=headers.get_all("Set-Cookie",[]) or [])
                result["body_sample"]=response.read(500_000).decode("utf-8","replace")
                return result
        except Exception as exc:
            result["error"]=f"{type(exc).__name__}: {exc}"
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
    class ScopedRedirect(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, new_url):
            allowed = url_in_scope(new_url, scope) if scope["type"] == "url" else in_scope(urlparse(new_url).hostname or "", scope)
            if not allowed:
                return None
            return super().redirect_request(req, fp, code, msg, headers, new_url)
    try:
        req = Request(request_url, headers={"User-Agent": "ReconDeck/0.3 (authorized inventory)", "Accept": "text/html,*/*"})
        with build_opener(ScopedRedirect).open(req, timeout=7) as response:
            final_url = response.geturl()
            allowed = url_in_scope(final_url, scope) if scope["type"] == "url" else in_scope(urlparse(final_url).hostname or "", scope)
            if not allowed:
                raise ValueError("Redirect left the selected authorized scope.")
            result["http"] = {"status": response.status, "final_url": final_url,
                "headers": {k: v[:500] for k, v in response.headers.items() if k.lower() in {"server", "content-type", "strict-transport-security", "content-security-policy", "x-frame-options"}},
                "cookies": response.headers.get_all("Set-Cookie", []) or []}
            http_status = "blocked" if response.status in {401, 403, 429} else "completed"
            result["modules"]["http"] = {"status": http_status, "detail": f"HTTP {response.status}"}
            emit("HTTP", http_status, f"HTTP {response.status}")
            result["pages"] = [final_url]
    except Exception as exc:
        result["http"] = {"error": f"{type(exc).__name__}: {exc}"}
        error_status = "timeout" if isinstance(exc, TimeoutError) else "error"
        result["modules"]["http"] = {"status": error_status, "error": result["http"]["error"]}
        emit("HTTP", error_status, result["http"]["error"])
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
    allowed_hosts.add(host_scope)
    result["authorization_plan"] = {key: authorization_plan.get(key) for key in ("counts", "active_requests", "authorized_hosts", "excluded_candidates")}
    result["discovered_candidates"] = sorted(candidate_hosts)
    result["authorized_hosts"] = sorted(allowed_hosts)
    emit("email_posture", "running", f"Querying passive mail DNS for exact authorized domain {host_scope}.")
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
    ordered_hosts = [host_scope, *sorted(all_hosts - {host_scope})[:199]]
    for name in ordered_hosts:
        if name not in allowed_hosts:
            host_rows.append({"host": name, "ips": [], "source": ", ".join(sorted(host_sources.get(name, {"discovered candidate"}))),
                              "authorization_status": "excluded", "dns_error": "Excluded before DNS resolution: outside the confirmed selected scope."})
            continue
        try: ips=resolve_public(name)
        except OSError as exc: ips=[]; dns_error=f"{type(exc).__name__}: {exc}"
        else: dns_error=""
        host_rows.append({"host":name,"ips":ips,"source":", ".join(sorted(host_sources.get(name,{"authorized scope"}))),
                          "authorization_status": "authorized", "dns_error":dns_error})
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

    # Probe only hosts resolved to public addresses and discovered within scope.
    resolved=[row["host"] for row in host_rows if row["ips"] and row["host"] in allowed_hosts]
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
    if root_ips:
        nmap=run_tool("nmap",["-sT","-Pn","-n","-T2","--top-ports","100","--max-retries","1",
            "--scan-delay","50ms","--host-timeout","45s","-oX","-",*root_ips],timeout=220)
        result["ports"]=_parse_nmap(nmap.get("output",""))
    else:
        nmap={"status":"not_run","runtime":"none","error":"No public root-host IP resolved."}
    nmap_xml=nmap.get("output","")
    try:
        nmap_root=ET.fromstring(nmap_xml)
        host_nodes=nmap_root.findall("host")
        port_data_present=any(host.find("ports") is not None for host in host_nodes)
        scanned_hosts=len(host_nodes)
    except ET.ParseError:
        port_data_present=False
        scanned_hosts=0
    nmap_status=nmap.get("status")
    nmap_detail=f"Scanned {len(root_ips)} of {len(result['dns']['ips'])} resolved root IPs; top 100 TCP ports only."
    if nmap_status=="completed" and not port_data_present:
        nmap_status="incomplete"
        nmap_detail += " Nmap returned no per-port evidence, so zero open ports cannot be concluded."
    elif nmap_status=="completed" and len(root_ips)<len(result["dns"]["ips"]):
        nmap_status="incomplete"
        nmap_detail += " Remaining resolved IPs were not scanned."
    result["modules"]["nmap"]={"status":nmap_status,"runtime":nmap.get("runtime"),"open_ports":len(result["ports"]),"scanned_hosts":scanned_hosts,"detail":nmap_detail,"error":nmap.get("error")}
    result["raw"]["nmap"]=nmap.get("output","")[:1_000_000]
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
    result["modules"]["http_snapshot"] = {"status": snapshot_status,
        "detail": f"HTTP {snapshot.get('status')}" if snapshot.get("status") else snapshot.get("error", "No HTTP response evidence.")}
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
    result["scopes"]=[selected_scope]
    for name, details in result["modules"].items():
        if name not in {"certificate_transparency", "subfinder", "dnsx", "httpx", "nmap", "katana", "email_posture"}:
            emit(name, details.get("status", "completed"), details.get("detail", ""))
    return result

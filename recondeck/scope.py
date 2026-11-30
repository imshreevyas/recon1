"""Canonical authorization scopes and boundary checks."""
import ipaddress
import re
import socket
from urllib.parse import urlsplit, urlunsplit


def normalize_domain(raw: str) -> str:
    # The legacy target form accepted pasted URLs; retain that reader behavior.
    value = (raw or "").strip()
    if "://" in value:
        value = urlsplit(value).hostname or ""
    else:
        value = value.split("/", 1)[0].split(":", 1)[0]
    return _normalize_host(value)


def normalize_scope(raw: str, scope_type: str) -> dict:
    value = (raw or "").strip()
    if scope_type not in {"root_domain", "hostname", "wildcard", "url"}:
        raise ValueError("Choose an exact domain, exact hostname, wildcard subdomains, or URL scope.")
    if scope_type == "wildcard":
        if not value.startswith("*.") or value.count("*") != 1:
            raise ValueError("Enter a wildcard scope like *.example.com.")
        suffix = _normalize_host(value[2:])
        try:
            ipaddress.ip_address(suffix)
        except ValueError:
            pass
        else:
            raise ValueError("Wildcard scopes require a domain name, not an IP address.")
        return {"type": "wildcard", "value": f"*.{suffix}"}
    if scope_type == "url":
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Enter an HTTP or HTTPS URL without embedded credentials.")
        host = _normalize_host(parsed.hostname)
        port = parsed.port
        netloc = host + (f":{port}" if port and not (parsed.scheme.lower() == "https" and port == 443) and not (parsed.scheme.lower() == "http" and port == 80) else "")
        path = parsed.path or "/"
        if not path.startswith("/"):
            path = "/" + path
        normalized = urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, ""))
        return {"type": scope_type, "value": normalized}
    if any(token in value for token in ("://", "/", "?", "#", "@")) or ":" in value:
        raise ValueError("Enter only a hostname for this scope type; use URL scope for a URL.")
    return {"type": scope_type, "value": _normalize_host(value)}


def _normalize_host(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if "://" in value:
        value = urlsplit(value).hostname or ""
    value = value.split("/", 1)[0]
    if value.startswith("[") and "]" in value:
        value = value[1:value.index("]")]
    elif value.count(":") == 1:
        value = value.rsplit(":", 1)[0]
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        pass
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Enter a valid hostname.") from exc
    if len(value) > 253 or not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value):
        raise ValueError("Enter a hostname such as example.com.")
    return value


def in_scope(host: str, root: str | dict) -> bool:
    """Check a hostname or URL against a normalized scope (legacy roots supported)."""
    host = (host or "").lower().rstrip(".")
    if "://" in host:
        host = urlsplit(host).hostname or ""
    if isinstance(root, str):
        # Bare legacy strings are exact hostnames; only explicit wildcard
        # scope records may cover subdomains.
        return host == root.rstrip(".").lower()
    kind, value = root.get("type"), root.get("value", "")
    if kind in {"root_domain", "hostname"}:
        return host == value
    if kind == "wildcard":
        if not scope_coverage_reviewed(root):
            return False
        suffix = value[2:] if value.startswith("*.") else ""
        return bool(suffix) and host.endswith("." + suffix) and host != suffix
    if kind == "url":
        parsed = urlsplit(value)
        if host != (parsed.hostname or "").lower():
            return False
        # URL path checks are performed by url_in_scope; host-only candidates
        # are allowed for DNS/TLS setup but never authorize other hosts.
        return True
    return False


def scope_coverage_reviewed(scope: dict) -> bool:
    """Legacy root-domain scopes are ambiguous until coverage is reviewed."""
    if scope.get("type") == "root_domain":
        return scope.get("coverage_reviewed") is True and scope.get("coverage") == "exact"
    if scope.get("type") == "wildcard":
        return scope.get("coverage_reviewed") is True and scope.get("coverage") == "wildcard"
    # Hostname and URL scopes have always had an exact host boundary.
    return scope.get("type") in {"hostname", "url"}


def url_in_scope(url: str, scope: dict) -> bool:
    if scope.get("type") != "url":
        return in_scope(url, scope)
    try:
        candidate, base = urlsplit(url), urlsplit(scope["value"])
        if candidate.scheme not in {"http", "https"} or candidate.scheme != base.scheme or not in_scope(candidate.hostname or "", scope):
            return False
        candidate_port = candidate.port or (443 if candidate.scheme == "https" else 80)
        base_port = base.port or (443 if base.scheme == "https" else 80)
        if candidate_port != base_port:
            return False
        base_path = base.path or "/"
        return candidate.path == base_path or (base_path.endswith("/") and candidate.path.startswith(base_path)) or candidate.path.startswith(base_path.rstrip("/") + "/")
    except ValueError:
        return False


def resolve_public(host: str) -> list[str]:
    """Resolve a host and return only globally routable IP addresses."""
    answers: set[str] = set()
    for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
        address = item[4][0].split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if ip.is_global:
            answers.add(address)
    return sorted(answers)

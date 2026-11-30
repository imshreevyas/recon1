"""Bounded, unauthenticated public program-page candidate extraction."""
import http.client
import ipaddress
import json
import re
import socket
import ssl
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

from .scope import normalize_scope
from .storage import timestamp

MAX_BYTES = 1_000_000
MAX_REDIRECTS = 3
CONNECT_TIMEOUT = 8
READ_TIMEOUT = 8
USER_AGENT = "ReconDeck/0.3 (public program policy import)"


class _Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.title = False
        self.title_text = []
        self.parts = []
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self.title = True
        values = dict(attrs)
        if tag in ("a", "li"):
            label = values.get("href", "")
            if label:
                self.links.append(label)

    def handle_endtag(self, tag):
        if tag == "title":
            self.title = False

    def handle_data(self, data):
        data = re.sub(r"\s+", " ", data).strip()
        if data:
            self.parts.append(data)
            if self.title:
                self.title_text.append(data)


def _public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return False
    return address.is_global and not any((address.is_private, address.is_loopback,
        address.is_link_local, address.is_multicast, address.is_unspecified, address.is_reserved))


def _validated_url(url: str) -> tuple[str, object, int, list[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"} or not parsed.hostname or parsed.username is not None or parsed.password is not None:
            raise ValueError("Only public HTTP(S) program pages without credentials can be imported.")
        if any(ord(character) < 33 for character in parsed.netloc):
            raise ValueError("Program URL contains invalid hostname characters.")
        expected_port = 443 if scheme == "https" else 80
        port = parsed.port if parsed.port is not None else expected_port
        if port != expected_port:
            raise ValueError("Program URLs may use only the standard HTTP or HTTPS port.")
        hostname = parsed.hostname.lower().rstrip(".")
        if not hostname:
            raise ValueError("Program URL must include a public hostname.")
        try:
            literal = ipaddress.ip_address(hostname)
        except ValueError:
            if "%" in hostname:
                raise ValueError("Scoped IP addresses are not supported for program imports.")
            try:
                hostname = hostname.encode("idna").decode("ascii")
            except UnicodeError as exc:
                raise ValueError("Program URL hostname is invalid.") from exc
            records = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
            addresses = []
            for record in records:
                try:
                    addresses.append(ipaddress.ip_address(record[4][0].split("%", 1)[0]))
                except (ValueError, IndexError, TypeError) as exc:
                    raise ValueError("DNS returned an invalid program URL address.") from exc
        else:
            addresses = [literal]
        if not addresses or any(not _public_address(address) for address in addresses):
            raise ValueError("Program URL must resolve only to public, globally routable IP addresses.")
        netloc_host = f"[{hostname}]" if ":" in hostname else hostname
        normalized = urlunsplit((scheme, netloc_host, parsed.path or "/", parsed.query, ""))
        normalized_parsed = urlsplit(normalized)
        return normalized, normalized_parsed, port, list(dict.fromkeys(addresses))
    except (ValueError, OSError) as exc:
        if isinstance(exc, ValueError) and str(exc).startswith(("Only public", "Program URL", "Scoped IP", "DNS returned")):
            raise
        raise ValueError(f"Could not validate public program URL: {exc}") from exc


def _connect_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address, port: int, timeout: float) -> socket.socket:
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sockaddr = (str(address), port) if family == socket.AF_INET else (str(address), port, 0, 0)
        sock.connect(sockaddr)
        return sock
    except Exception:
        sock.close()
        raise


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, hostname: str, address, port: int, timeout: float):
        super().__init__(hostname, port=port, timeout=timeout)
        self.address = address

    def connect(self):
        self.sock = _connect_address(self.address, self.port, self.timeout)
        self.sock.settimeout(READ_TIMEOUT)


class _PinnedHTTPSConnection(_PinnedHTTPConnection):
    def __init__(self, hostname: str, address, port: int, timeout: float, context):
        super().__init__(hostname, address, port, timeout)
        self.context = context

    def connect(self):
        sock = _connect_address(self.address, self.port, self.timeout)
        try:
            # Keep the URL hostname for SNI and certificate hostname validation;
            # the TCP socket itself connects only to the validated numeric IP.
            self.sock = self.context.wrap_socket(sock, server_hostname=self.host)
            self.sock.settimeout(READ_TIMEOUT)
        except Exception:
            sock.close()
            raise


def _open_pinned(url: str, parsed, port: int, addresses, timeout: float = CONNECT_TIMEOUT):
    path = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    context = ssl.create_default_context() if parsed.scheme.lower() == "https" else None
    last_error = None
    for address in addresses:
        connection_type = _PinnedHTTPSConnection if context else _PinnedHTTPConnection
        if context:
            connection = connection_type(parsed.hostname, address, port, timeout, context)
        else:
            connection = connection_type(parsed.hostname, address, port, timeout)
        try:
            connection.request("GET", path, headers={"User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml", "Connection": "close"})
            response = connection.getresponse()
            return connection, response
        except Exception as exc:
            connection.close()
            last_error = exc
    if last_error:
        raise last_error
    raise ValueError("No validated public address was available for the program URL.")


def _result(url: str) -> dict:
    return {"program_url": url, "extracted_at": timestamp(), "status": "uncertain",
            "program_name": "", "in_scope_candidates": [], "out_of_scope_candidates": [],
            "policy_text": "", "notes": "Candidate extraction is unverified. Review and confirm each scope before use."}


def import_program(url: str) -> dict:
    original = str(url or "").strip()
    result = _result(original)
    try:
        current = original
        data = b""
        prevalidated = None
        for hop in range(MAX_REDIRECTS + 1):
            normalized_url, parsed, port, addresses = prevalidated or _validated_url(current)
            prevalidated = None
            connection, response = _open_pinned(normalized_url, parsed, port, addresses)
            try:
                if response.status in {301, 302, 303, 307, 308}:
                    location = response.getheader("Location", "")
                    if hop >= MAX_REDIRECTS:
                        result.update(status="blocked", notes="Redirect limit reached.")
                        return result
                    if not location:
                        result.update(status="blocked", notes="Redirect response did not include a destination.")
                        return result
                    next_url = urljoin(normalized_url, location)
                    try:
                        prevalidated = _validated_url(next_url)
                    except ValueError as exc:
                        result.update(status="blocked", notes=f"Redirect destination was rejected: {exc}")
                        return result
                    current = next_url
                    continue
                if response.status in {401, 403, 429}:
                    result.update(status="blocked", notes=f"Public page request was blocked (HTTP {response.status}).")
                    return result
                if response.status < 200 or response.status >= 300:
                    result.update(status="error", notes=f"Request failed: HTTP {response.status}.")
                    return result
                content_type = response.headers.get_content_type()
                if content_type not in {"text/html", "application/xhtml+xml"}:
                    result.update(status="unsupported", notes=f"Unsupported page content type: {content_type}.")
                    return result
                content_length = response.getheader("Content-Length")
                if content_length:
                    try:
                        if int(content_length) > MAX_BYTES:
                            result.update(status="unsupported", notes="Page exceeded the 1 MB response limit.")
                            return result
                    except ValueError:
                        pass
                data = response.read(MAX_BYTES + 1)
                if len(data) > MAX_BYTES:
                    result.update(status="unsupported", notes="Page exceeded the 1 MB response limit.")
                    return result
                break
            finally:
                connection.close()
        parser = _Text()
        parser.feed(data.decode("utf-8", "replace"))
        text = "\n".join(parser.parts)
        result["program_name"] = " ".join(parser.title_text)[:200]
        result["policy_text"] = text[:12000]
        lines = [line.strip(" â€¢-*\t") for line in text.splitlines()]
        current_bucket = ""
        for line in lines:
            low = line.lower()
            if any(word in low for word in ("out of scope", "excluded asset", "not allowed")):
                current_bucket = "out"
            elif any(word in low for word in ("in scope", "eligible asset", "scope assets")):
                current_bucket = "in"
            if current_bucket in {"in", "out"}:
                candidate = line.split(" ")[0].strip(" ,:()")
                candidate = candidate.removeprefix("*.")
                try:
                    normalized = normalize_scope(candidate, "hostname")["value"]
                except ValueError:
                    continue
                field = "in_scope_candidates" if current_bucket == "in" else "out_of_scope_candidates"
                if normalized not in result[field]:
                    result[field].append(normalized)
                if len(result[field]) >= 200:
                    break
        result["status"] = "review_required"
        result["notes"] = "Page fetched without authentication. Extraction is heuristic and unverified; confirm each candidate explicitly. No assets were scanned."
        if "javascript is disabled" in text.lower() or (not result["in_scope_candidates"] and not result["out_of_scope_candidates"]):
            result["status"] = "uncertain"
            if "javascript is disabled" in text.lower():
                result["notes"] = ("This public page returned a JavaScript-required placeholder, so its scope was not present in the fetched HTML. "
                    "ReconDeck only reads the supplied page and does not run page scripts or fetch alternate/private endpoints. "
                    "Review the original page in your browser, then add confirmed scopes manually or try a public static policy URL.")
            else:
                result["notes"] = "The page loaded, but no in-scope or out-of-scope assets were confidently extracted. Review the original policy and add scopes manually if needed. No assets were scanned."
    except (socket.timeout, TimeoutError) as exc:
        result.update(status="timeout", notes=f"Public page request timed out: {type(exc).__name__}.")
    except ValueError as exc:
        result.update(status="unsupported", notes=str(exc))
    except OSError as exc:
        result.update(status="error", notes=f"Request failed: {type(exc).__name__}: {str(exc)[:240]}")
    except Exception as exc:
        result.update(status="error", notes=f"Parse failed: {type(exc).__name__}: {str(exc)[:240]}")
    return result

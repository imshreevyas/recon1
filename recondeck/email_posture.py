"""Passive DNS evidence for mail configuration on an authorized root domain."""
from __future__ import annotations

import ctypes
import ipaddress
import os
import re
import secrets
import socket
import struct
import sys
from pathlib import Path

from publicsuffixlist import PublicSuffixList

from .scope import normalize_domain
from .storage import timestamp

DNS_TYPES = {"MX": 15, "TXT": 16}
DNS_TIMEOUT = 2.0
MAX_SELECTORS = 10
MAX_DNS_PACKET = 65535
_PUBLIC_SUFFIXES = PublicSuffixList()


def is_registrable_root_domain(value: str) -> bool:
    """Return whether this exact authorized hostname is the PSL registrable domain."""
    host = normalize_domain(value)
    registrable = _PUBLIC_SUFFIXES.privatesuffix(host)
    return bool(registrable) and str(registrable).lower().rstrip(".") == host


class DNSFormatError(ValueError):
    """Raised when a resolver returns a malformed DNS response."""


def normalize_dkim_selectors(values) -> list[str]:
    """Validate only caller-provided selectors; never generate guesses."""
    if values is None:
        return []
    if not isinstance(values, list):
        raise ValueError("DKIM selectors must be supplied as a list.")
    if len(values) > MAX_SELECTORS:
        raise ValueError(f"Enter no more than {MAX_SELECTORS} explicit DKIM selectors.")
    selectors = []
    for value in values:
        if not isinstance(value, str):
            raise ValueError("Each DKIM selector must be text.")
        selector = value.strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", selector):
            raise ValueError("DKIM selectors may contain only letters, digits, hyphens, and underscores (up to 63 characters).")
        normalized = selector.lower()
        if normalized not in selectors:
            selectors.append(normalized)
    return selectors


def _windows_dns_servers() -> list[str]:
    """Read the configured resolver list using the Windows IP Helper API."""
    class IPAddrString(ctypes.Structure):
        pass

    IPAddrStringPtr = ctypes.POINTER(IPAddrString)
    IPAddrString._fields_ = [("Next", IPAddrStringPtr), ("IpAddress", ctypes.c_char * 16),
                             ("IpMask", ctypes.c_char * 16), ("Context", ctypes.c_ulong)]

    class FixedInfo(ctypes.Structure):
        _fields_ = [("HostName", ctypes.c_char * 132), ("DomainName", ctypes.c_char * 132),
                    ("CurrentDnsServer", IPAddrStringPtr), ("DnsServerList", IPAddrString),
                    ("NodeType", ctypes.c_uint), ("ScopeId", ctypes.c_char * 260),
                    ("EnableRouting", ctypes.c_uint), ("EnableProxy", ctypes.c_uint),
                    ("EnableDns", ctypes.c_uint)]

    get_params = ctypes.windll.iphlpapi.GetNetworkParams
    size = ctypes.c_ulong(0)
    get_params(None, ctypes.byref(size))
    if not size.value:
        return []
    buffer = ctypes.create_string_buffer(size.value)
    status = get_params(buffer, ctypes.byref(size))
    if status != 0:
        return []
    info = ctypes.cast(buffer, ctypes.POINTER(FixedInfo)).contents
    current = info.DnsServerList
    servers = []
    while True:
        value = bytes(current.IpAddress).split(b"\0", 1)[0].decode("ascii", "ignore").strip()
        if value:
            try:
                servers.append(str(ipaddress.ip_address(value)))
            except ValueError:
                pass
        if not current.Next:
            break
        current = current.Next.contents
    return list(dict.fromkeys(servers))


def system_dns_servers() -> list[str]:
    """Return explicitly configured OS resolvers; no public resolver fallback."""
    override = os.environ.get("RECONDECK_DNS_SERVER", "").strip()
    if override:
        values = re.split(r"[,\s]+", override)
        try:
            return list(dict.fromkeys(str(ipaddress.ip_address(value)) for value in values if value))
        except ValueError as exc:
            raise ValueError("RECONDECK_DNS_SERVER must contain resolver IP addresses.") from exc
    if sys.platform == "win32":
        try:
            return _windows_dns_servers()
        except (AttributeError, OSError):
            return []
    try:
        lines = Path("/etc/resolv.conf").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    servers = []
    for line in lines:
        match = re.match(r"\s*nameserver\s+(\S+)", line)
        if match:
            try:
                servers.append(str(ipaddress.ip_address(match.group(1))))
            except ValueError:
                continue
    return list(dict.fromkeys(servers))


def _encode_name(name: str) -> bytes:
    labels = name.rstrip(".").split(".")
    encoded = bytearray()
    for label in labels:
        if not label:
            raise DNSFormatError("DNS query name contains an empty label.")
        try:
            raw = label.encode("idna")
        except UnicodeError as exc:
            raise DNSFormatError("DNS query name contains an invalid label.") from exc
        if len(raw) > 63:
            raise DNSFormatError("DNS query label exceeds 63 bytes.")
        encoded.append(len(raw))
        encoded.extend(raw)
    encoded.append(0)
    if len(encoded) > 255:
        raise DNSFormatError("DNS query name exceeds 255 bytes.")
    return bytes(encoded)


def _decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels = []
    cursor = offset
    consumed = None
    visited = set()
    while True:
        if cursor >= len(packet):
            raise DNSFormatError("DNS name extends beyond the response.")
        length = packet[cursor]
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(packet):
                raise DNSFormatError("DNS compression pointer is truncated.")
            pointer = ((length & 0x3F) << 8) | packet[cursor + 1]
            if pointer >= len(packet) or pointer in visited:
                raise DNSFormatError("DNS compression pointer is invalid or cyclic.")
            visited.add(pointer)
            if consumed is None:
                consumed = cursor + 2 - offset
            cursor = pointer
            continue
        if length & 0xC0:
            raise DNSFormatError("DNS label uses a reserved encoding.")
        cursor += 1
        if length == 0:
            if consumed is None:
                consumed = cursor - offset
            break
        if length > 63 or cursor + length > len(packet):
            raise DNSFormatError("DNS label is truncated or too long.")
        labels.append(packet[cursor:cursor + length].decode("ascii", "replace"))
        cursor += length
    return ".".join(labels), consumed


def _build_query(name: str, record_type: str, identifier: int) -> bytes:
    try:
        qtype = DNS_TYPES[record_type]
    except KeyError as exc:
        raise ValueError("Only MX and TXT DNS queries are supported.") from exc
    header = struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0)
    return header + _encode_name(name) + struct.pack("!HH", qtype, 1)


def _parse_response(packet: bytes, identifier: int, record_type: str, expected_name: str = "") -> dict:
    if len(packet) < 12:
        raise DNSFormatError("DNS response header is truncated.")
    response_id, flags, question_count, answer_count, authority_count, additional_count = struct.unpack("!HHHHHH", packet[:12])
    if response_id != identifier or not flags & 0x8000 or (flags >> 11) & 0xF:
        raise DNSFormatError("DNS response ID, direction, or opcode is invalid.")
    if flags & 0x0200:
        return {"status": "truncated", "records": []}
    if question_count != 1:
        raise DNSFormatError("DNS response must contain exactly one question.")
    offset = 12
    question_name, size = _decode_name(packet, offset)
    offset += size
    if offset + 4 > len(packet):
        raise DNSFormatError("DNS question is truncated.")
    question_type, question_class = struct.unpack("!HH", packet[offset:offset + 4])
    offset += 4
    if expected_name and question_name.lower().rstrip(".") != expected_name.lower().rstrip("."):
        raise DNSFormatError("DNS response question name did not match the query.")
    if question_type != DNS_TYPES[record_type] or question_class != 1:
        raise DNSFormatError("DNS response question type or class did not match the query.")
    rcode = flags & 0xF
    if rcode == 3:
        return {"status": "absent", "records": [], "detail": "Resolver returned NXDOMAIN."}
    if rcode != 0:
        return {"status": "resolver_error", "records": [], "detail": f"Resolver returned DNS response code {rcode}."}
    wanted = DNS_TYPES[record_type]
    records = []
    alias_seen = False
    total_answers = answer_count + authority_count + additional_count
    for index in range(total_answers):
        owner, size = _decode_name(packet, offset)
        offset += size
        if offset + 10 > len(packet):
            raise DNSFormatError("DNS resource record header is truncated.")
        rrtype, rrclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset:offset + 10])
        offset += 10
        end = offset + rdlength
        if end > len(packet):
            raise DNSFormatError("DNS resource record data is truncated.")
        if index < answer_count and rrtype == 5 and rrclass == 1:
            alias_seen = True
        if index < answer_count and rrtype == wanted and rrclass == 1:
            rdata = packet[offset:end]
            if record_type == "MX":
                if rdlength < 3:
                    raise DNSFormatError("MX record is too short.")
                preference = struct.unpack("!H", rdata[:2])[0]
                exchange, consumed = _decode_name(packet, offset + 2)
                if consumed + 2 > rdlength:
                    raise DNSFormatError("MX exchange name exceeds its record data.")
                value = f"{preference} {exchange or '.'}"
            else:
                chunks, cursor = [], 0
                while cursor < len(rdata):
                    size = rdata[cursor]
                    cursor += 1
                    if cursor + size > len(rdata):
                        raise DNSFormatError("TXT string is truncated.")
                    chunks.append(rdata[cursor:cursor + size])
                    cursor += size
                value = b"".join(chunks).decode("utf-8", "replace")
            records.append({"name": owner.rstrip("."), "value": value, "ttl": ttl,
                            "raw_rdata_hex": rdata.hex()})
        offset = end
    if records:
        return {"status": "observed", "records": records}
    if alias_seen:
        return {"status": "unavailable", "records": [], "detail": "Resolver returned an alias without the requested record data."}
    return {"status": "absent", "records": [], "detail": "Resolver returned no records of the requested type."}


def _dns_exchange(resolver: str, query: bytes, timeout: float = DNS_TIMEOUT, tcp: bool = False) -> bytes:
    ip = ipaddress.ip_address(resolver)
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    address = (resolver, 53, 0, 0) if ip.version == 6 else (resolver, 53)
    kind = socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
    with socket.socket(family, kind) as channel:
        channel.settimeout(timeout)
        if tcp:
            channel.connect(address)
            channel.sendall(struct.pack("!H", len(query)) + query)
            header = _recv_exact(channel, 2)
            size = struct.unpack("!H", header)[0]
            return _recv_exact(channel, size)
        channel.connect(address)
        channel.send(query)
        return channel.recv(MAX_DNS_PACKET)


def _recv_exact(channel, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        part = channel.recv(size - len(chunks))
        if not part:
            raise DNSFormatError("DNS TCP response ended early.")
        chunks.extend(part)
    return bytes(chunks)


def query_dns(name: str, record_type: str) -> dict:
    """Issue a bounded query through configured OS resolvers and retain wire evidence."""
    now = timestamp()
    evidence = {"query_name": name, "record_type": record_type, "queried_at": now,
                "status": "unavailable", "records": [], "raw_response_hex": "", "resolver": "", "error": ""}
    try:
        _encode_name(name)
        if record_type not in DNS_TYPES:
            raise ValueError("Only MX and TXT DNS queries are supported.")
        resolvers = system_dns_servers()
    except ValueError as exc:
        evidence.update(status="unavailable", error=str(exc))
        return evidence
    if not resolvers:
        evidence.update(status="unavailable", error="No configured system DNS resolver was found.")
        return evidence
    identifier = secrets.randbits(16)
    query = _build_query(name, record_type, identifier)
    try:
        timeout = min(8.0, max(0.25, float(os.environ.get("RECONDECK_DNS_TIMEOUT", DNS_TIMEOUT))))
    except ValueError:
        timeout = DNS_TIMEOUT
    try:
        retries = min(2, max(0, int(os.environ.get("RECONDECK_DNS_RETRIES", "1"))))
    except ValueError:
        retries = 1
    failures = []
    for resolver in resolvers[:3]:
        for attempt in range(retries + 1):
          try:
            packet = _dns_exchange(resolver, query, timeout=timeout)
            if len(packet) >= 4 and struct.unpack("!H", packet[2:4])[0] & 0x0200:
                packet = _dns_exchange(resolver, query, timeout=timeout, tcp=True)
            parsed = _parse_response(packet, identifier, record_type, name)
            if parsed["status"] == "truncated":
                parsed = {"status": "unavailable", "records": [], "detail": "DNS response remained truncated after retrying over TCP."}
            evidence["resolver"] = resolver
            evidence["raw_response_hex"] = packet[:MAX_DNS_PACKET].hex()
            evidence["records"] = parsed.get("records", [])
            evidence["status"] = parsed["status"]
            if parsed.get("detail"):
                evidence["error"] = parsed["detail"]
            if evidence["status"] != "resolver_error":
                return evidence
            failures.append(f"{resolver}: {parsed.get('detail', 'DNS resolver error')}")
          except (socket.timeout, TimeoutError) as exc:
            evidence["resolver"] = resolver
            failures.append(f"{resolver}: {type(exc).__name__} (attempt {attempt + 1}/{retries + 1})")
            if attempt < retries:
                continue
            break
          except DNSFormatError as exc:
            evidence.update(status="malformed", resolver=resolver, raw_response_hex=locals().get("packet", b"").hex(), error=str(exc))
            failures.append(f"{resolver}: malformed response: {exc}")
            break
          except OSError as exc:
            failures.append(f"{resolver}: {type(exc).__name__}: {str(exc)[:160]}")
            break
          break
    if failures and all("timeout" in item.lower() for item in failures):
        evidence.update(status="timed_out", error="; ".join(failures))
    elif evidence["status"] == "malformed":
        evidence["error"] = "; ".join(failures)[:500]
    elif failures:
        evidence.update(status="resolver_error", error="; ".join(failures)[:500])
    return evidence


def _txt_values(query: dict) -> list[str]:
    return [str(row.get("value", "")) for row in query.get("records", [])]


def _spf_indicators(records: list[str]) -> list[dict]:
    indicators = []
    for record in records:
        tokens = record.split()
        all_token = next((token for token in tokens[1:] if re.fullmatch(r"[+?~-]?all", token, re.I)), "")
        indicators.append({
            "all_qualifier": all_token[:1] if all_token and all_token[:1] in {"+", "-", "~", "?"} else "default (+)",
            "all_mechanism": all_token or "Not present",
            "includes": [token.split(":", 1)[1] for token in tokens[1:] if token.lower().startswith("include:")],
            "redirect": next((token.split("=", 1)[1] for token in tokens[1:] if token.lower().startswith("redirect=")), "Not present"),
        })
    return indicators


def _tag_map(record: str) -> dict:
    tags = {}
    for token in record.split(";"):
        if "=" in token:
            key, value = token.split("=", 1)
            key = key.strip().lower()
            if key:
                tags[key] = value.strip()
    return tags


def _has_tag(records: list[str], key: str, value: str) -> list[str]:
    return [record for record in records if _tag_map(record).get(key) == value]


def _family(query: dict, predicate, absent_detail: str) -> dict:
    values = _txt_values(query) if query.get("record_type") == "TXT" else [row.get("value", "") for row in query.get("records", [])]
    selected = [value for value in values if predicate(str(value))]
    status = query.get("status", "unavailable")
    if status == "observed" and not selected:
        status = "absent"
    return {"status": status, "query": query, "records": selected,
            "detail": absent_detail if status == "absent" else query.get("error", "")}


def _result_status(statuses: list[str]) -> str:
    checked = [status for status in statuses if status != "not_checked"]
    if not checked:
        return "not_run"
    if all(status in {"observed", "absent", "completed"} for status in checked):
        return "completed"
    if all(status == "unavailable" for status in checked):
        return "unavailable"
    return "partial"


def collect_email_posture(domain: str, dkim_selectors=None, lookup=query_dns) -> dict:
    """Collect MX, SPF, DMARC and only explicitly supplied DKIM selector evidence."""
    domain = normalize_domain(domain)
    selectors = normalize_dkim_selectors([] if dkim_selectors is None else dkim_selectors)
    mx_query = lookup(domain, "MX")
    txt_query = lookup(domain, "TXT")
    dmarc_query = lookup(f"_dmarc.{domain}", "TXT")

    mx = {"status": mx_query.get("status", "unavailable"), "query": mx_query,
          "records": [row.get("value", "") for row in mx_query.get("records", [])],
          "detail": mx_query.get("error", "")}
    txt_records = _txt_values(txt_query)
    spf = _family(txt_query, lambda value: value.strip().lower().startswith("v=spf1"), "No SPF TXT record was observed in the TXT answer.")
    spf["indicators"] = _spf_indicators(spf["records"])
    dmarc_all = _txt_values(dmarc_query)
    dmarc = _family(dmarc_query, lambda value: value.strip().lower().startswith("v=dmarc1"), "No DMARC record was observed at the queried name.")
    dmarc["tags"] = [_tag_map(value) for value in dmarc["records"]]
    dmarc["other_txt_records"] = [value for value in dmarc_all if value not in dmarc["records"]]

    dkim_items = []
    for selector in selectors:
        query = lookup(f"{selector}._domainkey.{domain}", "TXT")
        candidates = _txt_values(query)
        dkim_records = [value for value in candidates if "v=dkim1" in value.lower() or re.search(r"(?:^|;)\s*p\s*=", value, re.I)]
        status = query.get("status", "unavailable")
        detail = query.get("error", "")
        if status == "observed" and not dkim_records:
            status = "absent"
            detail = "TXT data was returned, but no DKIM key tags were recognized."
        dkim_items.append({"selector": selector, "query": query, "status": status,
                           "records": dkim_records, "other_txt_records": [value for value in candidates if value not in dkim_records],
                           "tags": [_tag_map(value) for value in dkim_records], "detail": detail})
    dkim_status = _result_status([item["status"] for item in dkim_items]) if dkim_items else "not_checked"
    dkim = {"status": dkim_status, "selectors": dkim_items,
            "detail": "Only selectors explicitly entered for this scan were queried." if selectors else "No DKIM selector was supplied; no selector guesses were made."}

    statuses = [mx["status"], spf["status"], dmarc["status"], dkim_status]
    status = _result_status(statuses)
    return {"status": status, "queried_domain": domain, "collected_at": timestamp(),
            "mx": mx, "spf": spf, "dmarc": dmarc, "dkim": dkim,
            "txt_records": txt_records,
            "detail": "Mail DNS records are queried for the selected authorized root domain, separately from web-host address inventory."}

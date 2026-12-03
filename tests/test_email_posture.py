import struct
import unittest
from unittest.mock import patch

from recondeck.email_posture import (
    _encode_name,
    collect_email_posture,
    is_registrable_root_domain,
    normalize_dkim_selectors,
    query_dns,
)
from recondeck.scanner import run_scan


def response_for(query, record_type, values=(), rcode=0):
    identifier = struct.unpack("!H", query[:2])[0]
    question_end = 12
    while query[question_end] != 0:
        question_end += query[question_end] + 1
    question_end += 5
    answer_rows = []
    for value in values:
        if record_type == "MX":
            preference, exchange = value
            data = struct.pack("!H", preference) + _encode_name(exchange)
            type_code = 15
        else:
            chunks = value if isinstance(value, list) else [value]
            data = b"".join(bytes([len(chunk)]) + chunk for chunk in chunks)
            type_code = 16
        answer_rows.append(b"\xc0\x0c" + struct.pack("!HHIH", type_code, 1, 300, len(data)) + data)
    flags = 0x8000 | 0x0100 | rcode
    return struct.pack("!HHHHHH", identifier, flags, 1, len(answer_rows), 0, 0) + query[12:question_end] + b"".join(answer_rows)


class EmailPostureTests(unittest.TestCase):
    def test_email_posture_root_domain_classification_handles_common_multilabel_suffixes(self):
        self.assertTrue(is_registrable_root_domain("example.com"))
        self.assertTrue(is_registrable_root_domain("example.co.uk"))
        self.assertFalse(is_registrable_root_domain("www.example.com"))
        self.assertFalse(is_registrable_root_domain("www.example.co.uk"))
        self.assertTrue(is_registrable_root_domain("example.github.io"))
        self.assertFalse(is_registrable_root_domain("tenant.example.github.io"))
        self.assertTrue(is_registrable_root_domain("bücher.de"))

    def test_passive_queries_parse_mx_and_chunked_txt_records_and_keep_wire_evidence(self):
        def exchange(_resolver, query, **_kwargs):
            record_type = "MX" if struct.unpack("!H", query[-4:-2])[0] == 15 else "TXT"
            if record_type == "MX":
                return response_for(query, record_type, [(10, "mx1.example.test")])
            return response_for(query, record_type, [[b"v=spf1", b" -all"]])

        with patch("recondeck.email_posture.system_dns_servers", return_value=["127.0.0.1"]), \
             patch("recondeck.email_posture._dns_exchange", side_effect=exchange):
            mx = query_dns("example.test", "MX")
            txt = query_dns("example.test", "TXT")
        self.assertEqual(mx["status"], "observed")
        self.assertEqual(mx["records"][0]["value"], "10 mx1.example.test")
        self.assertEqual(txt["records"][0]["value"], "v=spf1 -all")
        self.assertRegex(mx["queried_at"], r"\d{4}-\d\d-\d\dT")
        self.assertTrue(mx["raw_response_hex"])

    def test_nxdomain_is_absent_not_a_security_verdict(self):
        with patch("recondeck.email_posture.system_dns_servers", return_value=["127.0.0.1"]), \
             patch("recondeck.email_posture._dns_exchange", side_effect=lambda resolver, query, **kw: response_for(query, "TXT", rcode=3)):
            evidence = query_dns("_dmarc.example.test", "TXT")
        self.assertEqual(evidence["status"], "absent")
        self.assertIn("NXDOMAIN", evidence["error"])

    def test_malformed_response_is_reported(self):
        with patch("recondeck.email_posture.system_dns_servers", return_value=["127.0.0.1"]), \
             patch("recondeck.email_posture._dns_exchange", return_value=b"bad"):
            evidence = query_dns("example.test", "MX")
        self.assertEqual(evidence["status"], "malformed")
        self.assertIn("truncated", evidence["error"])

    def test_timeout_and_dns_resolver_error_are_distinct(self):
        with patch("recondeck.email_posture.system_dns_servers", return_value=["127.0.0.1"]), \
             patch("recondeck.email_posture._dns_exchange", side_effect=TimeoutError()):
            timed_out = query_dns("example.test", "MX")
        with patch("recondeck.email_posture.system_dns_servers", return_value=["127.0.0.1"]), \
             patch("recondeck.email_posture._dns_exchange", side_effect=lambda resolver, query, **kw: response_for(query, "MX", rcode=2)):
            resolver_error = query_dns("example.test", "MX")
        self.assertEqual(timed_out["status"], "timed_out")
        self.assertEqual(resolver_error["status"], "resolver_error")

    def test_dns_timeout_retry_is_bounded_configurable_and_keeps_resolver_attribution(self):
        calls = []
        def exchange(resolver, query, **_kwargs):
            calls.append(resolver)
            if len(calls) == 1:
                raise TimeoutError("synthetic timeout")
            return response_for(query, "MX", [(10, "mx.example.test")])
        with patch("recondeck.email_posture.system_dns_servers", return_value=["192.0.2.53"]), \
             patch("recondeck.email_posture._dns_exchange", side_effect=exchange), \
             patch.dict("os.environ", {"RECONDECK_DNS_TIMEOUT": "0.75", "RECONDECK_DNS_RETRIES": "1"}):
            evidence = query_dns("example.test", "MX")
        self.assertEqual(evidence["status"], "observed")
        self.assertEqual(evidence["resolver"], "192.0.2.53")
        self.assertEqual(calls, ["192.0.2.53", "192.0.2.53"])

    def test_collection_reports_spf_policy_dmarc_tags_and_only_explicit_dkim_selectors(self):
        calls = []

        def lookup(name, record_type):
            calls.append((name, record_type))
            values = {
                ("example.test", "MX"): [{"value": "10 mx.example.test", "raw_rdata_hex": "000a"}],
                ("example.test", "TXT"): [{"value": "v=spf1 include:spf.example.test ~all", "raw_rdata_hex": "spf"}],
                ("_dmarc.example.test", "TXT"): [{"value": "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.test; pct=50", "raw_rdata_hex": "dmarc"}],
                ("s1._domainkey.example.test", "TXT"): [{"value": "v=DKIM1; k=rsa; p=public-key", "raw_rdata_hex": "dkim"}],
            }
            return {"query_name": name, "record_type": record_type, "queried_at": "2026-01-01T00:00:00+00:00",
                    "status": "observed" if (name, record_type) in values else "absent",
                    "records": values.get((name, record_type), []), "raw_response_hex": "abcd", "error": ""}

        result = collect_email_posture("example.test", ["S1"], lookup)
        self.assertEqual(result["queried_domain"], "example.test")
        self.assertEqual(result["mx"]["records"], ["10 mx.example.test"])
        self.assertEqual(result["spf"]["indicators"][0]["all_mechanism"], "~all")
        self.assertEqual(result["dmarc"]["tags"][0]["rua"], "mailto:dmarc@example.test")
        self.assertEqual([name for name, _ in calls], ["example.test", "example.test", "_dmarc.example.test", "s1._domainkey.example.test"])
        self.assertEqual(result["dkim"]["selectors"][0]["status"], "observed")
        self.assertEqual(result["status"], "completed")

    def test_no_selector_is_not_checked_and_invalid_selector_input_is_rejected(self):
        calls = []

        def lookup(name, record_type):
            calls.append((name, record_type))
            return {"query_name": name, "record_type": record_type, "queried_at": "now", "status": "absent", "records": [], "raw_response_hex": "", "error": ""}

        result = collect_email_posture("example.test", [], lookup)
        self.assertEqual(result["dkim"]["status"], "not_checked")
        self.assertFalse(any("_domainkey." in name for name, _ in calls))
        with self.assertRaises(ValueError):
            normalize_dkim_selectors(["default", "../outside"])
        with self.assertRaises(ValueError):
            normalize_dkim_selectors(["valid", 123])

    def test_selector_values_are_passed_through_root_scope_scan_without_network(self):
        scope = {"id": "0123456789ab", "type": "root_domain", "value": "example.test", "coverage": "exact", "coverage_reviewed": True, "authorization_status": "confirmed"}
        from recondeck.scanner import build_scan_plan
        plan = build_scan_plan([scope], {})
        with patch("recondeck.scanner._run_domain_scan", return_value={"status": "completed"}) as run_domain:
            run_scan({"domain": "example.test"}, [scope], dkim_selectors=["selector"], authorization_plan=plan)
        run_domain.assert_called_once_with({"domain": "example.test"}, scope, None, ["selector"], plan)


if __name__ == "__main__":
    unittest.main()

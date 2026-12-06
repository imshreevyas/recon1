import unittest
import io
from email.message import Message
from urllib.error import HTTPError
from unittest.mock import patch

from recondeck.scanner import _run_domain_scan, build_scan_plan, discover_candidates, run_scan


class Response:
    status = 200
    headers = Message()

    def __enter__(self): return self
    def __exit__(self, *args): return False
    def geturl(self): return "https://api.example.com/app/"


class Opener:
    def open(self, request, timeout): return Response()


class ScannerScopeTests(unittest.TestCase):
    @patch("recondeck.scanner.run_tool")
    @patch("recondeck.scanner.build_opener", return_value=Opener())
    @patch("recondeck.scanner.resolve_public", return_value=["93.184.216.34"])
    def test_url_scope_uses_only_single_host_request_and_skips_discovery_tools(self, _dns, _opener, run_tool):
        selected = {"id": "0123456789ab", "type": "url", "value": "https://api.example.com/app/", "authorization_status": "confirmed"}
        events = []
        plan = build_scan_plan([selected], {})
        result = run_scan({"domain": "example.com"}, [selected], lambda *event: events.append(event), authorization_plan=plan)
        run_tool.assert_not_called()
        self.assertEqual(result["scopes"], [selected])
        self.assertEqual(result["pages"], ["https://api.example.com/app/"])
        self.assertEqual(result["modules"]["katana"]["status"], "not_run")
        self.assertIn(("HTTP", "completed", "HTTP 200"), events)

    @patch("recondeck.scanner.socket.create_connection", side_effect=TimeoutError("mock TLS timeout"))
    @patch("recondeck.scanner._http_snapshot", return_value={"headers": {}, "cookies": [], "status": None, "final_url": None, "error": "mocked"})
    @patch("recondeck.scanner.resolve_public", return_value=[])
    @patch("recondeck.scanner.urlopen", side_effect=TimeoutError("mock passive source timeout"))
    @patch("recondeck.scanner.collect_email_posture", return_value={"status": "completed", "queried_domain": "example.test", "collected_at": "now", "detail": "mocked passive DNS evidence"})
    @patch("recondeck.scanner.run_tool")
    def test_root_domain_scan_persists_email_posture_and_coverage(self, run_tool, collect, *_mocks):
        def tool_result(name, *_args, **_kwargs):
            return {"status": "completed", "runtime": "mock", "output": "", "error": ""}

        run_tool.side_effect = tool_result
        scope = {"id": "0123456789ab", "type": "root_domain", "value": "example.test", "coverage": "exact", "coverage_reviewed": True, "authorization_status": "confirmed"}
        result = _run_domain_scan({"domain": "example.test"}, scope, dkim_selectors=["selector"])
        collect.assert_called_once_with("example.test", ["selector"])
        self.assertEqual(result["email_posture"]["queried_domain"], "example.test")
        self.assertEqual(result["modules"]["email_posture"]["status"], "completed")

    def test_multiple_exact_and_wildcard_scopes_union_only_authorized_discovered_hosts(self):
        scopes = [
            {"id": "111111111111", "type": "root_domain", "value": "example.test", "coverage": "exact", "coverage_reviewed": True},
            {"id": "222222222222", "type": "wildcard", "value": "*.example.test", "coverage": "wildcard", "coverage_reviewed": True},
            {"id": "333333333333", "type": "hostname", "value": "api.other.test"},
        ]
        discoveries = {"example.test": {"hosts": ["example.test", "api.example.test", "example.test.attacker.test", "bad host"]}}
        plan = build_scan_plan(scopes, discoveries)
        self.assertEqual(plan["authorized_hosts"], ["api.example.test", "api.other.test", "example.test"])
        self.assertEqual(plan["counts"], {"discovered": 3, "authorized": 2, "excluded": 1, "active_hosts": 3,
            "explicitly_excluded": 0, "program_excluded": 0, "outside_selected_scope": 1, "unverified": 0})
        self.assertEqual(plan["scope_hosts"]["222222222222"], ["api.example.test"])

    def test_explicit_exclusions_override_exact_and_wildcard_inclusions(self):
        scopes = [{"id": "111111111111", "type": "root_domain", "value": "example.test", "coverage": "exact", "coverage_reviewed": True},
                  {"id": "222222222222", "type": "wildcard", "value": "*.example.test", "coverage": "wildcard", "coverage_reviewed": True}]
        discoveries = {"example.test": {"hosts": ["example.test", "api.example.test", "safe.example.test"]}}
        exclusions = [{"id": "333333333333", "type": "hostname", "value": "api.example.test", "excluded": True}]
        plan = build_scan_plan(scopes, discoveries, exclusions)
        self.assertNotIn("api.example.test", plan["authorized_hosts"])
        self.assertIn("api.example.test", plan["excluded_candidates"])
        self.assertNotIn("api.example.test", plan["scope_hosts"]["222222222222"])

    def test_program_exclusion_and_imported_candidate_keep_distinct_authorization_states(self):
        scope = {"id": "111111111111", "type": "hostname", "value": "root.example.test"}
        plan = build_scan_plan([scope], {"example.test": {"hosts": ["root.example.test", "api.example.test", "legacy.example.test", "unknown.example.test"]}},
            program_exclusions=[{"type": "hostname", "value": "legacy.example.test"}],
            unverified_candidates=["unknown.example.test"])
        self.assertEqual(plan["candidate_states"], {"root.example.test": "AUTHORIZED", "api.example.test": "OUTSIDE_SELECTED_SCOPE",
            "legacy.example.test": "PROGRAM_EXCLUDED", "unknown.example.test": "UNVERIFIED_CANDIDATE"})
        self.assertEqual(plan["counts"]["program_excluded"], 1)
        self.assertEqual(plan["counts"]["unverified"], 1)
        self.assertNotIn("legacy.example.test", plan["authorized_hosts"])

    def test_large_candidate_inventories_are_accounted_without_promotion_or_truncation(self):
        scope = {"id": "111111111111", "type": "hostname", "value": "root.example.test"}
        for size in (100, 1000, 12000):
            hosts = [f"candidate-{index}.other.test" for index in range(size)]
            plan = build_scan_plan([scope], {"other.test": {"hosts": hosts}})
            self.assertEqual(plan["counts"]["discovered"], size)
            self.assertEqual(len(plan["discovered_hosts"]), size)
            self.assertEqual(plan["counts"]["outside_selected_scope"], size)
            self.assertEqual(plan["authorized_hosts"], ["root.example.test"])

    def test_certificate_provider_502_is_classified_after_bounded_retry_while_subfinder_continues(self):
        errors = [HTTPError("https://crt.sh/", 502, "Bad Gateway", Message(), io.BytesIO(b"upstream error")) for _ in range(2)]
        tool = {"status": "completed", "runtime": "mock", "output": "api.example.test\n", "error": ""}
        with patch("recondeck.scanner.urlopen", side_effect=errors) as request, \
             patch("recondeck.scanner.run_tool", return_value=tool) as subfinder:
            result = discover_candidates([{"type": "root_domain", "value": "example.test"}])
        certificate = result["example.test"]["modules"]["certificate_transparency"]
        self.assertEqual(certificate["status"], "provider_error")
        self.assertEqual(certificate["reason_code"], "http_502")
        self.assertEqual(certificate["attempts"], 2)
        self.assertEqual(request.call_count, 2)
        subfinder.assert_called_once()
        self.assertEqual(result["example.test"]["hosts"], ["api.example.test"])

    @patch("recondeck.scanner.run_tool", return_value={"status": "not_run", "runtime": "mock", "output": "", "error": ""})
    @patch("recondeck.scanner.resolve_public", return_value=[])
    @patch("recondeck.scanner.collect_email_posture")
    def test_www_hostname_in_root_domain_legacy_record_does_not_query_parent_mail_dns(self, collect, _resolve, _tool):
        scope = {"id": "0123456789ab", "type": "root_domain", "value": "www.example.com", "coverage": "exact", "coverage_reviewed": True, "authorization_status": "confirmed"}
        plan = build_scan_plan([scope], {})
        result = _run_domain_scan({"domain": "www.example.com"}, scope, authorization_plan=plan)
        collect.assert_not_called()
        self.assertEqual(result["email_posture"]["status"], "not_applicable")
        self.assertIn("does not expand to its parent", result["email_posture"]["detail"])

    def test_nmap_uses_separate_ipv4_and_ipv6_invocations_and_keeps_address_evidence(self):
        addresses = ["93.184.216.34", "2001:4860:4860::8888"]
        calls = []
        def tool(name, args, **_kwargs):
            calls.append((name, list(args)))
            if name == "nmap":
                ipv6 = "-6" in args
                addr = addresses[1] if ipv6 else addresses[0]
                family = "ipv6" if ipv6 else "ipv4"
                xml = f'<nmaprun><host><address addr="{addr}" addrtype="{family}"/><ports><port portid="443" protocol="tcp"><state state="open"/><service name="https"/></port></ports></host></nmaprun>'
                return {"status": "completed", "runtime": "mock", "output": xml, "error": ""}
            return {"status": "completed", "runtime": "mock", "output": "", "error": ""}
        scope = {"id": "0123456789ab", "type": "root_domain", "value": "example.test", "coverage": "exact", "coverage_reviewed": True, "authorization_status": "confirmed"}
        with patch("recondeck.scanner.resolve_public", return_value=addresses), \
                patch("recondeck.scanner.run_tool", side_effect=tool), \
                patch("recondeck.scanner._http_snapshot", return_value={"headers": {}, "cookies": [], "status": None, "error": "mock"}), \
                patch("recondeck.scanner.socket.create_connection", side_effect=TimeoutError("mock")), \
                patch("recondeck.scanner.collect_email_posture", return_value={"status": "completed", "queried_domain": "example.test", "detail": "mock"}):
            result = _run_domain_scan({"domain": "example.test"}, scope)
        nmap_args = [args for name, args in calls if name == "nmap"]
        self.assertEqual(len(nmap_args), 2)
        self.assertFalse(any("-6" in args for args in nmap_args if addresses[0] in args))
        self.assertTrue(any("-6" in args and addresses[1] in args for args in nmap_args))
        self.assertEqual({row["ip"] for row in result["ports"]}, set(addresses))
        self.assertEqual(result["modules"]["nmap"]["evaluated_addresses"], 2)

    @patch("recondeck.scanner.socket.create_connection", side_effect=TimeoutError("synthetic TLS timeout"))
    @patch("recondeck.scanner._http_snapshot", return_value={"headers": {}, "cookies": [], "status": None, "final_url": None, "error": "mocked"})
    @patch("recondeck.scanner.resolve_public", return_value=["93.184.216.34"])
    @patch("recondeck.scanner.run_tool")
    @patch("recondeck.scanner.collect_email_posture", return_value={"status": "completed", "queried_domain": "example.test", "collected_at": "now"})
    def test_out_of_scope_candidates_never_reach_dns_http_crawl_or_port_tools(self, _email, run_tool, resolve, _snapshot, _tls):
        scope = {"id": "0123456789ab", "type": "root_domain", "value": "example.test", "coverage": "exact", "coverage_reviewed": True, "authorization_status": "confirmed"}
        discoveries = {"example.test": {"hosts": ["api.example.test", "outside.attacker.test"], "modules": {"certificate_transparency": {"status": "completed"}, "subfinder": {"status": "completed"}}, "raw": {}}}
        plan = build_scan_plan([scope], discoveries)
        calls = []
        def mocked_tool(name, args, input_text="", **_kwargs):
            calls.append((name, args, input_text))
            if name == "dnsx":
                return {"status": "completed", "runtime": "mock", "output": '{"host":"outside.attacker.test","a":["93.184.216.99"]}\n', "error": ""}
            if name == "httpx":
                return {"status": "completed", "runtime": "mock", "output": '{"url":"https://outside.attacker.test","status_code":200}\n', "error": ""}
            if name == "katana":
                return {"status": "completed", "runtime": "mock", "output": '{"url":"https://outside.attacker.test","response":{"status":200}}\n', "error": ""}
            return {"status": "completed", "runtime": "mock", "output": "<nmaprun><host><ports/></host></nmaprun>", "error": ""}
        run_tool.side_effect = mocked_tool
        result = _run_domain_scan({"domain": "example.test"}, scope, authorization_plan=plan)
        resolve.assert_called_once_with("example.test")
        self.assertEqual(result["authorization_plan"]["authorized_hosts"], ["example.test"])
        self.assertTrue(any(row["host"] == "outside.attacker.test" and row["authorization_status"] == "excluded" for row in result["hosts"]))
        self.assertFalse(result.get("http_records"))
        self.assertFalse(result.get("pages"))
        self.assertTrue(all("outside.attacker.test" not in text for name, args, text in calls for text in [text, " ".join(args)]))


if __name__ == "__main__":
    unittest.main()

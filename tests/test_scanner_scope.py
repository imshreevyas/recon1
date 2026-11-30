import unittest
from email.message import Message
from unittest.mock import patch

from recondeck.scanner import _run_domain_scan, build_scan_plan, run_scan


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
        self.assertEqual(plan["counts"], {"discovered": 3, "authorized": 2, "excluded": 1, "active_hosts": 3})
        self.assertEqual(plan["scope_hosts"]["222222222222"], ["api.example.test"])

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

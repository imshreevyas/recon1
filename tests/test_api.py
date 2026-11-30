import json
from http.client import HTTPConnection
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from pathlib import Path
from urllib.request import Request, urlopen
from unittest.mock import patch

from recondeck import server, storage


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        data_dir = Path(self.temp.name) / "recondeck-data"
        self.patcher_server = patch.object(server, "DATA_DIR", data_dir)
        self.patcher_storage = patch.object(storage, "DATA_DIR", data_dir)
        self.patcher_server.start(); self.patcher_storage.start()
        self.addCleanup(self.patcher_server.stop); self.addCleanup(self.patcher_storage.stop)
        server.PREPARATIONS.clear()
        self.http = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        self.thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)
        self.base = f"http://127.0.0.1:{self.http.server_port}"

    def post(self, path, payload):
        request = Request(self.base + path, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}, method="POST")
        with urlopen(request, timeout=3) as response:
            return json.loads(response.read())

    def get(self, path):
        with urlopen(self.base + path, timeout=3) as response:
            return json.loads(response.read())

    def get_error(self, path):
        with self.assertRaises(HTTPError) as error:
            urlopen(self.base + path, timeout=3)
        return error.exception.code, json.loads(error.exception.read())

    def test_every_request_requires_a_local_host_header(self):
        port = self.http.server_port
        request = Request(self.base + "/api/state", headers={"Host": f"attacker.example:{port}"})
        with self.assertRaises(HTTPError) as rejected:
            urlopen(request, timeout=3)
        self.assertEqual(rejected.exception.code, 403)
        rejected.exception.close()

        request = Request(self.base + "/api/state", headers={"Host": f"localhost:{port}"})
        with urlopen(request, timeout=3) as response:
            self.assertEqual(response.status, 200)

        connection = HTTPConnection("127.0.0.1", port, timeout=3)
        self.addCleanup(connection.close)
        connection.putrequest("GET", "/api/state", skip_host=True)
        connection.endheaders()
        response = connection.getresponse()
        self.assertEqual(response.status, 403)
        response.read()

    def test_cross_origin_post_is_rejected_before_workspace_mutation(self):
        request = Request(self.base + "/api/targets", data=json.dumps({
            "name": "Should not be created", "domain": "example.test", "authorized": True
        }).encode(), headers={"Content-Type": "application/json", "Origin": "https://attacker.example"}, method="POST")
        with self.assertRaises(HTTPError) as rejected:
            urlopen(request, timeout=3)
        self.assertEqual(rejected.exception.code, 400)
        rejected.exception.close()
        self.assertEqual(self.get("/api/state")["targets"], [])

    def test_create_and_delete_scope_refresh_local_records(self):
        created = self.post("/api/targets", {"name": "Test target", "domain": "example.com", "authorized": True})
        target = created["target"]
        added = self.post(f"/api/targets/{target['id']}/scopes", {"type": "hostname", "value": "api.example.com", "authorized": False, "notes": "Pending review"})
        self.assertEqual(added["scope"]["authorization_status"], "pending")
        self.assertTrue((Path(self.temp.name) / "recondeck-data" / target["id"] / "target.json").exists())
        expired = self.post(f"/api/targets/{target['id']}/scopes", {"type": "hostname", "value": "old.example.com", "authorized": True, "expires_at": "2000-01-01"})["scope"]
        with self.assertRaises(HTTPError) as denied:
            self.post("/api/scan", {"target_id": target["id"], "scope_ids": [expired["id"]], "authorized": True})
        self.assertIn("expired", denied.exception.read().decode())
        self.post("/api/delete/target", {"target_id": target["id"], "confirm": True})
        self.assertFalse((Path(self.temp.name) / "recondeck-data" / target["id"]).exists())
        with urlopen(self.base + "/api/state", timeout=3) as response:
            state = json.loads(response.read())
        self.assertEqual(state["targets"], [])

    def test_scope_api_stores_explicit_wildcard_coverage(self):
        target = self.post("/api/targets", {"name": "Test target", "domain": "example.com", "authorized": True})["target"]
        added = self.post(f"/api/targets/{target['id']}/scopes", {"type": "wildcard", "value": "*.example.com", "authorized": True})["scope"]
        self.assertEqual(added["type"], "wildcard")
        self.assertEqual(added["value"], "*.example.com")
        self.assertEqual(added["coverage"], "wildcard")
        self.assertTrue(added["coverage_reviewed"])

    def test_legacy_scope_review_is_explicit_and_keeps_historical_snapshot(self):
        target = self.post("/api/targets", {"name": "Test target", "domain": "example.com", "authorized": True})["target"]
        scope = target["scopes"][0]
        scope.pop("coverage"); scope.pop("coverage_reviewed")
        target["recon_history"] = [{"id": "abcdef123456", "scopes": [dict(scope)]}]
        storage.write_target(target)
        storage.save_state({"targets": [target], "findings": [], "activity": []})
        scan_path = storage.target_folder(target["id"]) / "scans" / "abcdef123456.json"
        scan_path.parent.mkdir(parents=True, exist_ok=True)
        scan_contents = '{"session_id":"abcdef123456","scopes":[{"type":"root_domain","value":"example.com"}],"evidence":"keep"}'
        scan_path.write_text(scan_contents, encoding="utf-8")
        with self.assertRaises(HTTPError):
            self.post(f"/api/scopes/{scope['id']}/review", {"coverage": "wildcard", "authorized": False})
        reviewed = self.post(f"/api/scopes/{scope['id']}/review", {"coverage": "wildcard", "authorized": True})["target"]
        active_scope = reviewed["scopes"][0]
        self.assertEqual(active_scope["value"], "*.example.com")
        self.assertEqual(active_scope["coverage"], "wildcard")
        self.assertEqual(reviewed["recon_history"][0]["scopes"][0]["value"], "example.com")
        self.assertNotIn("coverage_reviewed", reviewed["recon_history"][0]["scopes"][0])
        self.assertEqual(scan_path.read_text(encoding="utf-8"), scan_contents)

    def test_scan_preparation_returns_counts_and_active_scan_binds_to_reviewed_hosts(self):
        target = self.post("/api/targets", {"name": "Test target", "domain": "example.test", "authorized": True})["target"]
        plan = {"counts": {"discovered": 2, "authorized": 0, "excluded": 2, "active_hosts": 1},
                "discovered_hosts": ["api.example.test", "outside.invalid"], "authorized_candidates": [],
                "excluded_candidates": ["api.example.test", "outside.invalid"], "authorized_hosts": ["example.test"],
                "scope_hosts": {target["default_scope_id"]: ["example.test"]},
                "active_requests": {"DNS resolution": 1, "HTTP probes": 1}, "discoveries": {}}
        with patch.object(server, "prepare_scan", return_value=plan):
            prepared = self.post("/api/scan/prepare", {"target_id": target["id"], "scan_type": "target", "authorized": True})
        self.assertEqual(prepared["counts"], plan["counts"])
        self.assertEqual(prepared["authorized_hosts"], ["example.test"])
        self.assertEqual(prepared["excluded_candidates"], ["api.example.test", "outside.invalid"])
        with self.assertRaises(HTTPError) as rejected:
            self.post("/api/scan", {"target_id": target["id"], "scan_type": "target", "authorized": True,
                                     "confirm_active_hosts": True, "preparation_id": prepared["preparation_id"],
                                     "active_hosts": ["api.example.test"]})
        self.assertIn("host list changed", rejected.exception.read().decode())

    def test_serves_the_updated_interface_from_local_server(self):
        with urlopen(self.base + "/", timeout=3) as response:
            html = response.read().decode()
        with urlopen(self.base + "/app.js", timeout=3) as response:
            script = response.read().decode()
        self.assertIn('id="scopeList"', html)
        self.assertIn('id="startup"', html)
        self.assertIn("function renderTerminal", script)

    def test_runtime_diagnostics_report_the_configured_project_and_data_directories(self):
        report = self.get("/api/diagnostics")
        self.assertEqual(Path(report["project_dir"]), Path(server.__file__).resolve().parent.parent)
        self.assertEqual(Path(report["data_dir"]), Path(self.temp.name, "recondeck-data").resolve())
        self.assertEqual(report["host"], "127.0.0.1")
        self.assertEqual(report["port"], server.PORT)
        self.assertGreater(report["pid"], 0)
        self.assertTrue(report["server_started_at"])

    def test_notes_api_writes_markdown_and_session_api_reads_a_saved_record(self):
        target = self.post("/api/targets", {"name": "Local test", "domain": "example.com", "authorized": True})["target"]
        note_list = self.get(f"/api/targets/{target['id']}/notes")
        self.assertEqual([note["name"] for note in note_list["notes"]], ["overview.md", "manual-recon.md", "endpoints.md"])
        created = self.post(f"/api/targets/{target['id']}/notes", {"name": "test-notes.md", "content": "persisted"})["note"]
        self.post(f"/api/targets/{target['id']}/notes/{created['id']}/save", {"content": "saved on server"})
        note_path = Path(self.temp.name) / "recondeck-data" / target["id"] / "notes" / f"{created['id']}.md"
        self.assertEqual(note_path.read_text(encoding="utf-8"), "saved on server")
        result = {"session_id": "abcdef123456", "scan_type": "scope", "scanned_at": "2026-01-01T00:00:00+00:00",
                  "started_at": "2025-12-31T23:59:00+00:00", "completed_at": "2026-01-01T00:00:00+00:00",
                  "status": "partial", "scopes": [target["scopes"][0]], "selected_scope_snapshots": [target["scopes"][0]],
                  "events": [{"module": "email_posture", "status": "observed", "detail": "MX evidence collected"}],
                  "modules": {"email_posture": {"status": "partial"}},
                  "email_posture": {"domain": "example.com", "mx": {"status": "observed", "records": ["mx.example.com"]}}}
        storage.save_scan(target, result)
        storage.write_target(target)
        storage.save_state({"targets": [target], "findings": [], "activity": []})
        session = self.get(f"/api/targets/{target['id']}/sessions/abcdef123456")
        self.assertEqual(session["scan_type"], "scope")
        self.assertEqual(session["selected_scope_snapshots"][0]["value"], "example.com")
        self.assertEqual(session["events"][0]["module"], "email_posture")
        self.assertEqual(session["email_posture"]["mx"]["records"], ["mx.example.com"])

    def test_missing_saved_session_and_note_file_return_clear_errors_without_rewriting_data(self):
        target = self.post("/api/targets", {"name": "Local test", "domain": "example.com", "authorized": True})["target"]
        target["recon_history"] = [{"id": "abcdef123456", "scan_type": "target", "status": "partial", "scopes": target["scopes"]}]
        storage.write_target(target)
        storage.save_state({"targets": [target], "findings": [], "activity": []})
        status, body = self.get_error(f"/api/targets/{target['id']}/sessions/abcdef123456")
        self.assertEqual(status, 404)
        self.assertIn("evidence file is missing", body["error"])
        self.assertEqual(body["code"], "SESSION_FILE_MISSING")
        self.assertEqual(storage.load_state()["targets"][0]["recon_history"], target["recon_history"])

        notes = storage.create_note(target["id"], "keep.md", "keep this")
        note_path = Path(self.temp.name) / "recondeck-data" / target["id"] / "notes" / f"{notes['id']}.md"
        index_path = note_path.parent / "index.json"
        saved_index = index_path.read_text(encoding="utf-8")
        note_path.unlink()
        status, body = self.get_error(f"/api/targets/{target['id']}/notes")
        self.assertEqual(status, 404)
        self.assertIn("Saved note file is missing", body["error"])
        self.assertEqual(body["code"], "NOTES_FILE_MISSING")
        self.assertEqual(index_path.read_text(encoding="utf-8"), saved_index)

    def test_session_route_accepts_legacy_history_session_id_alias(self):
        target = self.post("/api/targets", {"name": "Local test", "domain": "example.com", "authorized": True})["target"]
        result = {"session_id": "abcdef123456", "scan_type": "target", "status": "partial", "events": [], "modules": {}}
        storage.save_scan(target, result)
        row = target["recon_history"].pop()
        row["session_id"] = row.pop("id")
        target["recon_history"].append(row)
        storage.write_target(target)
        storage.save_state({"targets": [target], "findings": [], "activity": []})
        self.assertEqual(storage.load_state()["targets"][0]["recon_history"][0].get("session_id"), "abcdef123456")
        self.assertTrue((Path(self.temp.name) / "recondeck-data" / target["id"] / "scans" / "abcdef123456.json").exists())
        loaded = self.get(f"/api/targets/{target['id']}/sessions/abcdef123456")
        self.assertEqual(loaded["session_id"], "abcdef123456")

    def test_unreadable_saved_evidence_and_note_files_return_specific_errors(self):
        target = self.post("/api/targets", {"name": "Local test", "domain": "example.com", "authorized": True})["target"]
        result = {"session_id": "abcdef123456", "scan_type": "target", "status": "partial"}
        storage.save_scan(target, result)
        storage.write_target(target)
        storage.save_state({"targets": [target], "findings": [], "activity": []})
        session_path = Path(self.temp.name) / "recondeck-data" / target["id"] / "scans" / "abcdef123456.json"
        session_path.write_text("{broken", encoding="utf-8")
        status, body = self.get_error(f"/api/targets/{target['id']}/sessions/abcdef123456")
        self.assertEqual(status, 500)
        self.assertIn("could not be read", body["error"])

        note = storage.create_note(target["id"], "invalid.md", "valid")
        note_path = Path(self.temp.name) / "recondeck-data" / target["id"] / "notes" / f"{note['id']}.md"
        note_path.write_bytes(b"\xff")
        status, body = self.get_error(f"/api/targets/{target['id']}/notes")
        self.assertEqual(status, 500)
        self.assertIn("Notes are unavailable", body["error"])

    def test_scan_rejects_invalid_dkim_selector_input_before_queueing(self):
        target = self.post("/api/targets", {"name": "Local test", "domain": "example.com", "authorized": True})["target"]
        jobs_before = set(server.JOBS)
        request = Request(self.base + "/api/scan", data=json.dumps({
            "target_id": target["id"], "scan_type": "target", "authorized": True,
            "dkim_selectors": ["selector", "../outside"],
        }).encode(), headers={"Content-Type": "application/json"}, method="POST")
        with self.assertRaises(HTTPError) as rejected:
            urlopen(request, timeout=3)
        self.assertIn("DKIM selectors", rejected.exception.read().decode())
        self.assertEqual(set(server.JOBS), jobs_before)


if __name__ == "__main__":
    unittest.main()

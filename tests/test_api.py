import json
import io
import os
from http.client import HTTPConnection
import tempfile
import subprocess
import threading
import time
import unittest
import zipfile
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

    def test_container_bind_accepts_only_local_browser_hosts(self):
        port = self.http.server_port
        # Docker binds inside the container, while browser requests remain local.
        with patch.object(server, "HOST", "0.0.0.0"):
            request = Request(self.base + "/api/state",
                              headers={"Host": f"127.0.0.1:{port}"})
            with urlopen(request, timeout=3) as response:
                self.assertEqual(response.status, 200)

            payload = json.dumps({
                "name": "Container fixture",
                "domain": "example.invalid",
            }).encode()
            request = Request(
                self.base + "/api/targets",
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Origin": f"http://127.0.0.1:{port}",
                },
                method="POST",
            )
            with urlopen(request, timeout=3) as response:
                self.assertEqual(response.status, 200)

            request = Request(self.base + "/api/state",
                              headers={"Host": f"attacker.example:{port}"})
            with self.assertRaises(HTTPError) as rejected:
                urlopen(request, timeout=3)
            self.assertEqual(rejected.exception.code, 403)
            rejected.exception.close()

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
        self.assertEqual(target["scopes"][0]["authorization_status"], "pending")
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

    def test_workspace_backup_summary_and_reset_are_scoped_to_local_workspace(self):
        target = self.post("/api/targets", {"name": "Backup fixture", "domain": "example.test"})["target"]
        self.post(f"/api/targets/{target['id']}/notes", {"name": "fixture.md", "content": "synthetic"})
        summary = self.get("/api/workspace/summary")
        self.assertEqual(summary["projects"], 1)
        with urlopen(self.base + "/api/workspace/backup", timeout=3) as response:
            archive = zipfile.ZipFile(io.BytesIO(response.read()))
            self.assertIn(f"{target['id']}/target.json", archive.namelist())
            self.assertTrue(any(name.endswith("fixture.md") for name in archive.namelist()))
        with self.assertRaises(HTTPError):
            self.post("/api/workspace/reset", {"confirmation": "not exact"})
        self.post("/api/workspace/reset", {"confirmation": "RESET WORKSPACE"})
        self.assertEqual(self.get("/api/state")["targets"], [])
        self.assertFalse(storage.target_folder(target["id"]).exists())

    def test_scan_cancel_acknowledges_request_without_claiming_running_work_has_stopped(self):
        job_id = "c0ffee123456"
        event = threading.Event()
        server.JOBS[job_id] = {"id": job_id, "kind": "scan", "target_id": "0123456789ab", "state": "running", "events": []}
        server.JOB_CANCEL_EVENTS[job_id] = event
        try:
            response = self.post("/api/scan/cancel", {"id": job_id})
            self.assertEqual(response["state"], "cancelling")
            self.assertTrue(event.is_set())
            self.assertEqual(server.JOBS[job_id]["state"], "cancelling")
        finally:
            server.JOBS.pop(job_id, None); server.JOB_CANCEL_EVENTS.pop(job_id, None)

    def test_prepared_scan_can_be_cancelled_before_host_review(self):
        job_id = "c0ffee654321"
        server.JOBS[job_id] = {"id": job_id, "kind": "prepare", "target_id": "0123456789ab", "state": "awaiting_review", "events": []}
        server.PREPARATIONS[job_id] = {"target_id": "0123456789ab"}
        try:
            response = self.post("/api/scan/cancel", {"id": job_id})
            self.assertEqual(response["state"], "cancelled")
            self.assertNotIn(job_id, server.PREPARATIONS)
        finally:
            server.JOBS.pop(job_id, None); server.PREPARATIONS.pop(job_id, None)

    def test_workspace_reset_rejects_target_symlink_escape(self):
        target = self.post("/api/targets", {"name": "Link fixture", "domain": "example.test"})["target"]
        link = storage.target_folder(target["id"])
        outside = Path(self.temp.name) / "outside-workspace"
        outside.mkdir(); sentinel = outside / "keep.txt"; sentinel.write_text("preserve", encoding="utf-8")
        (link / "target.json").unlink(); link.rmdir()
        try:
            link.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("This Windows account cannot create directory symlinks for the synthetic escape test.")
        with self.assertRaises(HTTPError) as rejected:
            self.post("/api/workspace/reset", {"confirmation": "RESET WORKSPACE"})
        self.assertEqual(rejected.exception.code, 400)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "preserve")

    def test_workspace_reset_rejects_windows_junction_escape(self):
        if os.name != "nt":
            self.skipTest("Windows directory junction behavior is only applicable on Windows.")
        target = self.post("/api/targets", {"name": "Junction fixture", "domain": "example.test"})["target"]
        folder = storage.target_folder(target["id"])
        outside = Path(self.temp.name) / "junction-outside"
        outside.mkdir()
        sentinel = outside / "keep.txt"
        sentinel.write_text("preserve", encoding="utf-8")
        (folder / "target.json").unlink()
        folder.rmdir()
        linked = subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(folder), str(outside)],
            capture_output=True, text=True, timeout=5,
        )
        if linked.returncode != 0:
            self.skipTest(f"Windows did not permit a harmless junction fixture: {linked.stderr or linked.stdout}")
        with self.assertRaises(HTTPError) as rejected:
            self.post("/api/workspace/reset", {"confirmation": "RESET WORKSPACE"})
        self.assertEqual(rejected.exception.code, 400)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "preserve")

    def test_workspace_reset_rejects_active_preparation_and_active_execution(self):
        target = self.post("/api/targets", {"name": "Active reset fixture", "domain": "example.test"})["target"]
        sentinel = storage.target_folder(target["id"]) / "keep.txt"
        sentinel.write_text("preserve", encoding="utf-8")
        jobs = {
            "c0ffee000001": {"id": "c0ffee000001", "kind": "prepare", "target_id": target["id"], "state": "running"},
            "c0ffee000002": {"id": "c0ffee000002", "kind": "scan", "target_id": target["id"], "state": "running"},
        }
        server.JOBS.update(jobs)
        try:
            for job_id in jobs:
                request = Request(self.base + "/api/workspace/reset", data=json.dumps({"confirmation": "RESET WORKSPACE"}).encode(),
                                  headers={"Content-Type": "application/json"}, method="POST")
                with self.assertRaises(HTTPError) as rejected:
                    urlopen(request, timeout=3)
                self.assertEqual(rejected.exception.code, 400)
                self.assertIn("scan is queued or running", rejected.exception.read().decode())
                jobs[job_id]["state"] = "completed"
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "preserve")
            self.assertEqual(self.get("/api/state")["targets"][0]["id"], target["id"])
        finally:
            for job_id in jobs:
                server.JOBS.pop(job_id, None)

    def test_workspace_reset_unlinks_file_symlink_without_touching_external_sentinel(self):
        target = self.post("/api/targets", {"name": "File link fixture", "domain": "example.test"})["target"]
        outside = Path(self.temp.name) / "outside-file.txt"
        outside.write_text("preserve", encoding="utf-8")
        link = storage.target_folder(target["id"]) / "external-link.txt"
        try:
            link.symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("This account cannot create a synthetic file symlink.")
        self.post("/api/workspace/reset", {"confirmation": "RESET WORKSPACE"})
        self.assertFalse(link.exists())
        self.assertEqual(outside.read_text(encoding="utf-8"), "preserve")

    def test_workspace_reset_waits_for_backup_snapshot_to_finish(self):
        target = self.post("/api/targets", {"name": "Backup overlap fixture", "domain": "example.test"})["target"]
        entered = threading.Event()
        release = threading.Event()
        reset_done = threading.Event()
        backup_result = []
        reset_result = []
        real_zipfile = zipfile.ZipFile

        def wait_for_backup_lock(*args, **kwargs):
            entered.set()
            if not release.wait(5):
                raise TimeoutError("synthetic backup gate timed out")
            return real_zipfile(*args, **kwargs)

        def download_backup():
            try:
                with urlopen(self.base + "/api/workspace/backup", timeout=5) as response:
                    backup_result.append(response.read())
            except Exception as error:
                backup_result.append(error)

        def reset_workspace():
            try:
                reset_result.append(self.post("/api/workspace/reset", {"confirmation": "RESET WORKSPACE"}))
            except Exception as error:
                reset_result.append(error)
            finally:
                reset_done.set()

        with patch.object(server.zipfile, "ZipFile", side_effect=wait_for_backup_lock):
            backup_thread = threading.Thread(target=download_backup)
            backup_thread.start()
            self.assertTrue(entered.wait(3), "backup did not enter its serialized section")
            reset_thread = threading.Thread(target=reset_workspace)
            reset_thread.start()
            self.assertFalse(reset_done.wait(.1), "reset overlapped the in-progress backup snapshot")
            release.set()
            backup_thread.join(5); reset_thread.join(5)
        self.assertFalse(backup_thread.is_alive())
        self.assertFalse(reset_thread.is_alive())
        self.assertIsInstance(reset_result[0], dict)
        self.assertIsInstance(backup_result[0], bytes)
        with zipfile.ZipFile(io.BytesIO(backup_result[0])) as archive:
            self.assertIn(f"{target['id']}/target.json", archive.namelist())
        self.assertEqual(self.get("/api/state")["targets"], [])

    def test_scope_api_stores_explicit_wildcard_coverage(self):
        target = self.post("/api/targets", {"name": "Test target", "domain": "example.com", "authorized": True})["target"]
        added = self.post(f"/api/targets/{target['id']}/scopes", {"type": "wildcard", "value": "*.example.com", "authorized": True})["scope"]
        self.assertEqual(added["type"], "wildcard")
        self.assertEqual(added["value"], "*.example.com")
        self.assertEqual(added["coverage"], "wildcard")
        self.assertTrue(added["coverage_reviewed"])

    def test_project_creation_persists_metadata_without_authorizing_initial_scope_and_allows_exclusions(self):
        target = self.post("/api/targets", {"name": "Metadata fixture", "scope_type": "hostname",
            "scope_value": "www.example.test", "description": "Synthetic fixture",
            "program_url": "https://example.test/policy", "program_ref": "program-123",
            "authorization_notes": "Review policy before use", "authorized": True})["target"]
        self.assertEqual(target["description"], "Synthetic fixture")
        self.assertEqual(target["program_url"], "https://example.test/policy")
        self.assertEqual(target["scopes"][0]["authorization_status"], "pending")
        self.assertEqual(target["domain"], "www.example.test")
        excluded = self.post(f"/api/targets/{target['id']}/scopes", {"type": "hostname",
            "value": "www.example.test", "excluded": True})["scope"]
        self.assertTrue(excluded["excluded"])
        self.assertEqual(excluded["authorization_status"], "excluded")
        with self.assertRaises(HTTPError):
            self.post(f"/api/targets/{target['id']}/scopes", {"type": "hostname",
                "value": "www.example.test", "excluded": True})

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
        self.post(f"/api/scopes/{target['default_scope_id']}/confirm", {"authorized": True})
        plan = {"counts": {"discovered": 2, "authorized": 0, "excluded": 2, "active_hosts": 1},
                "discovered_hosts": ["api.example.test", "outside.invalid"], "authorized_candidates": [],
                "excluded_candidates": ["api.example.test", "outside.invalid"], "authorized_hosts": ["example.test"],
                "scope_hosts": {target["default_scope_id"]: ["example.test"]},
                "active_requests": {"DNS resolution": 1, "HTTP probes": 1}, "discoveries": {}}
        with patch.object(server, "prepare_scan", return_value=plan):
            queued = self.post("/api/scan/prepare", {"target_id": target["id"], "scan_type": "target", "authorized": True})
            import time
            deadline = time.time() + 3
            while time.time() < deadline:
                prepared_job = self.get(f"/api/scan/prepare/job?id={queued['id']}")
                if prepared_job.get("state") == "awaiting_review": break
                if prepared_job.get("state") == "failed": self.fail(prepared_job.get("error"))
                time.sleep(.02)
            self.assertEqual(prepared_job.get("state"), "awaiting_review")
        prepared = prepared_job["result"]
        self.assertEqual(prepared["counts"], plan["counts"])
        self.assertEqual(prepared["authorized_hosts"], ["example.test"])
        self.assertEqual(prepared["excluded_candidates"], ["api.example.test", "outside.invalid"])
        with self.assertRaises(HTTPError) as rejected:
            self.post("/api/scan", {"target_id": target["id"], "scan_type": "target", "authorized": True,
                                     "confirm_active_hosts": True, "preparation_id": prepared["preparation_id"],
                                     "active_hosts": ["api.example.test"]})
        self.assertIn("host list changed", rejected.exception.read().decode())

    def test_scope_edit_invalidates_authorization_and_stale_review_cannot_start_scan(self):
        target = self.post("/api/targets", {"name": "Stale review fixture", "domain": "example.test"})["target"]
        scope = self.post(f"/api/scopes/{target['default_scope_id']}/confirm", {"authorized": True})["target"]["scopes"][0]
        prep_id = "face12345678"
        server.PREPARATIONS[prep_id] = {
            "target_id": target["id"], "scan_type": "target", "scopes": [dict(scope)], "exclusions": [],
            "plan": {"authorized_hosts": ["example.test"]}, "expires_at": time.time() + 60,
        }
        try:
            edited = self.post(f"/api/scopes/{scope['id']}/edit", {
                "type": "hostname", "value": "changed.example.test", "authorized": False,
            })["target"]
            self.assertEqual(edited["scopes"][0]["authorization_status"], "pending")
            self.post(f"/api/scopes/{scope['id']}/confirm", {"authorized": True})
            with self.assertRaises(HTTPError) as rejected:
                self.post("/api/scan", {
                    "target_id": target["id"], "scan_type": "target", "authorized": True,
                    "confirm_active_hosts": True, "preparation_id": prep_id, "active_hosts": ["example.test"],
                })
            self.assertIn("scope selection changed", rejected.exception.read().decode())
            self.assertEqual(self.get("/api/state")["targets"][0]["recon_history"], [])
        finally:
            server.PREPARATIONS.pop(prep_id, None)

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

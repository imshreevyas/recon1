import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from recondeck import storage
from recondeck.sessions import result_for_scope, select_scan_scopes


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.target = {"id": "a1b2c3d4e5f6", "default_scope_id": "111111111111", "scopes": [
            {"id": "111111111111", "type": "root_domain", "value": "example.test", "coverage": "exact", "coverage_reviewed": True, "authorization_status": "confirmed"},
            {"id": "222222222222", "type": "hostname", "value": "api.example.test", "authorization_status": "confirmed"},
        ]}

    def test_target_scan_is_pinned_to_the_saved_default_not_checked_scope_ids(self):
        chosen = select_scan_scopes(self.target, "target", ["222222222222"], lambda scope: False)
        self.assertEqual([scope["id"] for scope in chosen], ["111111111111"])

    def test_scope_scan_uses_only_explicit_selection_and_enforces_authorization(self):
        chosen = select_scan_scopes(self.target, "scope", ["222222222222"], lambda scope: False)
        self.assertEqual([scope["value"] for scope in chosen], ["api.example.test"])
        with self.assertRaises(ValueError):
            select_scan_scopes(self.target, "scope", ["111111111111", "111111111111"], lambda scope: False)
        with self.assertRaises(ValueError):
            select_scan_scopes(self.target, "scope", ["222222222222"], lambda scope: True)

    def test_ambiguous_legacy_root_scope_requires_coverage_review(self):
        legacy = {**self.target, "scopes": [{"id": "111111111111", "type": "root_domain", "value": "example.test", "authorization_status": "confirmed"}]}
        legacy["default_scope_id"] = "111111111111"
        with self.assertRaisesRegex(ValueError, "Review exact or wildcard coverage"):
            select_scan_scopes(legacy, "target", [], lambda scope: False)

    def test_session_scope_filter_returns_saved_subresult_without_changing_session(self):
        session = {"session_id": "abcdef123456", "scope_results": [
            {"scopes": [{"id": "111111111111", "value": "example.test"}], "hosts": ["one"]},
            {"scopes": [{"id": "222222222222", "value": "api.example.test"}], "hosts": ["two"]},
        ]}
        original = deepcopy(session)
        self.assertEqual(result_for_scope(session, "222222222222")["hosts"], ["two"])
        self.assertIs(result_for_scope(session, "all"), session)
        self.assertIsNone(result_for_scope(session, "333333333333"))
        self.assertEqual(session, original)

    def test_session_scope_filter_returns_none_when_no_subresult_matches_scope(self):
        session = {"scopes": [{"id": "222222222222", "value": "api.example.test"}], "scope_results": [
            {"scopes": [{"id": "111111111111", "value": "example.test"}], "hosts": ["one"]},
        ]}
        self.assertIsNone(result_for_scope(session, "222222222222"))

    def test_saved_scan_session_metadata_is_persisted_with_result_and_history(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(storage, "DATA_DIR", Path(temp)):
            target = {**self.target, "recon_history": [], "recon": None}
            result = {"session_id": "abcdef123456", "scan_type": "target", "scanned_at": "done",
                      "started_at": "start", "completed_at": "done", "status": "partial",
                      "scopes": [self.target["scopes"][0]], "selected_scope_snapshots": [self.target["scopes"][0]],
                      "email_posture": {"queried_domain": "example.test", "status": "completed",
                                        "mx": {"status": "observed", "records": ["10 mx.example.test"]},
                                        "raw_response_hex": "abcd"},
                      "modules": {"email_posture": {"status": "completed"}}, "events": [{"status": "not_run"}]}
            ref = storage.save_scan(target, result)
            saved = (Path(temp) / target["id"] / "scans" / "abcdef123456.json").read_text(encoding="utf-8")
            self.assertEqual(ref["scan_type"], "target")
            self.assertIn('"selected_scope_snapshots"', saved)
            self.assertIn('"events"', saved)
            self.assertIn('"email_posture"', saved)
            self.assertIn("mx.example.test", saved)

    def test_stale_or_failed_session_can_be_saved_without_replacing_latest_good_result(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(storage, "DATA_DIR", Path(temp)):
            previous = {"scanned_at": "previous", "status": "completed"}
            target = {**self.target, "recon_history": [], "recon": previous}
            storage.save_scan(target, {"session_id": "abcdef123456", "scan_type": "scope", "scanned_at": "stale",
                                       "status": "stale", "scopes": [], "events": []}, update_current=False)
            self.assertEqual(target["recon"], previous)


if __name__ == "__main__":
    unittest.main()

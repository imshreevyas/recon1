import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from recondeck import storage


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.data = Path(self.temp.name) / "recondeck-data"
        self.data.mkdir()

    def test_legacy_target_scope_id_is_stable_and_data_is_retained(self):
        with patch.object(storage, "DATA_DIR", self.data):
            folder = self.data / "a1b2c3d4e5f6"
            folder.mkdir()
            target = {"id": folder.name, "name": "Legacy", "domain": "example.com", "recon": {"status": "partial"}}
            (folder / "target.json").write_text(json.dumps(target), encoding="utf-8")
            (folder / "findings.json").write_text("[]", encoding="utf-8")
            (self.data / "workspace.json").write_text(json.dumps({"targets": [target], "findings": [], "activity": []}), encoding="utf-8")
            one, two = storage.load_state(), storage.load_state()
            self.assertEqual(one["targets"][0]["scopes"][0]["id"], two["targets"][0]["scopes"][0]["id"])
            self.assertEqual(one["targets"][0]["recon"], {"status": "partial"})
            self.assertEqual(one["targets"][0]["scopes"][0]["value"], "example.com")
            self.assertNotIn("coverage_reviewed", one["targets"][0]["scopes"][0])
            self.assertEqual(json.loads((folder / "target.json").read_text(encoding="utf-8")), target)

    def test_falls_back_to_original_per_target_files(self):
        with patch.object(storage, "DATA_DIR", self.data):
            folder = self.data / "a1b2c3d4e5f6"
            folder.mkdir()
            (folder / "target.json").write_text(json.dumps({"id": folder.name, "domain": "example.com", "name": "old"}), encoding="utf-8")
            (folder / "findings.json").write_text("[]", encoding="utf-8")
            state = storage.load_state()
            self.assertEqual(state["targets"][0]["name"], "old")
            self.assertEqual(len(state["targets"][0]["scopes"]), 1)

    def test_delete_target_rejects_traversal(self):
        with patch.object(storage, "DATA_DIR", self.data):
            with self.assertRaises(ValueError):
                storage.delete_target({"targets": [], "findings": []}, "../../outside")
            self.assertTrue(self.data.exists())

    def test_delete_target_removes_only_target_folder_and_findings(self):
        with patch.object(storage, "DATA_DIR", self.data):
            target_id = "a1b2c3d4e5f6"
            (self.data / target_id).mkdir()
            state = {"targets": [{"id": target_id}], "findings": [{"id": "1", "target_id": target_id}, {"id": "2", "target_id": "other"}]}
            storage.delete_target(state, target_id)
            self.assertFalse((self.data / target_id).exists())
            self.assertEqual(state["targets"], [])
            self.assertEqual(state["findings"], [{"id": "2", "target_id": "other"}])

    def test_delete_scan_validates_record_id_and_keeps_older_result(self):
        with patch.object(storage, "DATA_DIR", self.data):
            target_id = "a1b2c3d4e5f6"
            target = {"id": target_id, "recon": None, "recon_history": []}
            first = storage.save_scan(target, {"scanned_at": "first", "status": "partial"})
            second = storage.save_scan(target, {"scanned_at": "second", "status": "completed"})
            storage.delete_scan(target, second["id"])
            self.assertEqual(target["recon"]["scanned_at"], "first")
            self.assertEqual([item["id"] for item in target["recon_history"]], [first["id"]])
            with self.assertRaises(ValueError):
                storage.delete_scan(target, "../../outside")

    def test_saved_session_reads_canonical_and_legacy_layouts_without_mutating_target(self):
        with patch.object(storage, "DATA_DIR", self.data):
            target_id = "a1b2c3d4e5f6"
            mail_evidence = {"domain": "example.com", "mx": {"status": "observed", "records": ["mx.example.com"]}}
            canonical = {"session_id": "abcdef123456", "scan_type": "target", "status": "partial",
                         "events": [{"module": "email_posture", "status": "observed"}],
                         "modules": {"email_posture": {"status": "partial"}}, "email_posture": mail_evidence}
            target = {"id": target_id, "recon_history": [{"id": "abcdef123456", "scan_type": "target", "status": "partial"}]}
            folder = self.data / target_id
            (folder / "scans").mkdir(parents=True)
            (folder / "scans" / "abcdef123456.json").write_text(json.dumps(canonical), encoding="utf-8")
            original = json.loads(json.dumps(target))
            self.assertEqual(storage.load_scan_session(target, "abcdef123456"), canonical)
            self.assertEqual(target, original)

            legacy = {"session_id": "123456abcdef", "scan_type": "scope", "status": "completed", "events": []}
            target["recon_history"].append({"session_id": "123456abcdef", "scan_type": "scope"})
            (folder / "123456abcdef.json").write_text(json.dumps(legacy), encoding="utf-8")
            self.assertEqual(storage.load_scan_session(target, "123456abcdef"), legacy)

            embedded = {"session_id": "fedcba654321", "scan_type": "scope", "scanned_at": "2026-01-01", "status": "empty"}
            target["recon_history"].append({"id": "fedcba654321", "scan_type": "scope", "scanned_at": "2026-01-01"})
            target["recon"] = embedded
            self.assertEqual(storage.load_scan_session(target, "fedcba654321"), embedded)
            self.assertEqual(storage.load_scan_session(target, "fedcba654321")["status"], "empty")

    def test_missing_saved_session_is_clear_and_unknown_ids_do_not_mutate_history(self):
        with patch.object(storage, "DATA_DIR", self.data):
            target = {"id": "a1b2c3d4e5f6", "recon_history": [{"id": "abcdef123456"}]}
            original = json.loads(json.dumps(target))
            with self.assertRaisesRegex(FileNotFoundError, "not found"):
                storage.load_scan_session(target, "111111111111")
            with self.assertRaisesRegex(FileNotFoundError, "file is missing"):
                storage.load_scan_session(target, "abcdef123456")
            self.assertEqual(target, original)

    def test_notes_are_per_target_file_backed_and_starters_do_not_replace_existing_markdown(self):
        with patch.object(storage, "DATA_DIR", self.data):
            target_id = "a1b2c3d4e5f6"
            folder = self.data / target_id / "notes"
            folder.mkdir(parents=True)
            (folder / "field-log.md").write_text("preserve this content", encoding="utf-8")
            first = storage.list_notes(target_id)
            self.assertEqual(len(first["notes"]), 1)
            self.assertEqual(first["notes"][0]["content"], "preserve this content")
            storage.save_note(target_id, first["notes"][0]["id"], "updated without moving the original file")
            self.assertEqual((folder / "field-log.md").read_text(encoding="utf-8"), "updated without moving the original file")
            # A subsequent request is stable and does not add starter files.
            again = storage.list_notes(target_id)
            self.assertEqual([n["id"] for n in first["notes"]], [n["id"] for n in again["notes"]])
            self.assertEqual(len(list(folder.glob("*.md"))), 1)

    def test_note_create_save_rename_and_legacy_import_are_idempotent(self):
        with patch.object(storage, "DATA_DIR", self.data):
            target_id = "a1b2c3d4e5f6"
            started = storage.list_notes(target_id)
            self.assertEqual([note["name"] for note in started["notes"]], ["overview.md", "manual-recon.md", "endpoints.md"])
            note = storage.create_note(target_id, "private notes", "draft")
            storage.save_note(target_id, note["id"], "saved to file")
            storage.rename_note(target_id, note["id"], "field notes.md")
            legacy = [{"id": "old-browser-id", "name": "overview.md", "content": "browser backup"}]
            imported = storage.import_legacy_notes(target_id, legacy)
            imported_again = storage.import_legacy_notes(target_id, legacy)
            self.assertEqual(imported["legacy_imported"], imported_again["legacy_imported"])
            self.assertEqual(len(imported["notes"]), len(imported_again["notes"]))
            contents = {item["name"]: item["content"] for item in imported_again["notes"]}
            self.assertEqual(contents["field notes.md"], "saved to file")
            self.assertEqual(contents["overview (imported).md"], "browser backup")
            self.assertTrue((self.data / target_id / "notes" / f"{note['id']}.md").is_file())

    def test_note_names_and_ids_cannot_escape_target_folder(self):
        with patch.object(storage, "DATA_DIR", self.data):
            target_id = "a1b2c3d4e5f6"
            storage.list_notes(target_id)
            with self.assertRaises(ValueError):
                storage.create_note(target_id, "../outside.md", "no")
            with self.assertRaises(ValueError):
                storage.save_note(target_id, "../../outside", "no")
            self.assertFalse((Path(self.temp.name) / "outside.md").exists())

    def test_missing_note_file_is_reported_without_rewriting_index_or_losing_other_notes(self):
        with patch.object(storage, "DATA_DIR", self.data):
            target_id = "a1b2c3d4e5f6"
            kept = storage.create_note(target_id, "keep.md", "keep")
            missing = storage.create_note(target_id, "missing.md", "recoverable elsewhere")
            folder = self.data / target_id / "notes"
            index_path = folder / "index.json"
            index_before = index_path.read_text(encoding="utf-8")
            (folder / f"{missing['id']}.md").unlink()
            with self.assertRaisesRegex(FileNotFoundError, "Saved note file is missing"):
                storage.list_notes(target_id)
            self.assertEqual(index_path.read_text(encoding="utf-8"), index_before)
            self.assertEqual((folder / f"{kept['id']}.md").read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()

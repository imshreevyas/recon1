import unittest
import re
from pathlib import Path


class UIStateTests(unittest.TestCase):
    def test_frontend_dom_references_navigation_and_css_imports_resolve(self):
        root = Path(__file__).parents[1]
        html = (root / "web" / "index.html").read_text(encoding="utf-8")
        source = (root / "web" / "app.js").read_text(encoding="utf-8")
        css_entry = (root / "web" / "styles.css").read_text(encoding="utf-8")
        ids = set(re.findall(r'\bid="([^"]+)"', html))
        referenced = set(re.findall(r'\$\("([^"]+)"\)', source))
        self.assertFalse(referenced - ids, f"Missing HTML IDs: {sorted(referenced - ids)}")
        views = set(re.findall(r'<section class="[^"]*view[^"]*" id="([^"]+)"', html))
        nav = set(re.findall(r'data-view="([^"]+)"', html))
        self.assertFalse(nav - views, f"Navigation references missing views: {sorted(nav - views)}")
        imports = re.findall(r'@import\s+url\("/css/([^"]+)"\)', css_entry)
        self.assertTrue(imports)
        self.assertTrue(all((root / "web" / "css" / path).is_file() for path in imports))

    def test_work_actions_guard_duplicate_submissions_and_refresh(self):
        source = (Path(__file__).parents[1] / "web" / "app.js").read_text(encoding="utf-8")
        self.assertIn('if (scanBusy || scanPreparation) return;', source)
        self.assertIn('$("targetScanButton").disabled = scanBusy || !!scanPreparation', source)
        self.assertIn('$("scopeScanButton").disabled = scanBusy || !!scanPreparation', source)
        self.assertIn('finally { scanBusy = false; updateScopeChoices();', source)
        self.assertIn('await refresh()', source)

    def test_imported_and_scanner_content_is_escaped_before_html_render(self):
        source = (Path(__file__).parents[1] / "web" / "app.js").read_text(encoding="utf-8")
        self.assertIn('function esc(value = "")', source)
        self.assertIn('esc(program.policy_text || "No policy text extracted")', source)
        self.assertIn('esc(value || "No raw output")', source)
        self.assertIn('function renderRawOutput(value) { return esc(value || "No raw output"); }', source)
        self.assertIn('${renderRawOutput(rawText)}', source)

    def test_scan_session_selection_and_notes_adapter_are_distinct_and_file_backed(self):
        root = Path(__file__).parents[1]
        source = (root / "web" / "app.js").read_text(encoding="utf-8")
        html = (root / "web" / "index.html").read_text(encoding="utf-8")
        adapter = (root / "web" / "notes-store.js").read_text(encoding="utf-8")
        self.assertIn('id="sessionSelect"', html)
        self.assertIn('id="resultScopeSelect"', html)
        self.assertIn('startScan(\'target\')', html)
        self.assertIn('startScan(\'scope\')', html)
        self.assertIn("/sessions/${sessionId}", source)
        self.assertIn("importLegacy", adapter)
        self.assertNotIn("function write(targetId", adapter)

    def test_scope_ui_explains_exact_and_wildcard_coverage_and_requires_host_list_review(self):
        root = Path(__file__).parents[1]
        source = (root / "web" / "app.js").read_text(encoding="utf-8")
        html = (root / "web" / "index.html").read_text(encoding="utf-8")
        self.assertIn('value="root_domain">Exact domain', html)
        self.assertIn('value="wildcard">Wildcard subdomains', html)
        self.assertIn("Exact host/domain covers only that name", html)
        self.assertIn('api("/api/scan/prepare"', source)
        self.assertIn('id="scanAuthorizedHosts"', html)
        self.assertIn('id="scanExcludedHosts"', html)
        self.assertIn('id="confirmActiveHosts"', html)
        self.assertIn('api("/api/scan", { target_id: targetId, scan_type: prep.scan_type', source)
        self.assertIn('function scopeSnapshotLabel(scope)', source)
        self.assertIn('Legacy root-domain scope (coverage unclear)', source)

    def test_saved_history_opens_the_selected_console_session_and_deduplicates_failed_loads(self):
        root = Path(__file__).parents[1]
        source = (root / "web" / "app.js").read_text(encoding="utf-8")
        html = (root / "web" / "index.html").read_text(encoding="utf-8")
        self.assertIn('onclick="selectSession(\'${scanId}\')"', source)
        self.assertIn('function selectSession(id)', source)
        select_handler = source.split("function selectSession(id)", 1)[1].split("function renderEvidence()", 1)[0]
        self.assertIn('showView("home")', select_handler)
        self.assertIn("function sessionIdFor(row)", source)
        self.assertIn("/api/targets/${targetId}/sessions/${sessionId}", source)
        self.assertIn("failedSessionKey !== sessionKey", source)
        self.assertIn("loadingSessionKey !== sessionKey", source)
        self.assertIn('id="sessionSelect"', html)
        self.assertIn('$("sessionSelect").addEventListener("change", () => { selectedSessionId = $("sessionSelect").value', source)

    def test_notes_load_error_is_visible_and_retry_is_explicit(self):
        root = Path(__file__).parents[1]
        source = (root / "web" / "app.js").read_text(encoding="utf-8")
        html = (root / "web" / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="retryNotesButton"', html)
        self.assertIn("noteLoadFailedContext === targetId", source)
        self.assertIn('Saved note file missing: ${error.message}', source)
        self.assertIn('Notes request failed: ${error.message}', source)
        self.assertIn('renderNotesForTarget(true)', source)

    def test_notes_remain_editable_and_saves_are_debounced_serialized_and_retryable(self):
        root = Path(__file__).parents[1]
        source = (root / "web" / "app.js").read_text(encoding="utf-8")
        autosave = (root / "web" / "notes-autosave.js").read_text(encoding="utf-8")
        html = (root / "web" / "index.html").read_text(encoding="utf-8")
        self.assertIn('/notes-autosave.js', html)
        self.assertIn('noteAutosaver.edit(noteKey(note), note.content)', source)
        self.assertIn('noteAutosaver.flush(noteKey(note))', source)
        self.assertIn('noteAutosaver.retry(key)', source)
        self.assertIn('$("notesEditor").disabled = !note;', source)
        self.assertNotIn('$("notesEditor").disabled = !note || noteSaving', source)
        self.assertIn('this.delay', autosave)
        self.assertIn('note.runner', autosave)
        self.assertIn('note.version === version', autosave)
        self.assertIn('this.setState(key, note, "failed", error, content)', autosave)
        self.assertIn('id="retrySaveButton"', html)
        self.assertIn('noteAutosaver.status(key).state', source)
        self.assertNotIn('if (noteTimer) persistNotes()', source)

    def test_utility_icons_have_accessible_names_and_scope_delete_explains_impact(self):
        root = Path(__file__).parents[1]
        source = (root / "web" / "app.js").read_text(encoding="utf-8")
        html = (root / "web" / "index.html").read_text(encoding="utf-8")
        buttons = re.findall(r'<button\b[^>]*class="[^"]*icon-button[^"]*"[^>]*>', html)
        self.assertGreaterEqual(len(buttons), 8)
        self.assertTrue(all('aria-label=' in button and 'title=' in button for button in buttons))
        self.assertIn('aria-label="Edit scope ${esc(scope.value)}" title="Edit scope"', source)
        self.assertIn('aria-label="Delete scope ${esc(scope.value)}" title="Delete scope"', source)
        self.assertIn('It is the current default scope.', source)
        self.assertIn('saved scope snapshots and evidence will remain', source)
        self.assertIn('Permanently delete ${note.name}', source)

    def test_report_uses_an_explicit_saved_session_and_readable_escaped_builder(self):
        root = Path(__file__).parents[1]
        source = (root / "web" / "app.js").read_text(encoding="utf-8")
        html = (root / "web" / "index.html").read_text(encoding="utf-8")
        report = (root / "web" / "report.js").read_text(encoding="utf-8")
        self.assertIn('id="reportSession"', html)
        self.assertIn('id="includeReportRaw" type="checkbox"', html)
        self.assertIn('api(`/api/targets/${target.id}/sessions/${sessionId}`)', source)
        self.assertIn('window.ReconDeckReport.buildReportHtml', source)
        self.assertIn('redactReportData(session)', report)
        self.assertIn('JSON.stringify(redactReportData(session), null, 2)', report)
        self.assertIn('scan time', report.lower())
        self.assertIn('Module coverage', report)
        self.assertIn('Email Posture', report)
        self.assertIn('Reviewed findings', report)
        self.assertIn('table-header-group', report)
        self.assertIn('page-break-inside:avoid', report)

    def test_console_uses_focused_evidence_tabs_resizable_notes_and_runtime_diagnostics(self):
        root = Path(__file__).parents[1]
        source = (root / "web" / "app.js").read_text(encoding="utf-8")
        html = (root / "web" / "index.html").read_text(encoding="utf-8")
        panels_css = (root / "web" / "css" / "panels.css").read_text(encoding="utf-8")
        css = (root / "web" / "css" / "responsive.css").read_text(encoding="utf-8")
        self.assertIn('data-evidence-tab="overview"', html)
        self.assertIn('data-evidence-tab="hosts"', html)
        self.assertIn('data-evidence-tab="web"', html)
        self.assertIn('data-evidence-tab="email"', html)
        self.assertIn('data-evidence-tab="events"', html)
        self.assertIn('data-evidence-tab="findings"', html)
        self.assertIn('id="notesWidth" type="range"', html)
        self.assertIn('id="notesCollapseButton"', html)
        self.assertIn('id="retrySessionButton"', html)
        self.assertIn('api("/api/diagnostics")', source)
        self.assertIn("localStorage.setItem(\"recondeck.console.notes-width\"", source)
        self.assertIn("data-evidence-view", source)
        self.assertIn(".recon-workspace { display: grid;", panels_css)
        self.assertIn(".evidence-tabs { display: flex; min-width: 0; min-height: 34px;", panels_css)
        self.assertIn(".console-grid { height: auto; grid-template-columns: 1fr; }", css)
        self.assertIn(".console-grid, .console-grid.notes-collapsed { grid-template-columns: minmax(0, 1fr); }", css)
        self.assertIn(".evidence-grid, .evidence-grid.single-grid { grid-template-columns: minmax(0, 1fr);", css)

    def test_legacy_session_metadata_and_missing_data_are_not_filled_with_false_defaults(self):
        source = (Path(__file__).parents[1] / "web" / "app.js").read_text(encoding="utf-8")
        self.assertIn('function scanTypeLabel(value) { return value === "target" ? "Target scan" : value === "scope" ? "Scope scan" : "Scan type not recorded"; }', source)
        self.assertIn('Saved evidence file is missing. The history record is preserved.', source)
        self.assertIn('Not collected in this saved session. Its saved JSON has no Email Posture result.', source)
        self.assertIn('No saved session is selected. Choose one above', source)

    def test_email_posture_panel_and_report_render_saved_dns_evidence_escaped(self):
        root = Path(__file__).parents[1]
        source = (root / "web" / "app.js").read_text(encoding="utf-8")
        html = (root / "web" / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="emailPosturePanel"', html)
        self.assertIn('id="emailPostureEvidence"', html)
        self.assertIn('id="dkimSelectors"', html)
        self.assertIn("dkim_selectors: dkimSelectors", source)
        self.assertIn('esc(query.raw_response_hex)', source)
        self.assertIn('esc(JSON.stringify(record))', source)
        report_source = (root / "web" / "report.js").read_text(encoding="utf-8")
        self.assertIn('emailRows(session.email_posture', report_source)
        self.assertIn('escapeHtml(JSON.stringify(redactReportData(session), null, 2))', report_source)


if __name__ == "__main__":
    unittest.main()

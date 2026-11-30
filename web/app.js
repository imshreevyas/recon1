"use strict";

let state = { targets: [], findings: [], activity: [] };
let current = null;
let scanBusy = false, importBusy = false, setupBusy = false;
let modalReturnFocus = null;
let notes = [], openNoteIds = [], activeNoteId = "";
let noteStorageContext = "", noteLoadToken = 0, noteLoadingContext = "", noteLoadFailedContext = "";
let legacyNotes = null;
let activeSession = null, activeSessionTargetId = "", selectedSessionId = "", selectedResultScope = "all", sessionLoadToken = 0, sessionLoadError = "", sessionLoadErrorCode = "", failedSessionKey = "", loadingSessionKey = "";
let reportSessionTargetId = "", reportSessionId = "", reportBusy = false;
let scanPreparation = null;
const $ = id => document.getElementById(id);
const terminalEvents = new Map();
const pendingRequests = new Set();
const iconPaths = {
  open: '<path d="M2.5 2.5h7l4 4v7h-11zM9.5 2.5v4h4M5 9h6M5 11.5h6"/>',
  close: '<path d="m4 4 8 8M12 4l-8 8"/>',
  delete: '<path d="M3 4.5h10M6 4.5V2.8h4v1.7m-5.5 0 .6 9h5.8l.6-9M6.5 7v4.5M9.5 7v4.5"/>',
  edit: '<path d="m3 11.8-.7 3 3-.7L13.5 6a1.8 1.8 0 0 0-2.5-2.5zM9.8 4.8l2.5 2.5"/>',
  fullscreen: '<path d="M2.5 6V2.5H6M10 2.5h3.5V6M13.5 10v3.5H10M6 13.5H2.5V10"/>',
  minimize: '<path d="M2.5 10V13.5H6M10 13.5h3.5V10M13.5 6V2.5H10M6 2.5H2.5V6"/>',
  info: '<circle cx="8" cy="8" r="6"/><path d="M8 7v4M8 4.8h.01"/>'
};
function iconSvg(name) { return `<svg aria-hidden="true" focusable="false" viewBox="0 0 16 16">${iconPaths[name] || iconPaths.info}</svg>`; }
function iconButton(name, label, extra = "") { return `<button type="button" class="quiet-button icon-button ${extra}" aria-label="${esc(label)}" title="${esc(label)}">${iconSvg(name)}</button>`; }
function setIconButton(button, name, label) {
  button.innerHTML = iconSvg(name);
  button.setAttribute("aria-label", label);
  button.title = label;
}
const noteAutosaver = new window.NotesAutosaver(
  (key, content) => {
    const [targetId, noteId] = key.split(":");
    return window.reconNotesStore.save(targetId, noteId, content);
  },
  (key, status, error, savedContent) => {
    const activeKey = noteStorageContext && activeNoteId ? `${noteStorageContext}:${activeNoteId}` : "";
    if (key !== activeKey) return;
    if (status === "saved") {
      const note = activeNote();
      try { if (note && sessionStorage.getItem(noteDraftKey(note)) === savedContent) sessionStorage.removeItem(noteDraftKey(note)); } catch { /* draft cleanup is optional */ }
      noteSaveState("Saved", "is-saved");
      $("retrySaveButton").hidden = true;
      $("retrySaveButton").title = "Retry save";
    } else if (status === "saving") {
      noteSaveState("Saving…", "is-unsaved");
      $("retrySaveButton").hidden = true;
    } else if (status === "failed") {
      noteSaveState("Save failed", "is-error");
      $("retrySaveButton").hidden = false;
      $("retrySaveButton").title = `Retry save: ${error?.message || "request failed"}`;
    } else {
      noteSaveState("Unsaved", "is-unsaved");
    $("retrySaveButton").hidden = true;
    }
  }
);

async function api(path, body) {
  const key = body === undefined ? "" : path.split("?")[0];
  if (key && pendingRequests.has(key)) throw Error("This action is already running.");
  if (key) pendingRequests.add(key);
  try {
    const response = await fetch(path, body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw Object.assign(Error(data.error || `Local server returned HTTP ${response.status}`), { code: data.code || "", status: response.status });
    return data;
  } finally { if (key) pendingRequests.delete(key); }
}
function esc(value = "") { return String(value).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]); }
function statusLabel(value = "unknown") {
  const labels = { completed: "Completed", partial: "Partial", unavailable: "Unavailable", failed: "Failed", error: "Failed", request_failed: "Request failed", file_missing: "Evidence file missing", not_loaded: "Not loaded", not_selected: "Not selected", loading: "Loading", timeout: "Timed out", timed_out: "Timed out", empty: "No results", blocked: "Blocked", incomplete: "Incomplete", skipped: "Skipped", not_run: "Not run", not_checked: "Not checked", not_collected: "Not collected", observed: "Observed", absent: "Absent", malformed: "Malformed response", resolver_error: "Resolver error", queued: "Queued", running: "Running", stale: "Not saved", cancelled: "Cancelled", pending: "Needs review", confirmed: "Confirmed" };
  const key = String(value).toLowerCase();
  return labels[key] || String(value).replace(/[_-]+/g, " ").replace(/\b\w/g, letter => letter.toUpperCase());
}
function statusKey(value = "unknown") { return String(value).toLowerCase().replace(/[^a-z0-9_-]/g, "-"); }
function moduleLabel(value = "") {
  const names = { subfinder: "Subdomain discovery / Subfinder", dnsx: "DNS records / dnsx", httpx: "HTTP metadata / httpx", http_snapshot: "HTTP snapshot request", katana: "Scoped crawl / Katana", nmap: "TCP services / Nmap", certificate_transparency: "Certificate transparency", dns: "DNS resolution", email_posture: "Email posture / passive DNS", http: "HTTP request" };
  return names[value] || String(value).replace(/[_-]+/g, " ").replace(/\b\w/g, letter => letter.toUpperCase());
}
function idSafe(value) { const id = String(value || ""); return /^[a-f0-9]{12}$/.test(id) ? id : ""; }
function scanTypeLabel(value) { return value === "target" ? "Target scan" : value === "scope" ? "Scope scan" : "Scan type not recorded"; }
function toast(message) { $("toast").textContent = message; $("toast").style.display = "block"; setTimeout(() => $("toast").style.display = "none", 3200); }
function timeText(value) { const d = new Date(value); return Number.isNaN(d.valueOf()) ? "time unavailable" : d.toLocaleString(); }
function confirmDelete(message) { return window.confirm(message); }
function isExpired(scope) {
  if (!scope?.expires_at) return false;
  const expiry = new Date(scope.expires_at.length === 10 ? `${scope.expires_at}T23:59:59Z` : scope.expires_at);
  return !Number.isNaN(expiry.valueOf()) && expiry < new Date();
}

async function refresh() {
  const previousId = current?.id;
  state = await api("/api/state");
  const nextTarget = state.targets.find(target => target.id === previousId) || state.targets[0] || null;
  if (nextTarget?.id !== previousId) await flushNotes();
  current = nextTarget;
  $("authCheck").checked = false;
  render();
  renderConsole();
}
async function load() {
  try {
    state = await api("/api/state");
    current = state.targets[0] || null;
    render();
    renderConsole();
    $("readiness").textContent = "WORKSPACE READY";
    $("readinessDot").classList.remove("is-idle", "is-error");
    $("startup").hidden = true;
  } catch (error) {
    $("readiness").textContent = "API OFFLINE";
    $("readinessDot").classList.add("is-error");
    $("startup").querySelector("p").textContent = `Workspace unavailable: ${error.message}. Start ReconDeck with python app.py.`;
    $("startup").querySelector(".loader-ring").hidden = true;
  }
}
function showView(view) {
  document.querySelectorAll(".view").forEach(node => node.classList.toggle("active", node.id === view));
  document.querySelectorAll(".app-nav button").forEach(node => {
    const active = node.dataset.view === view;
    node.classList.toggle("active", active);
    if (active) node.setAttribute("aria-current", "page"); else node.removeAttribute("aria-current");
  });
  if (view === "home") renderConsole();
  if (view === "targets") render();
  if (view === "findings") renderFindings();
  if (view === "reports") renderSelects();
  if (view === "setup") checkSetup();
  window.scrollTo(0, 0);
}
const evidenceTabNames = ["overview", "hosts", "web", "email", "events", "findings"];
function activateEvidenceTab(name, persist = true) {
  if (!evidenceTabNames.includes(name)) name = "overview";
  for (const button of document.querySelectorAll("[data-evidence-tab]")) {
    const active = button.dataset.evidenceTab === name;
    button.setAttribute("aria-selected", String(active));
    button.tabIndex = active ? 0 : -1;
  }
  for (const pane of document.querySelectorAll("[data-evidence-view]")) pane.hidden = pane.dataset.evidenceView !== name;
  if (persist) { try { localStorage.setItem("recondeck.console.evidence-tab", name); } catch { /* preference is optional */ } }
}
document.querySelectorAll("[data-evidence-tab]").forEach((button, index, buttons) => {
  button.addEventListener("click", () => activateEvidenceTab(button.dataset.evidenceTab));
  button.addEventListener("keydown", event => {
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    const selected = [...buttons].findIndex(item => item.getAttribute("aria-selected") === "true");
    const next = event.key === "Home" ? 0 : event.key === "End" ? buttons.length - 1 : (selected + (event.key === "ArrowRight" ? 1 : -1) + buttons.length) % buttons.length;
    buttons[next].focus(); buttons[next].click();
  });
});
function initializeConsoleLayout() {
  let width = 460, collapsed = false, evidenceTab = "overview";
  try {
    width = Number(localStorage.getItem("recondeck.console.notes-width")) || width;
    collapsed = localStorage.getItem("recondeck.console.notes-collapsed") === "true";
    evidenceTab = localStorage.getItem("recondeck.console.evidence-tab") || evidenceTab;
  } catch { /* local layout preferences are optional */ }
  const widthInput = $("notesWidth");
  const notesPane = $("notesPane");
  const collapseButton = $("notesCollapseButton");
  const applyWidth = value => {
    const clamped = Math.max(280, Math.min(640, Number(value) || 460));
    document.documentElement.style.setProperty("--notes-width", `${clamped}px`);
    widthInput.value = String(clamped);
  };
  const applyCollapsed = value => {
    notesPane.classList.toggle("is-collapsed", value);
    $("home").querySelector(".console-grid").classList.toggle("notes-collapsed", value);
    widthInput.disabled = value;
    collapseButton.setAttribute("aria-expanded", String(!value));
    collapseButton.textContent = value ? "Expand notes" : "Collapse";
  };
  applyWidth(width); applyCollapsed(collapsed); activateEvidenceTab(evidenceTab, false);
  widthInput.addEventListener("input", () => {
    applyWidth(widthInput.value);
    try { localStorage.setItem("recondeck.console.notes-width", widthInput.value); } catch { /* optional */ }
  });
  collapseButton.addEventListener("click", () => {
    collapsed = !notesPane.classList.contains("is-collapsed"); applyCollapsed(collapsed);
    try { localStorage.setItem("recondeck.console.notes-collapsed", String(collapsed)); } catch { /* optional */ }
  });
}
initializeConsoleLayout();
document.querySelectorAll(".app-nav button").forEach(button => button.onclick = () => showView(button.dataset.view));
$("consoleTarget").addEventListener("change", async () => {
  await flushNotes();
  current = state.targets.find(target => target.id === $("consoleTarget").value) || null;
  $("dkimSelectors").value = "";
  activeSession = null; activeSessionTargetId = ""; sessionLoadToken++; loadingSessionKey = ""; sessionLoadError = ""; sessionLoadErrorCode = ""; failedSessionKey = ""; selectedSessionId = sessionIdFor(current?.recon_history?.at(-1)) || ""; selectedResultScope = "all";
  $("authCheck").checked = false;
  render();
  renderConsole();
});
$("authCheck").addEventListener("change", updateScopeChoices);
$("sessionSelect").addEventListener("change", () => { selectedSessionId = $("sessionSelect").value; selectedResultScope = "all"; sessionLoadError = ""; sessionLoadErrorCode = ""; failedSessionKey = ""; loadSelectedSession(); });
$("retrySessionButton").addEventListener("click", () => { sessionLoadError = ""; sessionLoadErrorCode = ""; failedSessionKey = ""; loadSelectedSession(); });
$("resultScopeSelect").addEventListener("change", () => { selectedResultScope = $("resultScopeSelect").value; renderEvidence(); });

function render() {
  const select = $("consoleTarget");
  select.innerHTML = state.targets.map(target => `<option value="${idSafe(target.id)}">${esc(target.name)} / ${esc(target.domain)}</option>`).join("") || '<option value="">No targets available</option>';
  select.disabled = !state.targets.length;
  if (current && state.targets.some(target => target.id === current.id)) select.value = current.id;
  $("targetCount").textContent = `${state.targets.length} ${state.targets.length === 1 ? "target" : "targets"}`;
  $("deleteTargetButton").disabled = !current;
  const cards = state.targets.map(target => `<div class="record-row"><button class="record-open" onclick="openDetail('${idSafe(target.id)}')"><span class="record-title">${esc(target.name)}</span><span class="record-subtitle">${esc(target.domain)} / ${target.recon?.scanned_at ? `Last saved scan ${esc(timeText(target.recon.scanned_at))}` : "No saved scan"}</span></button><span class="state-tag">${esc(statusLabel(target.recon?.status || "not_run"))}</span></div>`).join("") || '<p class="empty-state">No targets. Create a project for a domain you are authorized to assess.</p>';
  $("targetListFull").innerHTML = cards;
  const scanRows = current?.recon_history || [];
  $("scanHistory").innerHTML = scanRows.length ? [...scanRows].reverse().map(scan => { const scanId = sessionIdFor(scan); return `<div class="record-row"><button class="record-open" onclick="selectSession('${scanId}')" ${scanId ? "" : "disabled"}><span class="record-title">${esc(scanTypeLabel(scan.scan_type))} / ${esc(statusLabel(scan.status || "unknown"))}</span><span class="record-subtitle">${esc(timeText(scan.completed_at || scan.scanned_at))} / ${esc(historyScopes(scan).map(scope => scope.value).join(", ") || "Scope not recorded")}</span></button><button class="quiet-button icon-button danger-text" onclick="removeScan('${scanId}')" aria-label="Delete scan record ${esc(scanId)}" title="Delete scan record" ${scanId ? "" : "disabled"}>${iconSvg("delete")}</button></div>`; }).join("") : '<p class="empty-state">No saved scan records for the selected target.</p>';
  $("activityList").innerHTML = (state.activity || []).slice(0, 8).map(item => `<div class="activity-row"><time>${esc(timeText(item.at))}</time><span>${esc(item.text)}</span></div>`).join("") || '<p class="empty-state">No workspace activity recorded.</p>';
  renderSelects();
}
async function openDetail(id) {
  await flushNotes();
  current = state.targets.find(target => target.id === id) || null;
  activeSession = null; activeSessionTargetId = ""; sessionLoadToken++; loadingSessionKey = ""; sessionLoadError = ""; sessionLoadErrorCode = ""; failedSessionKey = ""; selectedSessionId = sessionIdFor(current?.recon_history?.at(-1)) || ""; selectedResultScope = "all";
  $("authCheck").checked = false;
  render();
  showView("home");
}
function renderConsole() {
  renderScopeList();
  renderSessionPicker();
  renderEvidence();
  updateScopeChoices();
  renderNotesForTarget();
}
function renderScopeList() {
  const scopes = current?.scopes || [];
  $("scopeList").innerHTML = scopes.map(scope => {
    const expired = isExpired(scope);
    const confirmed = scope.authorization_status === "confirmed";
    const coverageReview = scope.type === "root_domain" && !(scope.coverage_reviewed === true && scope.coverage === "exact");
    const canScan = confirmed && !expired && !coverageReview;
    const checked = canScan && scope.id === current.default_scope_id;
    const coverageLabel = scope.type === "wildcard" ? "Wildcard subdomains" : scope.type === "url" ? "Exact URL and path" : "Exact host/domain";
    const stateText = coverageReview ? "Legacy coverage review required" : expired ? "Expired" : statusLabel(scope.authorization_status || "pending");
    return `<div class="scope-row"><label class="scope-check"><input type="checkbox" class="scan-scope" value="${idSafe(scope.id)}" ${checked ? "checked" : ""} ${canScan ? "" : "disabled"}><span><b>${esc(coverageLabel)}</b><code>${esc(scope.value)}</code><small>${esc(stateText)}${scope.expires_at ? ` / expires ${esc(scope.expires_at)}` : ""}${scope.notes ? ` / ${esc(scope.notes)}` : ""}</small></span></label><div class="scope-actions">${coverageReview ? `<button class="quiet-button" onclick="reviewLegacyScope('${idSafe(scope.id)}')">Review coverage</button>` : ""}${scope.id === current.default_scope_id ? '<span class="state-tag">DEFAULT</span>' : `<button class="quiet-button" onclick="setDefaultScope('${idSafe(scope.id)}')">Make default</button>`}${!confirmed ? `<button class="quiet-button" onclick="confirmScope('${idSafe(scope.id)}')">Confirm</button>` : ""}<button class="quiet-button icon-button" onclick="editScope('${idSafe(scope.id)}')" aria-label="Edit scope ${esc(scope.value)}" title="Edit scope">${iconSvg("edit")}</button><button class="quiet-button icon-button danger-text" onclick="removeScope('${idSafe(scope.id)}')" aria-label="Delete scope ${esc(scope.value)}" title="Delete scope">${iconSvg("delete")}</button></div></div>`;
  }).join("") || (current ? '<p class="empty-state">No scope saved for this target.</p>' : '<p class="empty-state">Select a target or <button class="text-button" onclick="showView(\'targets\');openTarget()">add an authorized target</button>.</p>');
  document.querySelectorAll(".scan-scope").forEach(input => input.addEventListener("change", () => { $("authCheck").checked = false; updateScopeChoices(); }));
}
function updateScopeChoices() {
  const selected = [...document.querySelectorAll(".scan-scope:checked")];
  const valid = selected.filter(input => current?.scopes?.some(scope => scope.id === input.value && scope.authorization_status === "confirmed" && !isExpired(scope) && scopeCoverageReviewed(scope)));
  $("selectedScopeCount").textContent = `${valid.length} selected`;
  const defaultScope = current?.scopes?.find(scope => scope.id === current.default_scope_id);
  const defaultOkay = !!defaultScope && defaultScope.authorization_status === "confirmed" && !isExpired(defaultScope) && scopeCoverageReviewed(defaultScope);
  $("scanScopeChoices").textContent = defaultOkay ? `Target scan: ${defaultScope.value}. Scope scan: ${valid.length ? valid.map(input => current.scopes.find(scope => scope.id === input.value)?.value).filter(Boolean).join(" / ") : "select scopes above"}.` : "Choose and confirm a current default scope before scanning.";
  const targetScopeCount = current?.scopes?.length || 0;
  $("scopeState").textContent = !current ? "NO TARGET" : !targetScopeCount ? "NO SCOPE" : defaultOkay ? "DEFAULT SCOPE CONFIRMED" : "SCOPE REVIEW REQUIRED";
  $("targetScanButton").disabled = scanBusy || !!scanPreparation || !current || !defaultOkay || !$("authCheck").checked;
  $("scopeScanButton").disabled = scanBusy || !!scanPreparation || !current || !valid.length || valid.length > 4 || !$("authCheck").checked;
  if (!scanBusy && valid.length > 4) $("scanMessage").textContent = "Select no more than four scopes per scan.";
  else if (!scanBusy && !defaultOkay && !valid.length) $("scanMessage").textContent = "Choose a confirmed default scope for a target scan, or select scopes for a scope scan.";
  else if (!scanBusy && !$("authCheck").checked) $("scanMessage").textContent = "Confirm authorization before starting either scan.";
}
function scopeCoverageReviewed(scope) {
  if (!scope) return false;
  if (scope.type === "root_domain") return scope.coverage_reviewed === true && scope.coverage === "exact";
  if (scope.type === "wildcard") return scope.coverage_reviewed === true && scope.coverage === "wildcard";
  return ["hostname", "url"].includes(scope.type);
}
document.querySelectorAll(".scope-editor").forEach(editor => editor.addEventListener("toggle", () => {
  if (editor.open) $("scopeValue").focus();
}));
$("confirmActiveHosts").addEventListener("change", () => { $("confirmPreparedScanButton").disabled = !scanPreparation?.authorized_hosts?.length || !$("confirmActiveHosts").checked; });
$("scanReviewDialog").addEventListener("close", () => {
  if (!scanPreparation) return;
  scanPreparation = null;
  $("scanMessage").textContent = "Prepared host list discarded. No active requests were sent.";
  updateScopeChoices();
});

function statusFor(recon, keys, fallback = "Not collected") {
  for (const [module, details] of Object.entries(recon?.modules || {})) {
    if (keys.some(key => module === key || module.endsWith(` · ${key}`)) && details?.status) return statusLabel(details.status);
  }
  return fallback;
}
function panelState(id, value) {
  const node = $(id);
  node.textContent = String(value).toUpperCase();
  node.className = `tiny-state status-${statusKey(value)}`;
}
function notCollectedEvidence(moduleName) {
  return `<p class="empty-state compact-empty">Not collected in this saved session. Check ${esc(moduleName)} module coverage; run an authorized scan if you need fresh evidence.</p>`;
}
function addMissingEvidenceGuidance() {
  const labels = { dnsTlsEvidence: "DNS and TLS", httpEvidence: "HTTP and technology", pagesEvidence: "crawl and endpoint" };
  for (const [id, label] of Object.entries(labels)) {
    for (const item of $(id).querySelectorAll(".compact-empty")) {
      if (item.textContent.trim() === "Not collected") item.textContent = `Not collected in this saved session. Check ${label} module coverage; run an authorized scan if you need fresh evidence.`;
    }
  }
}
function emailFamilyHtml(label, domain, family) {
  const query = family?.query || {};
  const status = family?.status || query.status || "unavailable";
  const records = Array.isArray(family?.records) ? family.records : [];
  const recordRows = records.length ? records.map(value => `<div class="email-record-value"><code>${esc(typeof value === "string" ? value : JSON.stringify(value))}</code></div>`).join("") : '<p class="empty-state compact-empty">No record value observed.</p>';
  const tags = family?.tags?.length ? `<div class="email-tags"><small>Parsed tags / indicators</small><code>${esc(JSON.stringify(family.tags.length === 1 ? family.tags[0] : family.tags))}</code></div>` : "";
  const error = family?.detail || query.error || "";
  const resolver = query.resolver ? ` / resolver ${esc(query.resolver)}` : "";
  const queriedAt = query.queried_at ? timeText(query.queried_at) : "time unavailable";
  const raw = query.raw_response_hex ? `<details class="email-wire"><summary>Raw DNS response (${query.raw_response_hex.length / 2} bytes)</summary><code>${esc(query.raw_response_hex)}</code></details>` : "";
  const otherTxt = family?.other_txt_records?.length ? `<details class="email-wire"><summary>Other TXT answers</summary><code>${esc(JSON.stringify(family.other_txt_records))}</code></details>` : "";
  const queryName = query.query_name || (["not_checked", "not_run"].includes(status) ? "Not queried" : domain || "Not queried");
  return `<section class="email-family"><div class="email-family-head"><b>${esc(label)}</b><span class="status-${statusKey(status)}">${esc(statusLabel(status))}</span></div><small>Query: ${esc(queryName)} / ${esc(query.record_type || "Not queried")} / ${esc(queriedAt)}${resolver}</small>${recordRows}${tags}${error ? `<small class="email-detail">${esc(error)}</small>` : ""}${otherTxt}${raw}</section>`;
}
function renderEmailPosture(posture) {
  const state = posture?.status || "not_collected";
  panelState("emailPostureState", state);
  if (!posture) {
    $("emailPostureEvidence").innerHTML = '<p class="empty-state">Not collected in this saved session. Its saved JSON has no Email Posture result. Run an authorized root-domain scan to collect passive mail DNS evidence.</p>';
    return;
  }
  const groups = Array.isArray(posture.scope_results) ? posture.scope_results : [posture];
  const parts = groups.map(item => {
    const domain = item.queried_domain || "No domain queried";
    const detail = item.detail ? `<p class="email-domain-note">${esc(item.detail)}</p>` : "";
    const sections = [];
    if (item.mx) sections.push(emailFamilyHtml("MX records", domain, item.mx));
    if (item.spf) sections.push(emailFamilyHtml("SPF TXT", domain, item.spf));
    if (item.dmarc) sections.push(emailFamilyHtml("DMARC", domain, item.dmarc));
    if (item.dkim) {
      if (item.dkim.selectors?.length) {
        for (const selector of item.dkim.selectors) sections.push(emailFamilyHtml(`DKIM selector: ${selector.selector}`, domain, selector));
      } else sections.push(emailFamilyHtml("DKIM selectors", domain, { status: item.dkim.status, detail: item.dkim.detail }));
    }
    return `<section class="email-domain"><h3>Mail DNS domain: ${esc(domain)}</h3><p class="email-domain-note">These MX/TXT queries are separate from web-host A/AAAA inventory.</p>${detail}${sections.join("") || '<p class="empty-state">No email DNS queries are recorded.</p>'}<small class="email-collected">Collected: ${esc(item.collected_at ? timeText(item.collected_at) : "time unavailable")}</small></section>`;
  });
  $("emailPostureEvidence").innerHTML = parts.join("") || `<p class="empty-state">${esc(posture.detail || "No mail DNS evidence is recorded.")}</p>`;
}
function sessionScopes(session) {
  return session?.selected_scope_snapshots || session?.scopes || [];
}
function scopeSnapshotLabel(scope) {
  if (scope?.type === "root_domain" && !(scope.coverage_reviewed === true && scope.coverage === "exact")) return `Legacy root-domain scope (coverage unclear): ${scope.value || "Scope not recorded"}`;
  const label = scope?.type === "wildcard" ? "Wildcard subdomains" : scope?.type === "root_domain" || scope?.type === "hostname" ? "Exact host/domain" : scope?.type === "url" ? "Exact URL and path" : scope?.type || "Scope";
  return `${label}: ${scope?.value || "Scope not recorded"}`;
}
function sessionIdFor(row) { return idSafe(row?.id || row?.session_id || row?.scan_id); }
function historyScopes(row) { return Array.isArray(row?.scopes) && row.scopes.length ? row.scopes : row?.selected_scope_snapshots || []; }
function resultForScope(session, scopeId) {
  if (!session) return null;
  if (!scopeId || scopeId === "all") return session;
  if (Array.isArray(session.scope_results)) {
    const match = session.scope_results.find(item => (item.scopes || []).some(scope => scope.id === scopeId || scope.value === scopeId));
    return match || null;
  }
  return (session.scopes || []).some(scope => scope.id === scopeId || scope.value === scopeId) ? session : null;
}
function renderSessionPicker() {
  const rows = current?.recon_history || [];
  const select = $("sessionSelect");
  const sessionRows = rows.map(row => ({ row, id: sessionIdFor(row) })).filter(item => item.id);
  select.innerHTML = sessionRows.length ? [...sessionRows].reverse().map(({ row, id }) => `<option value="${id}">${esc(scanTypeLabel(row.scan_type))} / ${esc(statusLabel(row.status || "unknown"))} / ${esc(timeText(row.completed_at || row.scanned_at))}</option>`).join("") : '<option value="">No saved sessions</option>';
  select.disabled = !sessionRows.length;
  if (!sessionRows.some(item => item.id === selectedSessionId)) {
    selectedSessionId = sessionRows.at(-1)?.id || ""; selectedResultScope = "all"; activeSession = null; activeSessionTargetId = "";
  }
  if (activeSessionTargetId !== current?.id) { activeSession = null; activeSessionTargetId = ""; }
  select.value = selectedSessionId;
  const sessionKey = `${current?.id || ""}:${selectedSessionId}`;
  if (selectedSessionId && activeSession?.session_id !== selectedSessionId && failedSessionKey !== sessionKey && loadingSessionKey !== sessionKey) loadSelectedSession();
  const scopes = sessionScopes(activeSession);
  const filter = $("resultScopeSelect");
  filter.innerHTML = `<option value="all">All scopes in session</option>${scopes.map(scope => `<option value="${esc(scope.id || scope.value || "")}">${esc(scope.value || "Scope not recorded")}</option>`).join("")}`;
  filter.disabled = !activeSession || !scopes.length;
  if (![...filter.options].some(option => option.value === selectedResultScope)) selectedResultScope = "all";
  filter.value = selectedResultScope;
}
async function loadSelectedSession() {
  const targetId = current?.id, sessionId = selectedSessionId;
  if (!targetId || !sessionId) { sessionLoadToken++; activeSession = null; activeSessionTargetId = ""; sessionLoadError = ""; sessionLoadErrorCode = ""; renderSessionPicker(); renderEvidence(); return; }
  const sessionKey = `${targetId}:${sessionId}`;
  if (loadingSessionKey === sessionKey) return;
  const token = ++sessionLoadToken;
  loadingSessionKey = sessionKey;
  activeSession = null; activeSessionTargetId = ""; sessionLoadError = ""; sessionLoadErrorCode = ""; $("sessionSummary").textContent = "Loading saved session…";
  $("sessionIdentity").textContent = "Loading saved session…"; $("retrySessionButton").hidden = true;
  $("eventLogState").textContent = "LOADING SESSION";
  renderTerminal($("scanActivity"), [], "Loading saved event details from this session.");
  try {
    activeSession = await api(`/api/targets/${targetId}/sessions/${sessionId}`);
    if (token !== sessionLoadToken || current?.id !== targetId || selectedSessionId !== sessionId) return;
    activeSession.session_id ||= sessionId; activeSessionTargetId = targetId;
    sessionLoadError = ""; sessionLoadErrorCode = ""; failedSessionKey = "";
    renderSessionPicker(); renderEvidence();
  } catch (error) {
    if (token !== sessionLoadToken) return;
    activeSession = null; activeSessionTargetId = ""; sessionLoadError = error.message; sessionLoadErrorCode = error.code || "REQUEST_FAILED"; failedSessionKey = sessionKey;
    renderSessionPicker(); renderEvidence();
  } finally {
    if (loadingSessionKey === sessionKey) loadingSessionKey = "";
  }
}
function selectSession(id) {
  if (!idSafe(id)) return;
  selectedSessionId = id; selectedResultScope = "all"; sessionLoadError = ""; sessionLoadErrorCode = ""; failedSessionKey = "";
  showView("home");
}
function sessionFailureMessage() {
  if (sessionLoadErrorCode === "SESSION_FILE_MISSING") return `Saved evidence file is missing. The history record is preserved. Check Tools & setup for the active data folder, then restore the session file from a backup. Server detail: ${sessionLoadError}`;
  if (sessionLoadErrorCode === "SESSION_FILE_UNREADABLE") return `Saved evidence file could not be read. The history record and file were left untouched. Check the local data folder and restore a readable backup if needed. Server detail: ${sessionLoadError}`;
  if (sessionLoadErrorCode === "SESSION_NOT_FOUND") return `This session ID is no longer present in the target history. Refresh the workspace or choose another saved record. Server detail: ${sessionLoadError}`;
  if (sessionLoadErrorCode === "TARGET_NOT_FOUND") return `The selected target is no longer in the active workspace. Refresh the target list before selecting a session.`;
  return `Session request failed: ${sessionLoadError || "No response from the local server."} Check the running server and its active data folder. If the server does not expose runtime paths in Tools & setup, restart ReconDeck from this project folder. Retry only after checking the server.`;
}
function renderFindingSummary() {
  const findings = state.findings.filter(item => item.target_id === current?.id);
  $("findingCount").textContent = `${findings.length} RECORDED`;
  $("findingsSummary").innerHTML = findings.length ? findings.slice(0, 8).map(item => `<div class="evidence-row finding-row"><span class="severity-tag">${esc(item.severity || "Unrated")}</span><b>${esc(item.title || "Untitled finding")}</b><small>${esc(item.asset || "Asset not specified")}</small></div>`).join("") : '<p class="empty-state">No findings recorded for this target.</p>';
}
function renderSessionOverview(session, stateText = "") {
  const scopeItems = session ? sessionScopes(session).map(scopeSnapshotLabel) : [];
  const modules = Object.entries(session?.modules || {}).map(([name, value]) => `${moduleLabel(name)}: ${statusLabel(value?.status || "unknown")}`);
  const hosts = Array.isArray(session?.hosts) ? session.hosts.length : null;
  const pages = Array.isArray(session?.pages) ? session.pages.length : null;
  const endpoints = Array.isArray(session?.endpoints) ? session.endpoints.length : null;
  const cards = session ? [
    ["Session", `${scanTypeLabel(session.scan_type)} / ${statusLabel(session.status || "unknown")}`, `ID ${session.session_id || selectedSessionId} / ${session.completed_at || session.scanned_at ? timeText(session.completed_at || session.scanned_at) : "Timestamp not recorded"}`],
    ["Exact saved scopes", scopeItems.join(" · ") || "Scope snapshots not recorded", "This is the session scope snapshot."],
    ["Hosts", hosts === null ? "Not collected" : `${hosts} host records`, modules.filter(item => /host|dns|subdomain|certificate/i.test(item)).join(" · ") || "Module coverage not recorded"],
    ["Web evidence", `${pages === null ? "Pages not collected" : `${pages} pages`} / ${endpoints === null ? "Endpoints not collected" : `${endpoints} endpoints`}`, modules.filter(item => /http|crawl|katana|technology/i.test(item)).join(" · ") || "Module coverage not recorded"],
    ["Email posture", session.email_posture ? statusLabel(session.email_posture.status || "observed") : "Not collected in this session", "No result means no email DNS evidence was saved."],
    ["Findings", `${state.findings.filter(item => item.target_id === current?.id).length} recorded`, "Recorded separately from scanner output."]
  ] : [["Saved session", stateText, selectedSessionId ? `Requested ID ${selectedSessionId}` : "No session selected"], ["Evidence", "Not loaded", "Choose a session or retry the failed request."], ["Findings", `${state.findings.filter(item => item.target_id === current?.id).length} recorded`, "Recorded separately from scanner output."]];
  const guidance = {
    Session: "The scan type, status, ID, and time stored with this session.",
    "Saved session": "Select a saved session to load its exact evidence.",
    "Exact saved scopes": "The authorization scope snapshot recorded when this scan ran.",
    Hosts: "Host records saved in the selected session, plus relevant module coverage.",
    "Web evidence": "Page and endpoint counts saved with this session.",
    "Email posture": "Passive mail DNS evidence saved with this session. Empty results are not a security verdict.",
    Findings: "Findings are reviewed and recorded separately from scanner output.",
    Evidence: "Evidence becomes available after a saved session loads successfully."
  };
  $("sessionOverview").innerHTML = cards.map(([label, value, detail]) => `<article class="overview-card"><div class="overview-card-head"><span>${esc(label)}</span>${panelInfoButton(label, guidance[label] || "Saved evidence summary for the selected session.")}</div><strong>${esc(value)}</strong><small>${esc(detail)}</small></article>`).join("");
}
function panelInfoButton(title, text) { return `<button type="button" class="quiet-button info-button" data-info-title="${esc(title)}" data-info-text="${esc(text)}" aria-label="About ${esc(title)}" title="About ${esc(title)}">${iconSvg("info")}</button>`; }
document.addEventListener("click", event => {
  const button = event.target.closest("[data-info-title]");
  if (!button) return;
  $("evidenceInfoTitle").textContent = button.dataset.infoTitle || "Evidence panel";
  $("evidenceInfoText").textContent = button.dataset.infoText || "This panel shows evidence and statuses from saved scan data.";
  $("evidenceInfoDialog").showModal();
  $("evidenceInfoDialog").querySelector(".dialog-close").focus();
});
$("evidenceInfoDialog").addEventListener("click", event => {
  if (event.target === $("evidenceInfoDialog")) $("evidenceInfoDialog").close();
});
function renderEvidence() {
  const fullSession = activeSession || {};
  const selectedRecon = resultForScope(fullSession, selectedResultScope);
  const recon = selectedRecon || {};
  if (!current) {
    $("eventLogState").textContent = "NO TARGET";
    renderTerminal($("scanActivity"), [], "Select a target to view session events.");
    for (const [id, label] of [["hostCount", "NO TARGET"], ["dnsTlsState", "NO TARGET"], ["emailPostureState", "NO TARGET"], ["httpState", "NO TARGET"], ["pagesCount", "NO TARGET"]]) panelState(id, label);
    for (const id of ["hostTopology", "dnsTlsEvidence", "emailPostureEvidence", "httpEvidence", "pagesEvidence", "findingsSummary"]) $(id).innerHTML = '<p class="empty-state">Select a target to view saved evidence.</p>';
    $("findingCount").textContent = "NO TARGET";
    $("sessionIdentity").textContent = "No target selected";
    $("sessionSummary").textContent = "Select a target to view saved scan sessions.";
    $("retrySessionButton").hidden = true;
    renderSessionOverview(null, "Select a target");
    return;
  }
  if (!activeSession || activeSessionTargetId !== current.id || activeSession.session_id !== selectedSessionId) {
    const sessionKey = `${current.id}:${selectedSessionId}`;
    const loading = !!selectedSessionId && loadingSessionKey === sessionKey;
    const stateText = !selectedSessionId ? "No session selected" : loading ? "Loading saved evidence…" : sessionLoadError ? "Session could not be loaded" : "Saved session not loaded";
    const failure = sessionLoadError ? sessionFailureMessage() : !selectedSessionId ? "No saved session is selected. Choose one above, or create an authorized scan to save a new session." : loading ? "Loading the selected session JSON and its saved evidence." : "Choose a saved session to load its exact evidence.";
    $("sessionIdentity").textContent = sessionLoadErrorCode === "SESSION_FILE_MISSING" ? "Saved evidence file missing" : sessionLoadErrorCode === "SESSION_FILE_UNREADABLE" ? "Saved evidence unreadable" : sessionLoadErrorCode === "SESSION_NOT_FOUND" ? "Session record unavailable" : sessionLoadError ? "Session request failed" : stateText;
    $("sessionSummary").textContent = failure;
    $("retrySessionButton").hidden = !sessionLoadError || sessionLoadErrorCode === "SESSION_FILE_MISSING";
    const moduleState = !selectedSessionId ? "not_selected" : loading ? "loading" : sessionLoadErrorCode === "SESSION_FILE_MISSING" ? "file_missing" : sessionLoadError ? "request_failed" : "not_loaded";
    for (const [id, label] of [["hostCount", moduleState], ["dnsTlsState", moduleState], ["emailPostureState", moduleState], ["httpState", moduleState], ["pagesCount", moduleState]]) panelState(id, label);
    const evidenceMessage = `<p class="empty-state">${esc(failure)}</p>`;
    for (const id of ["hostTopology", "dnsTlsEvidence", "emailPostureEvidence", "httpEvidence", "pagesEvidence"]) $(id).innerHTML = evidenceMessage;
    const liveEvents = scanBusy && terminalEvents.get(current.id) || [];
    $("eventLogState").textContent = liveEvents.length ? "LIVE JOB EVENTS" : moduleState.replaceAll("_", " ").toUpperCase();
    renderTerminal($("scanActivity"), liveEvents.length ? liveEvents : [], failure);
    renderFindingSummary();
    renderSessionOverview(null, stateText);
    return;
  }
  const liveEvents = scanBusy && current && terminalEvents.get(current.id) || [];
  const events = liveEvents.length ? liveEvents : fullSession.events || [];
  const savedWhen = fullSession.scanned_at ? `${scanTypeLabel(fullSession.scan_type)} · ${statusLabel(fullSession.status || "unknown")} · ${timeText(fullSession.completed_at || fullSession.scanned_at)}` : "SAVED SESSION LOADED";
  $("eventLogState").textContent = events.length ? (liveEvents.length ? "LIVE JOB EVENTS" : "SAVED SESSION EVENTS") : savedWhen.toUpperCase();
  renderTerminal($("scanActivity"), events, "No event records were saved with this session.");
  const scopeSummary = sessionScopes(fullSession).map(scopeSnapshotLabel).join(" · ") || "Scope snapshots not recorded";
  $("sessionIdentity").textContent = `${scanTypeLabel(fullSession.scan_type)} · ${statusLabel(fullSession.status || "unknown")} · ${timeText(fullSession.completed_at || fullSession.scanned_at)}`;
  $("sessionSummary").textContent = `Session ${fullSession.session_id || selectedSessionId} · ${scopeSummary}`;
  $("retrySessionButton").hidden = true;
  const selectedEvidenceScope = selectedResultScope === "all" ? "all saved scopes" : sessionScopes(fullSession).find(scope => scope.id === selectedResultScope || scope.value === selectedResultScope)?.value || selectedResultScope;
  if (selectedResultScope !== "all" && !selectedRecon) {
    for (const id of ["hostTopology", "dnsTlsEvidence", "emailPostureEvidence", "httpEvidence", "pagesEvidence"]) $(id).innerHTML = `<p class="empty-state">No saved results for ${esc(selectedEvidenceScope)} in this session.</p>`;
    for (const [id, label] of [["hostCount", "NOT AVAILABLE"], ["dnsTlsState", "NOT AVAILABLE"], ["emailPostureState", "NOT AVAILABLE"], ["httpState", "NOT AVAILABLE"], ["pagesCount", "NOT AVAILABLE"]]) panelState(id, label);
    const findings = state.findings.filter(item => item.target_id === current?.id);
    $("findingCount").textContent = `${findings.length} RECORDED`;
    $("findingsSummary").innerHTML = findings.length ? findings.slice(0, 8).map(item => `<div class="evidence-row finding-row"><span class="severity-tag">${esc(item.severity || "Unrated")}</span><b>${esc(item.title || "Untitled finding")}</b><small>${esc(item.asset || "Asset not specified")}</small></div>`).join("") : '<p class="empty-state">No findings recorded for this target.</p>';
    renderSessionOverview(fullSession);
    return;
  }

  const hosts = Array.isArray(recon.hosts) ? recon.hosts : [];
  panelState("hostCount", hosts.length ? `${hosts.length} saved hosts` : statusFor(recon, ["subfinder", "certificate_transparency", "dns", "dnsx"], "Not collected"));
  $("hostTopology").innerHTML = hosts.length ? hosts.map(row => `<div class="evidence-row"><b>${esc(row.host || "Unknown host")}</b><span>${esc((row.ips || []).join(", ") || "IP not collected")}</span><small>${esc(row.source || "Source not recorded")}${row.dns_error ? ` / ${esc(row.dns_error)}` : ""}</small></div>`).join("") : notCollectedEvidence("host discovery and DNS");

  const dnsRecords = Array.isArray(recon.dns_records) ? recon.dns_records : [];
  const dnsIps = recon.dns?.ips || [];
  const tls = recon.tls || {};
  panelState("dnsTlsState", statusFor(recon, ["dnsx", "dns"], dnsIps.length || dnsRecords.length ? "Evidence saved" : "Not collected"));
  $("dnsTlsEvidence").innerHTML = `<div class="evidence-label">RESOLVER IPS</div>${dnsIps.length ? dnsIps.map(ip => `<div class="evidence-row"><code>${esc(ip)}</code></div>`).join("") : notCollectedEvidence("DNS") }<div class="evidence-label">DNS RECORDS</div>${dnsRecords.length ? dnsRecords.slice(0, 8).map(record => `<div class="evidence-row"><code>${esc(JSON.stringify(record))}</code></div>`).join("") : notCollectedEvidence("DNS") }<div class="evidence-label">TLS</div>${Object.keys(tls).length ? Object.entries(tls).map(([key, value]) => `<div class="key-value"><span>${esc(key.replaceAll("_", " "))}</span><code>${esc(typeof value === "string" ? value : JSON.stringify(value))}</code></div>`).join("") : notCollectedEvidence("TLS") }`;
  renderEmailPosture(recon.email_posture);

  const headers = recon.http?.headers || {};
  const httpRows = Array.isArray(recon.http_records) ? recon.http_records : [];
  const technologies = Array.isArray(recon.technologies) ? recon.technologies : [];
  const httpState = statusFor(recon, ["http_snapshot", "httpx", "http"], recon.http?.status ? "Evidence saved" : "Not collected");
  const responseCode = recon.http?.status || httpRows[0]?.status_code;
  const responseServer = recon.http?.server || httpRows[0]?.webserver || httpRows[0]?.server;
  panelState("httpState", httpState);
  $("httpEvidence").innerHTML = `<div class="evidence-label">RESPONSE</div>${responseCode ? `<div class="evidence-row"><b>HTTP ${esc(responseCode)}</b><span>${esc(responseServer || "Server header not collected")}</span></div>` : '<p class="empty-state compact-empty">Not collected</p>'}<div class="evidence-label">HEADERS</div>${Object.keys(headers).length ? Object.entries(headers).slice(0, 7).map(([key, value]) => `<div class="key-value"><span>${esc(key)}</span><code>${esc(value)}</code></div>`).join("") : '<p class="empty-state compact-empty">Not collected</p>'}<div class="evidence-label">TECHNOLOGIES</div>${technologies.length ? technologies.slice(0, 8).map(item => `<div class="evidence-row"><b>${esc(item.name || "Technology clue")}</b><small>${esc(item.host || "Host not collected")}</small></div>`).join("") : httpRows.length ? httpRows.slice(0, 4).map(row => `<div class="evidence-row"><b>${esc(row.title || "HTTP record")}</b><small>${esc(row.url || row.host || "Address not collected")}${row.status_code ? ` / HTTP ${esc(row.status_code)}` : ""}</small></div>`).join("") : '<p class="empty-state compact-empty">Not collected</p>'}`;

  const rawText = rawOutputText(recon.raw);
  $("httpEvidence").innerHTML += `<details class="raw-evidence"><summary>Raw module output</summary><pre>${renderRawOutput(rawText)}</pre></details>`;

  const pages = Array.isArray(recon.pages) ? recon.pages : [];
  const endpoints = Array.isArray(recon.endpoints) ? recon.endpoints : [];
  const candidates = Array.isArray(recon.page_candidates) ? recon.page_candidates : [];
  panelState("pagesCount", pages.length || endpoints.length || candidates.length ? `${pages.length} pages / ${endpoints.length} endpoints` : statusFor(recon, ["katana"], "Not collected"));
  $("pagesEvidence").innerHTML = `<div class="evidence-label">RESPONSE-VERIFIED PAGES</div>${pages.length ? pages.slice(0, 12).map(page => `<div class="evidence-row"><code>${esc(page)}</code></div>`).join("") : '<p class="empty-state compact-empty">Not collected</p>'}<div class="evidence-label">ENDPOINTS</div>${endpoints.length ? endpoints.slice(0, 12).map(endpoint => `<div class="evidence-row"><code>${esc(endpoint)}</code></div>`).join("") : '<p class="empty-state compact-empty">Not collected</p>'}<div class="evidence-label">URL CANDIDATES / NOT RESPONSE-VERIFIED</div>${candidates.length ? candidates.slice(0, 8).map(candidate => `<div class="evidence-row"><code>${esc(candidate)}</code></div>`).join("") : '<p class="empty-state compact-empty">Not collected</p>'}`;
  addMissingEvidenceGuidance();

  const findings = state.findings.filter(item => item.target_id === current?.id);
  $("findingCount").textContent = `${findings.length} RECORDED`;
  $("findingsSummary").innerHTML = findings.length ? findings.slice(0, 8).map(item => `<div class="evidence-row finding-row"><span class="severity-tag">${esc(item.severity || "Unrated")}</span><b>${esc(item.title || "Untitled finding")}</b><small>${esc(item.asset || "Asset not specified")}</small></div>`).join("") : '<p class="empty-state">No findings recorded for this target.</p>';
  renderSessionOverview(fullSession);
}

function renderTerminal(node, events = [], emptyMessage = "No events recorded.") {
  if (!node) return;
  if (!events.length) { node.innerHTML = `<p class="empty-state">${esc(emptyMessage)}</p>`; return; }
  node.innerHTML = events.slice(-35).map(event => `<div class="event-row"><time>${esc(new Date(event.at).toLocaleTimeString())}</time><b>${esc(moduleLabel(event.module || "Activity"))}</b><span class="status-${statusKey(event.status)}">${esc(statusLabel(event.status || "unknown"))}</span><small>${esc(event.detail || "No detail supplied")}</small></div>`).join("");
}
function rawOutputText(raw) {
  if (typeof raw === "string") return raw;
  if (!raw || typeof raw !== "object") return "";
  return Object.entries(raw).map(([module, output]) => {
    const text = typeof output === "string" ? output : JSON.stringify(output, null, 2);
    return `--- ${moduleLabel(module)} ---\n${text || ""}`;
  }).join("\n\n");
}
function renderRawOutput(value) { return esc(value || "No raw output"); }

// The adapter stores note content as Markdown files under each target directory.
// Only open-tab IDs are kept in sessionStorage; note text is never browser-only.
function noteContext() { return current?.id || ""; }
function activeNote() { return notes.find(note => note.id === activeNoteId) || null; }
function noteSaveState(message, className = "") { $("noteSaveState").textContent = message; $("noteSaveState").className = className; }
function noteKey(note = activeNote()) { return note && noteStorageContext ? `${noteStorageContext}:${note.id}` : ""; }
function restoreNoteSaveState(note = activeNote()) {
  const key = noteKey(note);
  if (!key) { $("retrySaveButton").hidden = true; return; }
  const saved = noteAutosaver.status(key);
  if (saved.state === "failed") {
    noteSaveState("Save failed", "is-error"); $("retrySaveButton").hidden = false;
    $("retrySaveButton").title = `Retry save: ${saved.error?.message || "request failed"}`;
  } else if (saved.state === "saving") {
    noteSaveState("Saving…", "is-unsaved"); $("retrySaveButton").hidden = true;
  } else if (saved.state === "unsaved") {
    noteSaveState("Unsaved", "is-unsaved"); $("retrySaveButton").hidden = false;
  } else {
    noteSaveState("Saved", "is-saved"); $("retrySaveButton").hidden = true;
  }
}
function noteTabsKey() { return `recondeck.open-notes.v1:${noteStorageContext}`; }
async function renderNotesForTarget(force = false) {
  const targetId = noteContext();
  if (!targetId) {
    noteLoadToken++; noteLoadingContext = ""; noteLoadFailedContext = "";
    noteStorageContext = ""; notes = []; openNoteIds = []; activeNoteId = "";
    renderNoteTabs(); $("notesEditor").value = ""; $("notesEditor").disabled = true;
    $("retryNotesButton").hidden = true;
    $("retrySaveButton").hidden = true;
    noteSaveState("Select a target to load its notes."); return;
  }
  if (!force && targetId === noteStorageContext && $("notesEditor").dataset.ready === "true") return;
  if (!force && noteLoadFailedContext === targetId) return;
  if (noteLoadingContext === targetId) return;
  noteLoadingContext = targetId; noteLoadFailedContext = ""; $("retryNotesButton").hidden = true;
  const token = ++noteLoadToken;
  try {
    await flushNotes();
    if (token !== noteLoadToken || current?.id !== targetId) return;
    noteStorageContext = targetId;
    notes = []; openNoteIds = []; activeNoteId = ""; $("notesEditor").value = ""; $("legacyNotesNotice").hidden = true; renderNoteTabs();
    $("notesEditor").dataset.ready = "false"; $("notesEditor").disabled = true;
    noteSaveState("Loading target notes…");
    const saved = await window.reconNotesStore.list(targetId);
    if (token !== noteLoadToken || current?.id !== targetId) return;
    notes = saved.notes || [];
    let prefs = {};
    try { prefs = JSON.parse(sessionStorage.getItem(noteTabsKey()) || "{}"); } catch { prefs = {}; }
    openNoteIds = Array.isArray(prefs.open) ? prefs.open.filter(id => notes.some(note => note.id === id)) : [];
    if (!openNoteIds.length) openNoteIds = notes.map(note => note.id);
    activeNoteId = openNoteIds.includes(prefs.active) ? prefs.active : openNoteIds[0] || "";
    $("notesEditor").dataset.ready = "true";
    $("notesEditor").disabled = false;
    const restored = activeNote() && readNoteDraft(activeNote());
    if (restored !== null && activeNote()) activeNote().content = restored;
    $("notesEditor").value = activeNote()?.content || "";
    let legacy = null;
    try { legacy = window.reconNotesStore.readLegacy(targetId); } catch { /* legacy browser storage is optional */ }
    legacyNotes = legacy?.notes?.filter(note => !(saved.legacy_imported || {})[note.id]) || [];
    $("legacyNotesNotice").hidden = !legacyNotes.length;
    renderNoteTabs(); updateLineNumbers(); saveOpenNotePrefs();
    for (const note of notes) noteAutosaver.seed(`${targetId}:${note.id}`, note.content);
    if (restored !== null && activeNote()) { noteAutosaver.edit(noteKey(), restored); void persistNotes(); }
    else restoreNoteSaveState();
    noteLoadFailedContext = "";
  } catch (error) {
    if (token !== noteLoadToken) return;
    notes = []; openNoteIds = []; activeNoteId = ""; renderNoteTabs();
    $("notesEditor").dataset.ready = "false"; $("notesEditor").disabled = true;
    noteLoadFailedContext = targetId; $("retryNotesButton").hidden = false;
    const noteError = error.code === "NOTES_FILE_MISSING"
      ? `Saved note file missing: ${error.message}. The note index was preserved; restore this file from a backup or inspect the active data folder in Tools & setup.`
      : error.code === "NOTES_UNAVAILABLE"
        ? `Saved notes could not be read: ${error.message}. Existing note files were left untouched; check the active data folder in Tools & setup.`
        : `Notes request failed: ${error.message}. Check the active server and data folder in Tools & setup; if runtime paths are unavailable, restart ReconDeck from this project folder.`;
    noteSaveState(noteError, "is-error");
  } finally {
    if (noteLoadingContext === targetId) noteLoadingContext = "";
  }
}
function saveOpenNotePrefs() {
  if (!noteStorageContext) return;
  try { sessionStorage.setItem(noteTabsKey(), JSON.stringify({ active: activeNoteId, open: openNoteIds })); } catch { /* tab state is optional */ }
}
function noteDraftKey(note) { return `recondeck.note-draft.v1:${noteStorageContext}:${note.id}`; }
function readNoteDraft(note) {
  try { return sessionStorage.getItem(noteDraftKey(note)); } catch { return null; }
}
function renderNoteTabs() {
  const tablist = $("noteTabs"); tablist.replaceChildren();
  for (const note of notes.filter(item => openNoteIds.includes(item.id))) {
    const tab = document.createElement("button"); tab.type = "button"; tab.role = "tab"; tab.className = "note-tab"; tab.id = `note-tab-${note.id}`; tab.setAttribute("aria-controls", "notesEditor");
    tab.setAttribute("aria-selected", String(note.id === activeNoteId)); tab.textContent = note.name;
    tab.addEventListener("click", () => selectNote(note.id));
    const close = document.createElement("button"); close.type = "button"; close.className = "note-tab-close icon-button";
    close.setAttribute("aria-label", `Close ${note.name} tab`); close.title = `Close ${note.name} tab`; close.innerHTML = iconSvg("close"); close.addEventListener("click", () => closeNote(note.id));
    const item = document.createElement("span"); item.className = "note-tab-item"; item.append(tab, close); tablist.append(item);
  }
  const note = activeNote(); $("activeNoteName").textContent = note?.name || "No note open";
  if (note) $("notesEditor").setAttribute("aria-labelledby", `note-tab-${note.id}`); else $("notesEditor").removeAttribute("aria-labelledby");
  $("notesEditor").disabled = !note;
  for (const id of ["renameNoteButton", "closeNoteButton", "deleteNoteButton"]) $(id).disabled = !note;
  $("openNoteButton").disabled = !notes.some(item => !openNoteIds.includes(item.id));
  $("newNoteButton").disabled = !noteStorageContext || notes.length >= 100;
}
async function selectNote(id) {
  if (!notes.some(note => note.id === id)) return;
  await flushNotes(); activeNoteId = id;
  if (!openNoteIds.includes(id)) openNoteIds.push(id);
  const draft = activeNote() && readNoteDraft(activeNote());
  if (draft !== null && activeNote()) activeNote().content = draft;
  $("notesEditor").value = activeNote()?.content || ""; renderNoteTabs(); updateLineNumbers(); saveOpenNotePrefs();
  if (draft !== null) { noteAutosaver.edit(noteKey(), draft); void persistNotes(); }
  else restoreNoteSaveState();
  $("notesEditor").focus();
}
function scheduleNoteSave() {
  const note = activeNote(); if (!note) return;
  note.content = $("notesEditor").value; updateLineNumbers();
  try { sessionStorage.setItem(noteDraftKey(note), note.content); } catch { /* local file save remains authoritative */ }
  noteAutosaver.edit(noteKey(note), note.content);
}
async function persistNotes() {
  const note = activeNote();
  if (!note || !noteStorageContext) return true;
  return noteAutosaver.flush(noteKey(note));
}
async function flushNotes() { const key = noteKey(); return key ? noteAutosaver.flush(key) : true; }
function updateLineNumbers() {
  const count = Math.max(1, $("notesEditor").value.split("\n").length);
  $("notesGutter").textContent = Array.from({ length: count }, (_, index) => index + 1).join("\n");
  $("notesGutter").scrollTop = $("notesEditor").scrollTop;
}
async function createNote() {
  if (!noteStorageContext) return toast("Select a target first.");
  const value = window.prompt("New Markdown note name", "recon-notes.md"); if (value === null) return;
  await flushNotes();
  try {
    const { note } = await window.reconNotesStore.create(noteStorageContext, { name: value, content: "" });
    notes.push(note); openNoteIds.push(note.id); activeNoteId = note.id;
    noteAutosaver.seed(`${noteStorageContext}:${note.id}`, note.content);
    $("notesEditor").value = ""; renderNoteTabs(); updateLineNumbers(); saveOpenNotePrefs(); noteSaveState("Saved in target files", "is-saved"); $("notesEditor").focus();
  } catch (error) { toast(error.message); }
}
async function renameNote() {
  const note = activeNote(); if (!note) return;
  const value = window.prompt("Rename note file", note.name); if (value === null) return;
  await flushNotes();
  try {
    const { note: updated } = await window.reconNotesStore.rename(noteStorageContext, note.id, value);
    Object.assign(note, updated); renderNoteTabs(); saveOpenNotePrefs();
  } catch (error) { toast(error.message); }
}
async function closeNote(id = activeNoteId) {
  if (!openNoteIds.includes(id)) return;
  await flushNotes(); const position = openNoteIds.indexOf(id); openNoteIds = openNoteIds.filter(item => item !== id);
  if (activeNoteId === id) activeNoteId = openNoteIds[Math.max(0, position - 1)] || openNoteIds[0] || "";
  $("notesEditor").value = activeNote()?.content || ""; renderNoteTabs(); updateLineNumbers(); saveOpenNotePrefs();
}
async function openExistingNote() {
  const available = notes.filter(note => !openNoteIds.includes(note.id)); if (!available.length) return;
  const choice = window.prompt(`Enter a note number to open:\n${available.map((note, i) => `${i + 1}. ${note.name}`).join("\n")}`, "1");
  const index = Number(choice) - 1; if (choice !== null && available[index]) await selectNote(available[index].id);
}
async function deleteActiveNote() {
  const note = activeNote(); if (!note || !confirmDelete(`Permanently delete ${note.name} from this target’s local notes?`)) return;
  await flushNotes();
  try {
    await window.reconNotesStore.remove(noteStorageContext, note.id);
    noteAutosaver.forget(`${noteStorageContext}:${note.id}`);
    try { sessionStorage.removeItem(noteDraftKey(note)); } catch { /* draft cleanup is optional */ }
    notes = notes.filter(item => item.id !== note.id); openNoteIds = openNoteIds.filter(id => id !== note.id);
    if (activeNoteId === note.id) activeNoteId = openNoteIds[0] || "";
    if (!notes.length) {
      const created = await window.reconNotesStore.create(noteStorageContext, { name: "overview.md", content: "# Overview\n\n" });
      notes = [created.note]; openNoteIds = [created.note.id]; activeNoteId = created.note.id;
    }
    $("notesEditor").value = activeNote()?.content || ""; renderNoteTabs(); updateLineNumbers(); saveOpenNotePrefs();
  } catch (error) { toast(error.message); }
}
async function importLegacyNotes() {
  if (!noteStorageContext || !legacyNotes?.length) return;
  const source = legacyNotes;
  try {
    const result = await window.reconNotesStore.importLegacy(noteStorageContext, source);
    notes = result.notes || []; openNoteIds = [...new Set([...openNoteIds, ...source.map(item => result.legacy_imported?.[item.id]).filter(Boolean)])];
    activeNoteId = openNoteIds.at(-1) || notes[0]?.id || ""; legacyNotes = [];
    $("legacyNotesNotice").hidden = true; $("notesEditor").value = activeNote()?.content || "";
    renderNoteTabs(); updateLineNumbers(); saveOpenNotePrefs(); toast("Browser notes imported; the browser backup was retained.");
  } catch (error) { toast(`Import failed: ${error.message}`); }
}
$("newNoteButton").addEventListener("click", createNote);
$("retryNotesButton").addEventListener("click", () => renderNotesForTarget(true));
$("retrySaveButton").addEventListener("click", () => { const key = noteKey(); if (key) void noteAutosaver.retry(key); });
$("openNoteButton").addEventListener("click", openExistingNote);
$("renameNoteButton").addEventListener("click", renameNote);
$("closeNoteButton").addEventListener("click", () => closeNote());
$("deleteNoteButton").addEventListener("click", deleteActiveNote);
$("importLegacyNotesButton").addEventListener("click", importLegacyNotes);
$("notesEditor").addEventListener("input", scheduleNoteSave);
$("notesEditor").addEventListener("scroll", () => { $("notesGutter").scrollTop = $("notesEditor").scrollTop; });
$("notesEditor").addEventListener("keydown", event => {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "s") { event.preventDefault(); persistNotes(); }
});
window.addEventListener("pagehide", () => {
  const key = noteKey();
  if (key && ["unsaved", "saving"].includes(noteAutosaver.status(key).state)) void persistNotes();
});

document.querySelectorAll(".fullscreen-toggle").forEach(button => button.addEventListener("click", async () => {
  const panel = $(button.dataset.fullscreenTarget);
  if (!panel) return;
  if (document.fullscreenElement === panel) { await document.exitFullscreen?.(); return; }
  if (panel.classList.contains("fullscreen-fallback")) { panel.classList.remove("fullscreen-fallback"); setIconButton(button, "fullscreen", `Fullscreen ${panel.id === "notesPane" ? "notes" : panel.querySelector("h2")?.textContent || "panel"}`); return; }
  try {
    if (!panel.requestFullscreen) throw Error("Fullscreen API unavailable");
    await panel.requestFullscreen();
  } catch { panel.classList.add("fullscreen-fallback"); setIconButton(button, "minimize", `Exit fullscreen ${panel.id === "notesPane" ? "notes" : panel.querySelector("h2")?.textContent || "panel"}`); }
}));
document.addEventListener("fullscreenchange", () => {
  document.querySelectorAll(".fullscreen-toggle").forEach(button => {
    const panel = $(button.dataset.fullscreenTarget);
    const label = panel && document.fullscreenElement === panel ? "Exit fullscreen" : `Fullscreen ${panel?.getAttribute("aria-labelledby") ? $(panel.getAttribute("aria-labelledby"))?.textContent || "panel" : panel?.id === "notesPane" ? "notes" : "panel"}`;
    setIconButton(button, document.fullscreenElement === panel ? "minimize" : "fullscreen", label);
  });
});
document.querySelectorAll(".fullscreen-toggle").forEach(button => setIconButton(button, "fullscreen", button.getAttribute("aria-label") || "Fullscreen panel"));
document.addEventListener("keydown", event => {
  if (event.key === "Escape") document.querySelectorAll(".fullscreen-fallback").forEach(panel => {
    panel.classList.remove("fullscreen-fallback");
    const button = panel.querySelector(".fullscreen-toggle");
    if (button) { setIconButton(button, "fullscreen", `Fullscreen ${panel.id === "notesPane" ? "notes" : panel.querySelector("h2")?.textContent || "panel"}`); button.focus(); }
  });
});

function openTarget() { modalReturnFocus = document.activeElement; $("targetModal").style.display = "grid"; $("newName").focus(); }
function closeModal(id) { $(id).style.display = "none"; if (modalReturnFocus?.focus) modalReturnFocus.focus(); }
async function addTarget() {
  const name = $("newName").value.trim(), domain = $("newDomain").value.trim();
  if (!name || !domain || !$("newAuth").checked) return toast("Enter a project, root domain, and confirm authorization.");
  try {
    await flushNotes();
    const data = await api("/api/targets", { name, domain, authorized: true });
    closeModal("targetModal"); $("newName").value = ""; $("newDomain").value = ""; $("newAuth").checked = false;
    await refresh(); current = state.targets.find(target => target.id === data.target.id) || current; render(); renderConsole(); showView("home"); toast("Target project created.");
  } catch (error) { toast(error.message); }
}
async function addScope() {
  if (!current) return toast("Select a target first.");
  const type = $("scopeType").value, value = $("scopeValue").value.trim();
  if (!value) return toast("Enter a scope value.");
  if ($("scopeAuth").checked && !confirmDelete(`Confirm written authorization for ${type === "wildcard" ? "every matching subdomain under this explicit wildcard" : "this exact boundary"}. Imported candidates still require policy review.`)) return;
  try {
    await api(`/api/targets/${current.id}/scopes`, { type, value, notes: $("scopeNotes").value.trim(), program_ref: $("scopeProgramRef").value.trim(), expires_at: $("scopeExpiry").value, authorized: $("scopeAuth").checked });
    $("scopeValue").value = ""; $("scopeNotes").value = ""; $("scopeProgramRef").value = ""; $("scopeExpiry").value = ""; $("scopeAuth").checked = false;
    await refresh(); toast("Scope saved. Review its authorization state before scanning.");
  } catch (error) { toast(error.message); }
}
async function reviewLegacyScope(id) {
  const scope = current?.scopes?.find(item => item.id === id);
  if (!scope) return;
  const answer = window.prompt(`Legacy scope ${scope.value} may previously have included subdomains. Type EXACT to keep only ${scope.value}, or WILDCARD to authorize matching subdomains as *.${scope.value}.`, "EXACT");
  if (answer === null) return;
  const coverage = answer.trim().toLowerCase() === "exact" ? "exact" : answer.trim().toLowerCase() === "wildcard" ? "wildcard" : "";
  if (!coverage) return toast("Enter EXACT or WILDCARD; no scope was changed.");
  if (!confirmDelete(`Confirm you are authorized for ${coverage === "exact" ? `only ${scope.value}` : `matching subdomains under *.${scope.value}`}. Historical scan evidence will remain unchanged.`)) return;
  try { await api(`/api/scopes/${id}/review`, { coverage, authorized: true }); await refresh(); toast(`Legacy scope reviewed as ${coverage === "exact" ? "exact domain" : "wildcard subdomains"}.`); }
  catch (error) { toast(error.message); }
}
async function confirmScope(id) {
  if (!confirmDelete("Confirm this exact scope is authorized and that any program eligibility was reviewed?")) return;
  try { await api(`/api/scopes/${id}/confirm`, { authorized: true }); await refresh(); toast("Scope marked as confirmed."); }
  catch (error) { toast(error.message); }
}
async function setDefaultScope(id) {
  if (!current) return;
  try { await api(`/api/targets/${current.id}/default-scope`, { scope_id: id }); await refresh(); toast("Default scan scope updated."); }
  catch (error) { toast(error.message); }
}
async function editScope(id) {
  const scope = current?.scopes?.find(item => item.id === id);
  if (!scope) return;
  const value = window.prompt("Scope value", scope.value); if (value === null) return;
  const notesValue = window.prompt("Authorization notes", scope.notes || ""); if (notesValue === null) return;
  const expiry = window.prompt("Optional expiry (YYYY-MM-DD)", scope.expires_at || ""); if (expiry === null) return;
  const programRef = window.prompt("Optional program reference", scope.program_ref || ""); if (programRef === null) return;
  const changed = value.trim() !== scope.value;
  const authorized = changed && confirmDelete("This changes the authorized boundary. Confirm you have explicit authorization for the edited scope?");
  try { await api(`/api/scopes/${id}/edit`, { value: value.trim(), type: scope.type, notes: notesValue, expires_at: expiry.trim(), program_ref: programRef.trim(), authorized }); await refresh(); toast(changed && !authorized ? "Scope edited and marked as needing authorization." : "Scope updated."); }
  catch (error) { toast(error.message); }
}
async function removeScope(id) {
  const scope = current?.scopes?.find(item => item.id === id);
  if (!scope) return;
  const isDefault = scope.id === current.default_scope_id;
  const references = (current.recon_history || []).filter(row => historyScopes(row).some(snapshot => snapshot.id === id)).length;
  const effects = [
    isDefault ? "It is the current default scope." : "It is not the current default scope.",
    references ? `${references === 1 ? "One saved scan references" : `${references} saved scans reference`} this scope; their saved scope snapshots and evidence will remain.` : "No saved scan records reference this scope."
  ].join(" ");
  if (!confirmDelete(`Delete scope ${scope.value}? ${effects} This removes it only from the current authorized scope list.`)) return;
  try { await api(`/api/scopes/${id}/delete`, { confirm: true }); await refresh(); toast("Scope removed."); }
  catch (error) { toast(error.message); }
}
async function removeTarget() {
  if (!current || !confirmDelete(`Delete ${current.name} and its local target data?`)) return;
  try { await api("/api/delete/target", { target_id: current.id, confirm: true }); current = null; await refresh(); showView("targets"); toast("Target and local records deleted."); }
  catch (error) { toast(error.message); }
}
async function removeScan(id) {
  if (!current || !confirmDelete(`Delete saved scan record ${id}?`)) return;
  try { await api("/api/delete/scan", { target_id: current.id, scan_id: id, confirm: true }); await refresh(); toast("Saved scan record deleted."); }
  catch (error) { toast(error.message); }
}
async function importProgram() {
  if (importBusy || !current) return;
  const url = $("programUrl").value.trim(); if (!url) return toast("Enter the public program URL.");
  importBusy = true; $("importButton").disabled = true; $("importResult").textContent = "Fetching the supplied public page with bounded time and size limits…";
  try {
    const { program } = await api("/api/program-import", { url });
    await api(`/api/targets/${current.id}/program-import`, { program });
    await refresh(); renderProgram(program);
  } catch (error) { $("importResult").textContent = `Import failed: ${error.message}`; $("importResult").className = "notice error-state"; }
  finally { importBusy = false; $("importButton").disabled = false; }
}
function renderProgram(program) {
  const inCandidates = program.in_scope_candidates || [], outCandidates = program.out_of_scope_candidates || [];
  const originalUrl = /^https?:\/\//i.test(program.program_url || "") ? `<a href="${esc(program.program_url)}" target="_blank" rel="noopener noreferrer">${esc(program.program_url)}</a>` : esc(program.program_url || "Not provided");
  $("importResult").className = `notice ${program.status === "review_required" ? "success-state" : ""}`;
  $("importResult").innerHTML = `<b>${esc(statusLabel(program.status))}</b> / fetched ${esc(timeText(program.extracted_at))}<p>${esc(program.notes || "No importer note supplied.")}</p><p>Program: ${esc(program.program_name || "Not identified")}</p><details><summary>Review source policy text (${(program.policy_text || "").length} characters)</summary><pre class="scanlog imported-text">${esc(program.policy_text || "No policy text extracted")}</pre></details><h3>In-scope candidates</h3>${inCandidates.length ? inCandidates.map((item, i) => `<label class="check candidate"><input type="checkbox" class="candidate-in" value="${esc(item)}" id="candidate-${i}"> ${esc(item)} <small>unverified</small></label>`).join("") : '<p class="muted">No in-scope candidates extracted.</p>'}<h3>Out-of-scope candidates</h3>${outCandidates.map(item => `<div class="candidate out">${esc(item)}</div>`).join("") || '<p class="muted">None confidently extracted.</p>'}<p>Source: ${originalUrl}</p><button class="btn compact" onclick="confirmImportedCandidates()" ${inCandidates.length ? "" : "disabled"}>Add reviewed candidates</button>`;
}
async function confirmImportedCandidates() {
  const chosen = [...document.querySelectorAll(".candidate-in:checked")].map(node => node.value);
  if (!chosen.length) return toast("Select a candidate after reviewing it against the original policy.");
  if (!confirmDelete(`Add ${chosen.length} reviewed candidates as confirmed scopes? No scan will start automatically.`)) return;
  const program = current?.program_imports?.at(-1);
  try {
    for (const value of chosen) await api(`/api/targets/${current.id}/scopes`, { type: "hostname", value, notes: `Reviewed imported candidate from ${program?.program_url || "public program page"}`, program_ref: program?.program_url || "", authorized: true });
    await refresh(); toast(`${chosen.length} reviewed scopes saved. No scan was started.`);
  } catch (error) { await refresh(); toast(`Some candidates may have been saved before the error: ${error.message}`); }
}

async function startScan(scanType = "scope") {
  if (scanBusy || scanPreparation) return;
  if (!current) return toast("Select a target before scanning.");
  const scopeIds = [...document.querySelectorAll(".scan-scope:checked")].map(input => input.value);
  if (scanType === "scope" && (!scopeIds.length || scopeIds.length > 4)) { $("scanMessage").textContent = "Select between one and four confirmed scopes for this scope scan."; return; }
  if (scanType === "target" && !current.scopes?.some(scope => scope.id === current.default_scope_id && scope.authorization_status === "confirmed" && !isExpired(scope))) { $("scanMessage").textContent = "Set a confirmed, current default scope before the target scan."; return; }
  if (!$("authCheck").checked) { $("scanMessage").textContent = "Confirm authorization for this scan before starting."; return; }
  const targetId = current.id;
  scanBusy = true; updateScopeChoices(); $("scanMessage").textContent = "Finding passive candidates and preparing an exact host allowlist. No DNS resolution or active probes run in this step.";
  $("eventLogState").textContent = "PREPARING AUTHORIZED HOSTS";
  let scanOutcome = "";
  try {
    const dkimSelectors = $("dkimSelectors").value.split(/[\s,]+/).filter(Boolean);
    if (dkimSelectors.length > 10) throw Error("Enter no more than 10 DKIM selectors.");
    const preparation = await api("/api/scan/prepare", { target_id: targetId, scan_type: scanType, scope_ids: scanType === "scope" ? scopeIds : [], authorized: true });
    if (current?.id !== targetId) throw Error("The selected target changed during preparation. Prepare again.");
    scanPreparation = { ...preparation, dkim_selectors: dkimSelectors };
    renderScanPreparation();
    $("scanReviewDialog").showModal();
    $("scanMessage").textContent = preparation.blocked_reason || "Review the exact host list and active request counts before continuing.";
    return;
  } catch (error) { $("scanMessage").textContent = `Preparation failed: ${error.message}`; toast(error.message); }
  finally { scanBusy = false; updateScopeChoices(); }
}

function renderScanPreparation() {
  const prep = scanPreparation;
  if (!prep) return;
  const counts = prep.counts || {};
  $("scanPreparationSummary").innerHTML = `<div class="scan-counts"><article><b>${esc(counts.discovered ?? 0)}</b><span>Discovered candidates<br><small>passive, unverified</small></span></article><article><b>${esc(counts.authorized ?? 0)}</b><span>Authorized discovered candidates</span></article><article><b>${esc(counts.excluded ?? 0)}</b><span>Excluded candidates<br><small>outside selected scopes</small></span></article><article><b>${esc(counts.active_hosts ?? 0)}</b><span>Exact hosts for active checks</span></article></div><h3>Planned active requests</h3><dl class="active-request-counts">${Object.entries(prep.active_requests || {}).map(([label, count]) => `<div><dt>${esc(label)}</dt><dd>${esc(count)}</dd></div>`).join("") || "<div><dt>Active requests</dt><dd>None</dd></div>"}</dl>${prep.blocked_reason ? `<p class="notice error-state">${esc(prep.blocked_reason)}</p>` : ""}`;
  $("scanAuthorizedHosts").innerHTML = prep.authorized_hosts?.length ? prep.authorized_hosts.map(host => `<li><code>${esc(host)}</code></li>`).join("") : '<li class="empty-state">No confirmed host is authorized for active checks.</li>';
  $("scanExcludedHosts").innerHTML = prep.excluded_candidates?.length ? prep.excluded_candidates.map(host => `<li><code>${esc(host)}</code></li>`).join("") : '<li class="empty-state">No discovered candidates were excluded.</li>';
  $("confirmActiveHosts").checked = false;
  $("confirmActiveHosts").disabled = !prep.authorized_hosts?.length;
  $("confirmPreparedScanButton").disabled = true;
}
function cancelScanPreparation() {
  scanPreparation = null;
  $("scanReviewDialog").close();
  $("scanMessage").textContent = "Prepared host list discarded. No active requests were sent.";
  updateScopeChoices();
}
async function confirmPreparedScan() {
  if (scanBusy || !scanPreparation || !$("confirmActiveHosts").checked) return;
  const prep = scanPreparation;
  const targetId = current?.id;
  if (!targetId || prep.target_id !== targetId) return toast("The selected target changed. Prepare the scan again.");
  scanBusy = true; updateScopeChoices(); $("confirmPreparedScanButton").disabled = true;
  $("scanReviewDialog").close();
  $("scanMessage").textContent = `Starting active checks for ${prep.authorized_hosts.length} confirmed host(s)…`;
  panelState("eventLogState", "Scan starting");
  terminalEvents.set(targetId, []); renderTerminal($("scanActivity"), [], "Waiting for the local scan job to return events.");
  let scanOutcome = "";
  try {
    const job = await api("/api/scan", { target_id: targetId, scan_type: prep.scan_type, scope_ids: prep.scopes.map(scope => scope.id),
      dkim_selectors: prep.dkim_selectors, authorized: true, confirm_active_hosts: true,
      preparation_id: prep.preparation_id, active_hosts: prep.authorized_hosts });
    scanPreparation = null;
    const scanType = prep.scan_type;
    selectedSessionId = job.session_id || job.id; selectedResultScope = "all"; activeSession = null;
    activeSessionTargetId = targetId;
    const runningOption = document.createElement("option"); runningOption.value = selectedSessionId; runningOption.textContent = `${statusLabel(scanType)} scan · running`;
    $("sessionSelect").append(runningOption); $("sessionSelect").value = selectedSessionId;
    while (true) {
      await new Promise(resolve => setTimeout(resolve, 900));
      const currentJob = await api(`/api/scan/job?id=${encodeURIComponent(job.id)}`);
      const latest = currentJob.events || [];
      terminalEvents.set(targetId, latest);
      if (current?.id === targetId && selectedSessionId === (job.session_id || job.id)) {
        activeSession = { session_id: job.session_id || job.id, scan_type: scanType, started_at: job.started_at, selected_scope_snapshots: job.selected_scope_snapshots || [], events: latest, status: currentJob.state };
        renderEvidence();
      }
      if (!["queued", "running"].includes(currentJob.state)) {
        scanOutcome = currentJob.state === "completed" ? `Saved scan: ${statusLabel(currentJob.result.status)} coverage.` : `${statusLabel(currentJob.state)}: ${currentJob.error || "No scan result was saved."}`;
        $("scanMessage").textContent = scanOutcome;
        break;
      }
      $("scanMessage").textContent = "Scan running. Showing events received from the local job; no progress estimate is used.";
    }
    await refresh();
    if (selectedSessionId) await loadSelectedSession();
    if (scanOutcome) $("scanMessage").textContent = scanOutcome;
  } catch (error) { scanPreparation = null; $("scanMessage").textContent = `Scan failed: ${error.message}`; toast(error.message); }
  finally { scanBusy = false; updateScopeChoices(); if (scanOutcome) $("scanMessage").textContent = scanOutcome; }
}

function renderFindings() {
  $("findingList").innerHTML = state.findings.map(item => `<div class="record-row"><span class="severity-tag">${esc(item.severity || "Unrated")}</span><span class="record-open"><span class="record-title">${esc(item.title)}</span><span class="record-subtitle">${esc(state.targets.find(target => target.id === item.target_id)?.domain || "Target unavailable")} / ${esc(item.asset || "Asset not specified")} / ${esc(timeText(item.created_at))}</span></span><span class="record-description">${esc(item.details || "")}</span><button class="quiet-button icon-button danger-text" onclick="removeFinding('${idSafe(item.id)}')" aria-label="Delete finding ${esc(item.title || "Untitled")}" title="Delete finding">${iconSvg("delete")}</button></div>`).join("") || '<p class="empty-state">No findings have been recorded.</p>';
}
async function removeFinding(id) {
  if (!confirmDelete("Delete this finding from local records?")) return;
  try { await api("/api/delete/finding", { finding_id: id, confirm: true }); await refresh(); renderFindings(); toast("Finding deleted."); }
  catch (error) { toast(error.message); }
}
function renderSelects() {
  const options = state.targets.map(target => `<option value="${idSafe(target.id)}">${esc(target.name)} / ${esc(target.domain)}</option>`).join("") || '<option value="">Create a target first</option>';
  const priorTarget = $("reportTarget").value;
  const priorFinding = $("findingTarget").value;
  $("reportTarget").innerHTML = options;
  $("findingTarget").innerHTML = options;
  const reportTarget = state.targets.some(target => target.id === priorTarget) ? priorTarget : current?.id || state.targets[0]?.id || "";
  const findingTarget = state.targets.some(target => target.id === priorFinding) ? priorFinding : current?.id || state.targets[0]?.id || "";
  if (reportTarget) $("reportTarget").value = reportTarget;
  if (findingTarget) $("findingTarget").value = findingTarget;
  renderReportSessions();
}
function renderReportSessions() {
  const targetId = $("reportTarget").value;
  const target = state.targets.find(item => item.id === targetId);
  const history = target?.recon_history || [];
  const options = history.map(row => ({ row, id: sessionIdFor(row) })).filter(item => item.id).reverse();
  const select = $("reportSession");
  select.innerHTML = options.length ? options.map(({ row, id }) => `<option value="${id}">${esc(scanTypeLabel(row.scan_type))} / ${esc(statusLabel(row.status || "unknown"))} / ${esc(timeText(row.completed_at || row.scanned_at))}</option>`).join("") : '<option value="">No saved sessions</option>';
  select.disabled = !options.length;
  if (reportSessionTargetId !== targetId || !options.some(item => item.id === reportSessionId)) {
    const consoleChoice = current?.id === targetId && options.some(item => item.id === selectedSessionId) ? selectedSessionId : "";
    reportSessionId = consoleChoice || options[0]?.id || "";
    reportSessionTargetId = targetId;
  }
  select.value = reportSessionId;
}
$("reportTarget").addEventListener("change", () => { reportSessionTargetId = ""; reportSessionId = ""; renderReportSessions(); });
$("reportSession").addEventListener("change", () => { reportSessionId = $("reportSession").value; reportSessionTargetId = $("reportTarget").value; });
function openFinding(id) { modalReturnFocus = document.activeElement; renderSelects(); if (id) $("findingTarget").value = id; $("findingModal").style.display = "grid"; $("findingTarget").focus(); }
async function addFinding() {
  const finding = { target_id: $("findingTarget").value, title: $("findingTitle").value.trim(), severity: $("findingSeverity").value, asset: $("findingAsset").value.trim(), details: $("findingDetails").value.trim(), remediation: $("findingFix").value.trim() };
  if (!finding.target_id || !finding.title) return toast("Choose a target and enter a finding title.");
  try {
    await api("/api/findings", finding); closeModal("findingModal");
    $("findingTitle").value = ""; $("findingAsset").value = ""; $("findingDetails").value = ""; $("findingFix").value = "";
    await refresh(); renderFindings(); toast("Finding saved.");
  } catch (error) { toast(error.message); }
}
async function printReport() {
  if (reportBusy) return;
  const target = state.targets.find(item => item.id === $("reportTarget").value);
  if (!target) return toast("Add a target first.");
  const win = window.open("", "_blank");
  if (!win) return toast("Allow pop-ups to prepare the local report.");
  const sessionId = idSafe($("reportSession").value);
  if (!sessionId) { win.close(); $("reportStatus").textContent = "Select a saved session before generating a report."; return; }
  reportBusy = true; $("generateReportButton").disabled = true; $("reportStatus").textContent = "Loading the selected session…";
  try {
    const session = await api(`/api/targets/${target.id}/sessions/${sessionId}`);
    if (session.session_id && session.session_id !== sessionId) throw Error("The server returned a different session ID than selected.");
    const findings = state.findings.filter(item => item.target_id === target.id);
    win.document.open();
    win.document.write(window.ReconDeckReport.buildReportHtml({
      target,
      session,
      findings,
      includeRaw: $("includeReportRaw").checked,
      reportTitle: $("reportName").value,
      reportNotes: $("reportNotes").value,
      selectedSessionId: sessionId,
      helpers: { statusLabel, scanTypeLabel, moduleLabel, timeText }
    }));
    win.document.close();
    $("reportStatus").textContent = `Prepared report from saved session ${sessionId}.`;
  } catch (error) {
    win.close();
    $("reportStatus").textContent = `Report could not load session ${sessionId}: ${error.message}. Choose another saved record or check the active data folder.`;
  } finally { reportBusy = false; $("generateReportButton").disabled = false; }
}

async function checkSetup() {
  $("setupStatus").textContent = "CHECKING";
  $("runtimeStatus").textContent = "CHECKING";
  try {
    const [setupResult, runtimeResult] = await Promise.all([
      api("/api/setup").then(report => ({ report })).catch(error => ({ error })),
      api("/api/diagnostics").then(value => ({ value })).catch(error => ({ error }))
    ]);
    if (runtimeResult.error) {
      const error = runtimeResult.error;
      const stale = error.status === 404;
      $("runtimeStatus").textContent = stale ? "RESTART REQUIRED" : "UNAVAILABLE";
      $("runtimeInfo").innerHTML = `<p class="${stale ? "notice" : "error-state"}">${stale ? "This server does not provide runtime diagnostics. Its backend may be older than the files currently being served. Stop it deliberately, then restart ReconDeck from the intended project folder with <code>python app.py</code>. Do not start a second server on the same port." : `Runtime paths could not be read: ${esc(error.message)}. Check that the local backend is responding.`}</p>`;
    } else {
      const runtime = runtimeResult.value;
      $("runtimeStatus").textContent = `PID ${runtime.pid} / ${runtime.host}:${runtime.port}`;
      $("runtimeInfo").innerHTML = `<dl class="runtime-paths"><div><dt>Project</dt><dd><code>${esc(runtime.project_dir)}</code></dd></div><div><dt>Local data</dt><dd><code>${esc(runtime.data_dir)}</code></dd></div><div><dt>Web assets</dt><dd><code>${esc(runtime.web_dir)}</code></dd></div><div><dt>Server started</dt><dd>${esc(timeText(runtime.server_started_at))}</dd></div></dl>`;
    }
    if (setupResult.error) throw setupResult.error;
    const report = setupResult.report;
    window.recondeckSetup = report;
    const ready = report.items.filter(item => item.available).length;
    $("setupStatus").textContent = `${ready}/${report.items.length} TOOLS READY`;
    $("setupRows").innerHTML = `<div class="setuprow"><span>Operating system</span><span class="ok">READY</span><code>${esc(report.os)}</code></div>` + report.items.map(item => `<div class="setuprow"><span><b>${esc(item.name)}</b><br><small>${esc(item.description)}</small></span><span class="${item.available ? "ok" : "needed"}">${item.available ? "READY" : "MISSING"}</span><code>${esc(item.runtime === "native" ? `Native: ${item.detail}` : item.runtime === "docker" ? `Docker: ${item.detail}` : item.detail)}</code></div>`).join("") + `<div class="setuprow"><span>Docker runtime</span><span class="${report.docker_ready ? "ok" : "needed"}">${report.docker_ready ? "READY" : report.docker_cli ? "CLI ONLY" : "NOT RUNNING"}</span><code>${esc(report.docker_ready ? "Official images available." : report.docker_cli ? "Start Docker Desktop or continue with native tools." : `Install for your OS: ${report.docker_guide}`)}</code></div>`;
  } catch (error) {
    $("setupStatus").textContent = "CHECK FAILED";
    $("setupRows").innerHTML = `<div class="notice error-state">${esc(error.message)}</div>`;
    if ($("runtimeStatus").textContent !== "RESTART REQUIRED") {
      $("runtimeStatus").textContent = "UNAVAILABLE";
      $("runtimeInfo").innerHTML = `<p class="error-state">The active server configuration could not be read: ${esc(error.message)}</p>`;
    }
  }
}
async function installTools() {
  if (setupBusy) return;
  if (!$("installConfirm").checked) return toast("Confirm tool installation first.");
  setupBusy = true; $("installButton").disabled = true; $("installState").textContent = "Starting allow-listed setup…";
  try {
    const job = await api("/api/setup/install", { confirm_install: true });
    while (true) {
      await new Promise(resolve => setTimeout(resolve, 1100));
      const currentJob = await api(`/api/setup/job?id=${encodeURIComponent(job.id)}`);
      renderTerminal($("setupPanes"), (currentJob.events || []).map(event => ({ ...event, module: event.module || "setup" })), "Waiting for setup events.");
      if (!["queued", "running"].includes(currentJob.state)) { $("installState").textContent = `Setup ${statusLabel(currentJob.state)}.`; break; }
      $("installState").textContent = "Setup running. OS package operations may not stop immediately.";
    }
    await checkSetup();
  } catch (error) { $("installState").textContent = error.message; }
  finally { setupBusy = false; $("installButton").disabled = false; }
}
async function initWorkspace() { try { const result = await api("/api/init"); toast(`Workspace ready: ${result.path}`); await refresh(); } catch (error) { toast(error.message); } }

document.addEventListener("keydown", event => {
  const overlay = document.querySelector(".modalbg[style*='display: grid']");
  if (!overlay) return;
  if (event.key === "Escape") { closeModal(overlay.id); return; }
  if (event.key === "Tab") {
    const focusable = [...overlay.querySelectorAll("button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [href], [tabindex]:not([tabindex='-1'])")];
    if (!focusable.length) return;
    const first = focusable[0], last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
    else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
  }
});
load();

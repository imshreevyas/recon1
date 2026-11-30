"use strict";

(function exposeReconDeckReport(root, factory) {
  const report = factory();
  if (typeof module === "object" && module.exports) module.exports = report;
  if (root) root.ReconDeckReport = report;
})(typeof globalThis === "object" ? globalThis : this, () => {
  function escapeHtml(value = "") {
    return String(value).replace(/[&<>"']/g, character => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[character]);
  }

  function redactReportData(value, key = "") {
    if (/cookie|authorization|token|secret|password|api[_-]?key|session[_-]?id/i.test(key)) return "[REDACTED]";
    if (Array.isArray(value)) return value.map(item => redactReportData(item));
    if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([childKey, child]) => [childKey, redactReportData(child, childKey)]));
    if (typeof value !== "string") return value;
    return value
      .replace(/\b(set-cookie|cookie|authorization|proxy-authorization)\s*:\s*[^\r\n]*/gi, "$1: [REDACTED]")
      .replace(/\b(Bearer)\s+[A-Za-z0-9._~+/-]+=*/gi, "$1 [REDACTED]")
      .replace(/([?&](?:access_token|token|api_key|secret|password)=)[^&#\s]+/gi, "$1[REDACTED]")
      .replace(/\b(token|secret|password|api[_-]?key)\s*[:=]\s*[^\s,;&]+/gi, "$1=[REDACTED]");
  }

  function conciseRecord(record) {
    if (typeof record === "string" || typeof record === "number") return String(record);
    if (!record || typeof record !== "object") return "";
    if (typeof record.value === "string") return record.value;
    const parts = [];
    if (record.priority !== undefined) parts.push(`priority ${record.priority}`);
    for (const key of ["exchange", "target", "host", "address", "text", "data"]) if (typeof record[key] === "string" && record[key]) parts.push(record[key]);
    return parts.join(" / ") || "Record observed";
  }

  function emailRows(posture, helpers) {
    const groups = Array.isArray(posture?.scope_results) ? posture.scope_results : posture ? [posture] : [];
    const rows = [];
    const add = (domain, label, family) => {
      const query = family?.query || {};
      const records = query.records || family?.records || [];
      const values = (Array.isArray(records) ? records : [records]).map(conciseRecord).filter(Boolean);
      const indicators = (family?.indicators || []).map(item => Object.entries(item || {}).filter(([, value]) => ["string", "number", "boolean"].includes(typeof value)).map(([key, value]) => `${key.replaceAll("_", " ")}: ${value}`).join(" / ")).filter(Boolean);
      const tags = (family?.tags || []).map(item => Object.entries(item || {}).map(([key, value]) => `${key}=${value}`).join("; ")).filter(Boolean);
      const summary = [...values, ...indicators, ...tags].join("; ") || family?.detail || query.error || "No record value saved.";
      const detail = family?.detail || query.error || "";
      rows.push(`<tr><td>${helpers.safe(domain || "Not queried")}</td><td>${helpers.safe(label)}</td><td>${helpers.safe(query.query_name || "Not queried")}</td><td>${helpers.safe(helpers.statusLabel(family?.status || query.status || "not_run"))}</td><td>${helpers.safe(summary)}${detail && !summary.includes(detail) ? `<br>${helpers.safe(detail)}` : ""}</td><td>${helpers.safe(query.queried_at ? helpers.timeText(query.queried_at) : "Time unavailable")}</td></tr>`);
    };
    for (const item of groups) {
      const domain = item.queried_domain || "";
      if (item.mx) add(domain, "MX", item.mx);
      if (item.spf) add(domain, "SPF TXT", item.spf);
      if (item.dmarc) add(domain, "DMARC TXT", item.dmarc);
      if (item.dkim?.selectors?.length) item.dkim.selectors.forEach(selector => add(domain, `DKIM selector ${selector.selector}`, selector));
      else if (item.dkim) add(domain, "DKIM selectors", { status: item.dkim.status, detail: item.dkim.detail });
      if (!item.mx && !item.spf && !item.dmarc && !item.dkim) add(domain, "Email Posture", { status: item.status, detail: item.detail });
    }
    return rows.join("") || '<tr><td colspan="6">Email Posture was not collected in this saved session.</td></tr>';
  }

  function buildReportHtml({ target, session, findings = [], includeRaw = false, reportTitle, reportNotes, selectedSessionId, helpers }) {
    const safe = value => escapeHtml(redactReportData(value));
    const scopes = (session.selected_scope_snapshots || session.scopes || []).map(scope => {
      if (scope.type === "root_domain" && !(scope.coverage_reviewed === true && scope.coverage === "exact")) return `Legacy root-domain scope (coverage unclear; review required): ${scope.value || "Scope not recorded"}`;
      const label = scope.type === "wildcard" ? "Wildcard subdomains" : scope.type === "root_domain" || scope.type === "hostname" ? "Exact host/domain" : scope.type === "url" ? "Exact URL and path" : scope.type || "Scope";
      return `${label}: ${scope.value || "Scope not recorded"}`;
    });
    const modules = Object.entries(session.modules || {}).map(([key, value]) => `<tr><td>${safe(helpers.moduleLabel(key))}</td><td>${safe(helpers.statusLabel(value?.status || "unknown"))}</td><td>${safe(String(value?.detail || value?.error || "No additional detail").split("\n")[0].slice(0, 240))}</td></tr>`).join("") || '<tr><td colspan="3">Module coverage was not recorded for this session.</td></tr>';
    const counts = [
      [Array.isArray(session.hosts) ? session.hosts.length : "Not collected", "saved hosts"],
      [Array.isArray(session.pages) ? session.pages.length : "Not collected", "saved pages"],
      [Array.isArray(session.endpoints) ? session.endpoints.length : "Not collected", "saved endpoints"],
      [Array.isArray(session.ports) ? session.ports.length : "Not collected", "saved services"]
    ].map(([value, label]) => `<div class="summary-card"><b>${safe(value)}</b><span>${safe(label)}</span></div>`).join("");
    const findingRows = findings.map(item => `<tr><td>${safe(item.severity || "Unrated")}</td><td>${safe(item.title || "Untitled")}</td><td>${safe(item.asset || "Asset not specified")}</td><td>${safe(item.details || "")}</td><td>${safe(item.remediation || "")}</td></tr>`).join("") || '<tr><td colspan="5">No reviewed findings were recorded for this target.</td></tr>';
    const timestamp = session.completed_at || session.scanned_at || session.started_at;
    const title = String(reportTitle || "External Attack Surface Assessment").trim() || "External Attack Surface Assessment";
    const notes = String(reportNotes || "Authorized external surface assessment.").trim() || "Authorized external surface assessment.";
    const sessionId = session.session_id || selectedSessionId || "Not recorded";
    const email = emailRows(session.email_posture, { safe, statusLabel: helpers.statusLabel, timeText: helpers.timeText });
    const raw = includeRaw ? `<section class="raw-appendix"><h2>Appendix: redacted raw session data</h2><p>Sensitive fields and common cookie or bearer-token values were redacted before printing.</p><pre>${escapeHtml(JSON.stringify(redactReportData(session), null, 2))}</pre></section>` : "";

    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${safe(title)}</title><style>
      @page{size:A4;margin:16mm}*{box-sizing:border-box}body{margin:0;color:#18231d;background:#fff;font:11pt/1.45 Arial,Helvetica,sans-serif;overflow-wrap:anywhere}h1{margin:0 0 8mm;color:#164c30;font-size:23pt;line-height:1.2}h2{margin:9mm 0 3mm;color:#164c30;font-size:15pt;break-after:avoid}p{margin:2mm 0 4mm}dl{display:grid;grid-template-columns:36mm 1fr;gap:2mm 4mm;margin:0 0 6mm}dt{font-weight:700}dd{margin:0}table{width:100%;margin:3mm 0 8mm;border-collapse:collapse;table-layout:fixed;font-size:9.5pt}thead{display:table-header-group}th,td{padding:2.4mm;border:1px solid #aebbb2;text-align:left;vertical-align:top;white-space:normal;overflow-wrap:anywhere;word-break:break-word}th{background:#eaf1eb;color:#183b27}tr{break-inside:avoid;page-break-inside:avoid}.summary-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:3mm}.summary-card{padding:3mm;border:1px solid #bfcbc2;break-inside:avoid}.summary-card b,.summary-card span{display:block}.summary-card span{margin-top:1mm;color:#52645a;font-size:9pt}.report-notes{white-space:pre-wrap}.disclaimer{color:#52645a;font-size:9pt}.raw-appendix{break-before:page;page-break-before:always}.raw-appendix pre{max-height:none;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;padding:4mm;background:#f2f4f2;border:1px solid #c5cec8;font:8pt/1.35 Consolas,monospace}@media print{a{color:inherit;text-decoration:none}}
    </style></head><body><h1>${safe(title)}</h1><dl><dt>Target</dt><dd>${safe(target.name)} (${safe(target.domain)})</dd><dt>Saved session</dt><dd>${safe(sessionId)} · ${safe(helpers.scanTypeLabel(session.scan_type))}</dd><dt>Exact saved scope</dt><dd>${safe(scopes.join("; ") || "Scope snapshots not recorded")}</dd><dt>Scan time</dt><dd>${safe(timestamp ? helpers.timeText(timestamp) : "Not recorded")}</dd><dt>Overall status</dt><dd>${safe(helpers.statusLabel(session.status || "unknown"))}</dd><dt>Report generated</dt><dd>${safe(new Date().toLocaleString())}</dd></dl><h2>Report notes</h2><p class="report-notes">${safe(notes)}</p><h2>Evidence summary</h2><div class="summary-grid">${counts}</div><p class="disclaimer">Scanner output is evidence for review, not an automatic vulnerability verdict. Empty or unavailable results do not establish that a control is secure or absent.</p><h2>Module coverage</h2><table><thead><tr><th>Module</th><th>Status</th><th>Detail</th></tr></thead><tbody>${modules}</tbody></table><h2>Email Posture · passive DNS</h2><p class="disclaimer">Mail DNS is queried on the listed mail domain and is separate from web-host address inventory. Record values and lookup status are shown as observed.</p><table><thead><tr><th>Domain</th><th>Record family</th><th>Queried name</th><th>Status</th><th>Record summary / detail</th><th>Queried at</th></tr></thead><tbody>${email}</tbody></table><h2>Reviewed findings</h2><table><thead><tr><th>Severity</th><th>Finding</th><th>Asset</th><th>Evidence and details</th><th>Remediation</th></tr></thead><tbody>${findingRows}</tbody></table>${raw}<script>window.onload=()=>window.print()<\/script></body></html>`;
  }

  return Object.freeze({ buildReportHtml, redactReportData, emailRows });
});

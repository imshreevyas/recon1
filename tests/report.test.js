"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { buildReportHtml } = require("../web/report.js");

const helpers = {
  statusLabel: value => String(value),
  scanTypeLabel: value => value === "target" ? "Target scan" : value === "scope" ? "Scope scan" : "Scan type not recorded",
  moduleLabel: value => value.replaceAll("_", " "),
  timeText: value => value
};

function report(session, extra = {}) {
  return buildReportHtml({
    target: { name: "Demo & <Target>", domain: "example.test", recon: { session_id: "stale-session" } },
    session,
    findings: [{ severity: "High", title: "<script>alert(1)</script>", asset: "https://example.test/?token=publicish", details: "<img src=x>", remediation: "Encode <input>" }],
    selectedSessionId: "selected-session",
    reportTitle: "Report <test>",
    reportNotes: "<b>note</b>",
    helpers,
    ...extra
  });
}

test("report content comes from the selected session and uses readable summaries", () => {
  const html = report({
    session_id: "selected-session", scan_type: "scope", status: "partial", scanned_at: "2026-06-01T12:00:00Z",
    scopes: [{ type: "hostname", value: "api.example.test" }],
    hosts: [{ host: "api.example.test" }], pages: ["https://api.example.test/"], endpoints: [], ports: [],
    modules: { dnsx: { status: "completed", detail: "2 records" } },
    email_posture: { queried_domain: "example.test", mx: { status: "observed", query: { query_name: "example.test", queried_at: "2026-06-01T12:00:00Z", records: [{ value: "10 mx.example.test" }] } } },
    raw: { latest_only: "should not appear" }
  });
  assert.match(html, /selected-session/);
  assert.match(html, /Scope scan/);
  assert.match(html, /api\.example\.test/);
  assert.match(html, /2 records/);
  assert.match(html, /10 mx\.example\.test/);
  assert.doesNotMatch(html, /stale-session|latest_only|\{"value"/);
  assert.match(html, /@page\{size:A4/);
  assert.match(html, /table-header-group/);
});

test("user content is escaped and sensitive raw evidence is omitted by default", () => {
  const session = {
    session_id: "selected-session", scan_type: "target", status: "completed", scopes: [],
    modules: { httpx: { status: "completed", detail: "<svg onload=alert(1)>" } },
    raw: { headers: { Cookie: "sid=cookie-secret" }, text: "Set-Cookie: auth=header-secret\nAuthorization: Bearer bearer-secret" }
  };
  const html = report(session);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.match(html, /&lt;svg onload=alert\(1\)&gt;/);
  assert.match(html, /&lt;b&gt;note&lt;\/b&gt;/);
  assert.doesNotMatch(html, /cookie-secret|header-secret|bearer-secret|Appendix: redacted/);
});

test("opt-in raw appendix redacts cookie and bearer values before escaping", () => {
  const html = report({
    session_id: "selected-session", status: "partial", scopes: [],
    raw: { headers: { Cookie: "sid=cookie-secret" }, text: "Set-Cookie: auth=header-secret\nAuthorization: Bearer bearer-secret" }
  }, { includeRaw: true });
  assert.match(html, /Appendix: redacted raw session data/);
  assert.doesNotMatch(html, /cookie-secret|header-secret|bearer-secret/);
  assert.match(html, /\[REDACTED\]/);
});

test("legacy root-domain scan reports retain evidence and disclose ambiguous scope coverage", () => {
  const html = report({
    session_id: "selected-session", scan_type: "target", status: "partial", scanned_at: "2024-01-02T03:04:05Z",
    scopes: [{ id: "legacy-root", type: "root_domain", value: "example.test", authorization_status: "confirmed" }],
    hosts: [{ host: "api.example.test", source: "legacy evidence" }],
    modules: { dnsx: { status: "completed", detail: "Saved historical DNS evidence" } }
  });
  assert.match(html, /Legacy root-domain scope \(coverage unclear; review required\)/);
  assert.match(html, /example\.test/);
  assert.match(html, /1<\/b><span>saved hosts/);
  assert.match(html, /Saved historical DNS evidence/);
});

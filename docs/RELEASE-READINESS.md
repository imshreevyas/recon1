# ReconDeck UX Stabilization — Acceptance Evidence

Milestone: `RECONDECK_UX_STABILIZATION`

Verification host: Windows, Python 3.12.14, Node.js, Playwright Chromium

Date: 2026-12-04

## Reproduction

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
node --test tests/notes-autosave.test.js tests/report.test.js
node --check web/app.js
npm run test:browser
git -c safe.directory=C:/Users/SHRIKUNJ/Desktop/ReconApp diff --check
```

The browser harness starts the app on a random loopback port, checks that its reported data directory is a newly created temporary directory, resets that isolated workspace before each scenario, and removes it at teardown. Program imports and scan results use synthetic fixtures or mocked requests. No third-party scans ran. Browser output and Chromium are Git-ignored.

## Final local regression

| Suite/check | Result | Evidence |
| --- | --- | --- |
| Python | 107 run, 104 passed, 0 failed, 3 skipped | `python -m unittest discover -s tests -v`; file and directory symlink tests skip because this Windows account cannot create those links; POSIX process-group ordering test is platform-skipped on Windows |
| JavaScript | 7 passed, 0 failed | `node --test tests/notes-autosave.test.js tests/report.test.js` |
| Playwright | 14 passed, 0 failed | `npm run test:browser`; synthetic and mocked local app scenarios, including delayed project/scope/finding/report/setup/reset feedback, import failure recovery, and both delayed workspace refresh race cases |
| JavaScript syntax | Passed | `node --check web/app.js` and `node --check tests/browser/acceptance.spec.js` |
| Diff validation | Passed | `git diff --check`; only CRLF normalization warnings were emitted |

## Upstream integration and recovery checkpoint

- Initial branch: `main` at `a1b88f3`; configured upstream: `origin/main`.
- Fetch confirmed three incoming commits and zero outgoing commits: `d778184` (POSIX process-group cleanup race), `be30935` (restricted POSIX group cleanup), and merge commit `7ad02b8`.
- Incoming diff was limited to `recondeck/tooling.py` and `tests/test_tooling.py`, both modified locally. It changed process cleanup and added a POSIX signal-ordering test; no dependency, documentation, workflow, or UI changes came from upstream.
- Before integration, tracked and relevant untracked source changes were checkpointed with `git stash push --include-untracked`. Verified checkpoint: `stash@{0}` / `3becca716095ce517f8018c42cf52ed3942b4a7f`; it contains the working source/tests/docs but excludes ignored `.venv`, `node_modules`, Chromium, local ReconDeck data, and test output.
- Created local branch `feature/ux-stabilization` from `main` and fast-forwarded it to `7ad02b8`. Restored the checkpoint on top. No remote or Git identity configuration was changed.
- One content conflict occurred in `recondeck/tooling.py`. Resolution retains upstream's SIGTERM → wait interval → SIGKILL ordering without reaping the process-group leader between signals, and preserves local restricted-permission fallbacks plus Windows process-tree and cooperative scan-cancellation behavior. `tests/test_tooling.py` auto-merged with both the upstream POSIX ordering test and local cancellation test intact. No unresolved conflicts remain.
- The checkpoint remains in `stash@{0}` through the feature-branch commit and pull request review. No real workspace data or generated browser output is included in the source changes.

## Acceptance matrix

| Requirement | Result | Traceable evidence |
| --- | --- | --- |
| Scope management UI | PASS | Browser test `empty workspace, target wizard, scope management, program import, and inventory`: create/edit/delete scope, search, authorization state, import review, excluded-scope persistence checked in `/api/state` |
| Authorization invalidation and stale-review rejection | PASS | Browser test `scope defaults, multi-selection, selected authorization, and stale review rejection`; API test `test_scope_edit_invalidates_authorization_and_stale_review_cannot_start_scan` |
| Multiple scope selection and deselection | PASS | Same scope browser test verifies exact `scope_ids` in the preparation request after checking two, unchecking one, and checking the default scope |
| Configured default selection | PASS | Same browser test verifies target-scan preparation sends `scope_ids: []` and uses the saved default scope; Python session test `test_target_scan_is_pinned_to_the_saved_default_not_checked_scope_ids` |
| Excluded scope remains excluded | PASS | Scope browser test inspects persisted excluded scope state; Python tests `test_explicit_exclusions_override_exact_and_wildcard_inclusions` and `test_program_exclusion_and_imported_candidate_keep_distinct_authorization_states` |
| Active scan cancellation | PASS | Browser test `active scan cancellation acknowledges immediately and ends with a cancelled session`: immediate pending feedback, final cancelled session, no duplicate scan, no further module execution; API test `test_scan_cancel_acknowledges_request_without_claiming_running_work_has_stopped`; process-tree test `test_scan_cancellation_stops_owned_child_process_tree` |
| Execution reconnect and refresh | PASS | Browser test `refresh during active execution reconnects one job and restores its final session`: active job restored after reload, one scan creation, accurate completed outcome |
| Preparation reconnect and cancel | PASS | Browser test `reconnect to preparation, prevent duplicate scans, and cancel before active work` |
| Application-wide asynchronous loading audit | PARTIAL | Delayed synthetic E2E verifies project create/edit/delete, scope save/confirm/default, public program import success/failure, scan preparation/execution/cancellation/reconnect, historical session switching/deletion, note-save retry, finding save, report-fetch failure, setup checks, and workspace reset. Two additional E2E cases verify project switching during delayed refresh and an older refresh arriving after a newer refresh. Initial-load failure/timeout, request timeout recovery, candidate-adoption partial failure, notes CRUD/import failures, findings-load/delete failures, report success/print, setup failure/timeout, and backup failure still need dedicated coverage. |
| 100-record candidate inventory | PASS | Browser test `100 and 1,000 synthetic candidates stay bounded, searchable, and accurately counted`: total, bounded 100-row initial display, search, and authorization label |
| 1,000-record candidate inventory | PASS | Same browser test: total count, pagination to 200 rows, search, authorization label |
| 12,000-record candidate inventory | PASS | Browser test `synthetic scan lifecycle, 12,000 candidate paging, live events, and partial session`: total count, 200-row bounded display, search, synthetic scan lifecycle |
| Historical session integrity | PASS | Browser test `historical sessions and saved scope filters stay isolated from next-scan scopes and project evidence`: delayed stale load, switching sessions/result scopes, next-scan independence, selected and non-selected deletion, post-delete evidence clearing, unrelated target retained |
| Reset preserves global preference | PASS | Browser test `workspace backup, reset cancel/confirm, and four responsive viewports`: localStorage preference remains and sessionStorage draft clears |
| Reset protects active operations | PASS | API test `test_workspace_reset_rejects_active_preparation_and_active_execution` |
| Reset and backup snapshot serialization | PASS | API test `test_workspace_reset_waits_for_backup_snapshot_to_finish`; backup is streamed and has no user-selected destination path to overlap |
| File symlink escape protection | PASS in Linux CI; local test skipped | Test `test_workspace_reset_unlinks_file_symlink_without_touching_external_sentinel` passed on Ubuntu; this Windows account cannot create file symlinks. |
| Directory symlink escape protection | PASS in Linux CI; local test skipped | Test `test_workspace_reset_rejects_target_symlink_escape` passed on Ubuntu; this Windows account cannot create directory symlinks. |
| Windows junction protection | PASS | API test `test_workspace_reset_rejects_windows_junction_escape`; isolated outside sentinel remained intact |
| Responsive viewport overflow | PASS | Playwright checked 1280×720, 1366×768, 1440×900, and 1920×1080 with no horizontal document overflow |
| Actual browser zoom at 100%, 125%, and 150% | NOT RUN | Requires a visible browser interaction. Device scale factor was not substituted for zoom. Checklist is in README under Browser acceptance tests. |
| Windows regression | PASS (local and CI) | Full local Python, JavaScript, and Playwright suites passed; PR CI Python 3.10–3.13 and Windows browser E2E passed. Local file/directory symlink tests and POSIX-only ordering test skip on this host. |
| Linux regression | PASS in PR CI | Ubuntu Python 3.10–3.13 and Ubuntu browser E2E passed in workflow run [#18](https://github.com/imshreevyas/recon1/actions/runs/47208966545). |
| macOS regression | QUEUED | Python 3.10–3.13 jobs in PR CI run #18 have not been assigned runners yet. |
| Existing scope/security regression | PASS (local) | Full Python suite includes scope boundary, exclusions, path traversal, local Host/origin restrictions, process cancellation, import SSRF safeguards, and synthetic scanner tests |

## Asynchronous action inventory and remaining coverage

The shared `api()` helper enforces a 30-second request timeout; helper use does not by itself demonstrate complete loading behavior. The inventory contains 13 action families, each with at least one direct asynchronous feedback or race test path. Two browser cases now cover project switching during a delayed state refresh and out-of-order workspace refresh responses. These counts describe whether an action family has direct UX test evidence, not whether every branch within it is complete. Initial-load timeout/error recovery and several branch-level paths remain unverified, so the full audit remains partial.

| Action family | Evidence executed | Remaining unverified behavior |
| --- | --- | --- |
| Initialize / refresh (`/api/state`, `/api/init`) | Empty workspace startup; E2E verifies out-of-order refresh responses do not replace newer state | Initial-load failure/timeout and `/api/init` failure recovery |
| Active operation reconnect | Preparation reconnect and execution refresh E2E | Timeout/failure recovery for reconnect polling |
| Project create/edit/delete and switching | Browser tests cover delayed create/duplicate prevention, delayed edit/delete buttons, target/session switching, and switching projects during a delayed workspace refresh | Write failures for edit/delete |
| Scope management/review/default | Scope E2E covers modal, delayed save/confirm/default, multi-select, invalidation, exclusion state, and request boundaries | Delayed delete/edit failures and partial imported-candidate adoption |
| Program import | Browser test delays import, checks disabled feedback, then injects HTTP 502 and verifies actionable recovery; Python network-safety tests | Partial candidate-adoption failure after some candidates save |
| Scan preparation/review/execution/cancel | Delayed preparation, review gate, live progress, failure, active cancel, reconnect, duplicate guard | Request timeout recovery and all failure branches |
| Session loading/deletion | Delayed stale session response, switching, filtering, both deletion cases | Fetch failure/timeout and duplicate deletion submission |
| Notes | Delayed save failure/retry, Python autosave and load-error checks | Browser feedback for create/rename/delete/import and timeout |
| Findings | Delayed save feedback and completion verified in Playwright; Python/API coverage | Loading/deletion failures and duplicate delete feedback |
| Reports | Delayed session-fetch failure gives status and restores the button; report unit tests cover escaping/redaction | Successful interactive print flow and fetch timeout |
| Setup/diagnostics/install | Delayed synthetic tool/runtime checks disable the check button and restore it; installation intentionally not run | Setup/diagnostics failures and timeout recovery |
| Workspace summary/backup/reset | Summary loading, ZIP download, delayed reset acknowledgement, active-operation guard, and backup snapshot serialization | Backup download failure and timeout feedback |

## Platform and manual checks

The workflow `.github/workflows/tests.yml` runs Python and JavaScript suites on Ubuntu, Windows, and macOS with Python 3.10–3.13, and browser E2E on Ubuntu and Windows. In PR run [#18](https://github.com/imshreevyas/recon1/actions/runs/47208966545), every Ubuntu and Windows Python job and both browser E2E jobs passed. The Linux symlink, process cleanup, scope, and reset tests therefore have actual CI evidence. Four macOS Python jobs remain queued. Windows browser CI initially exposed that the harness assumed a repository `.venv` and compared lexical temp paths against Python's canonical path; it now receives setup-python's explicit interpreter and compares real paths. No tests were weakened.

```powershell
git push -u origin feature/ux-stabilization
```

The feature branch is pushed and PR #2 targets `main`. Later commits contain only the targeted Windows CI harness fixes; no merge to main was made.

Manual browser zoom at 100%, 125%, and 150% remains unverified. The current screenshots in `docs/images/` were inspected and show only synthetic `example.com`, documentation-range addresses, and fictional evidence.

True browser zoom remains a manual visible-browser check. At each zoom level (100%, 125%, and 150%), inspect the global header, target wizard, scope management dialog, console and scan footer, preparation dialog, live progress, historical results, and workspace reset dialog. Check horizontal overflow, clipped labels, action reachability, footer overlap, modal overflow, and scroll access. Capture screenshots if recording release evidence. Do not use device scale factor as a substitute.

## Screenshot evidence

The 14 named synthetic screenshots plus three additional viewport screenshots are under ignored `test-results/screenshots/`. They cover the empty workspace, target wizard and inventory, scope manager and import, preparation/review/live progress, partial session, large inventory, backup, reset confirmation, and responsive layout. Selected screenshots were opened and visually inspected after the browser suite passed.

## Community feedback preparation

- `README.md` describes the audience, capabilities, limitations, installation, scope approval, scan lifecycle, partial results, notes/evidence, reports, backup/reset, and authorized-use expectations.
- GitHub issue forms exist for bugs, feature requests, and usability feedback. The bug form requests version, OS, Python, browser, reproduction steps, expected/actual behavior, and sanitized logs or synthetic screenshots; forms warn against public secrets or private target evidence.
- `CONTRIBUTING.md` records the local checks and synthetic-only test expectations.
- `SECURITY.md` does not invent a contact address. The repository's private vulnerability-reporting channel requires maintainer configuration and verification before inviting reports.

## Release assessment

Verified scope, scan lifecycle, session history, reset, action feedback, and responsive viewport changes are locally regression-tested. Linux and Windows PR CI checks pass; macOS Python jobs remain queued. Public stable release is **NO-GO** pending the remaining loading-audit branches, actual desktop zoom review, completed macOS CI evidence, and maintainer verification of private vulnerability reporting. No known blocking implementation defect surfaced in tested paths. No third-party reconnaissance ran, and the user's real workspace was not reset or modified.

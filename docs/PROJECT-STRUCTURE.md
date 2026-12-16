# Project structure

```text
ReconDeck/
|-- app.py                      # Local server entry point
|-- Dockerfile                  # Image with pinned recon tools and Python runtime
|-- compose.yaml                # Loopback-only Docker deployment on port 8888
|-- .dockerignore               # Excludes workspace data and local secrets from builds
|-- Run-ReconDeck.bat           # Windows Python launcher
|-- run-recondeck.sh            # macOS/Linux Python launcher
|-- Start-ReconDeck-Docker.bat  # Windows Docker quick start
|-- Stop-ReconDeck-Docker.bat   # Stops the Docker container and keeps data
|-- start-recondeck-docker.sh   # macOS/Linux Docker quick start
|-- stop-recondeck-docker.sh    # Stops the Docker container and keeps data
|-- requirements.txt            # Python runtime dependency; Docker includes optional tools
|-- THIRD_PARTY_NOTICES.md      # Attributions and license locations for bundled tools
|-- licenses/                   # Versioned upstream licenses copied into the image
|-- requirements-dev.txt        # Development/test dependency declaration (stdlib only)
|-- LICENSE                     # MIT license
|-- CONTRIBUTING.md             # Contributor workflow and safeguards
|-- SECURITY.md                 # Private vulnerability reporting guidance
|-- .github/workflows/tests.yml # Cross-platform tests and static checks
|-- .github/workflows/docker.yml # Docker image smoke test and GHCR publish
|-- web/
|   |-- index.html              # Terminal console, navigation, tabs, panels, forms and dialogs
|   |-- styles.css              # CSS entry point; imports the modules below
|   |-- app.js                  # UI state, existing API calls, evidence panels and job polling
|   |-- notes-store.js          # Isolated adapter for per-target Markdown notes API
|   `-- css/
|       |-- tokens.css          # Color, spacing, typography, border, radius and shadow tokens
|       |-- base.css            # Reset, typography and accessibility defaults
|       |-- layout.css          # Status bar, compact navigation and multi-pane shell
|       |-- panels.css          # Scope controls, evidence panels, statuses and utility views
|       |-- notes-editor.css    # Note tabs, line-number gutter and editor states
|       `-- responsive.css      # Tablet, mobile and reduced-motion behavior
|-- recondeck/
|   |-- config.py               # Paths, loopback bind and allow-listed tools
|   |-- email_posture.py        # Bounded passive MX/TXT DNS queries and evidence parsing
|   |-- scope.py                # Scope normalization and boundary checks
|   |-- program_import.py       # Bounded public-page fetching and candidate extraction
|   |-- storage.py              # Workspace migration, atomic writes, notes and guarded deletes
|   |-- sessions.py             # Explicit scan scope selection and saved-session evidence filtering
|   |-- tooling.py              # Tool detection and explicit setup actions
|   |-- scanner.py              # Bounded scan orchestration and evidence parsing
|   `-- server.py               # Local HTTP API, runtime diagnostics, background jobs and static UI
|-- tests/                      # Email DNS, scope, import, migration, notes, sessions and UI-state checks
|-- docs/
|   |-- PROJECT-STRUCTURE.md
|   `-- TOOLS.md
`-- recondeck-data/             # Runtime local-only JSON records (gitignored)
```

The server binds to `127.0.0.1` and serves the `web/` directory at the URL root, including `/css/*.css`. The API serializes workspace writes under a lock. Scan and setup jobs run outside that lock and report timestamped events. A scan saves only if its target and confirmed scope values remain unchanged. JSON writes use replace-from-temporary-file operations. Delete operations validate IDs and resolve the destination under the data directory before removing records.

Python 3.10–3.13 are supported. Create `.venv` with the OS Python command from the README, install `requirements.txt` and `requirements-dev.txt` using that environment's interpreter, run `python -m unittest discover -s tests -v`, and launch with that same interpreter. Runtime code currently depends only on the standard library; development and test dependencies remain declared separately. The Windows and shell launchers use the project virtual environment and do not invoke the Windows Python Launcher. `RECONDECK_DATA_DIR` can point to an alternate local workspace, `RECONDECK_PORT` selects a local port, and `RECONDECK_OPEN_BROWSER=0` suppresses browser opening. The bind address remains fixed to loopback.

The repository root includes `LICENSE`, `CONTRIBUTING.md`, and `SECURITY.md`. The CI workflow is configured for tests, Python compile checks, and JavaScript syntax checks on Windows, macOS, and Linux with Python 3.10–3.13. ReconDeck has currently been tested on Windows only; macOS and Linux are unverified for this early community release, and workflow configuration is not a compatibility guarantee. CI does not run network scans or install optional reconnaissance tools. `.gitignore` excludes virtual environments, local data, scan output, reports, logs, and generated caches.

The first-use view is the ReconDeck console. The top target selector chooses a project. The left editor reads and writes separate Markdown note files beneath that target’s local data folder through `web/notes-store.js` and the local notes API. First open creates overview.md, manual-recon.md and endpoints.md only when no note files exist. Note content remains in target files; only open-tab IDs are held in browser session storage. Legacy localStorage notes are imported only after an explicit click, and the original browser copy is retained. Existing Markdown files are adopted without replacing their contents.

The Console uses an adjustable, collapsible Field Notes column and evidence tabs for Overview, Hosts & DNS, Web & endpoints, Email posture, Events, and Findings. The saved-session selector is separate from the saved-result-scope filter and from the scope checkboxes for the next scan. A target scan uses only the saved default scope. A scope scan uses only explicitly checked, confirmed, current scopes, up to four. Authorization confirmation stays visible in the bottom bar. New scan JSON includes session ID, scan type, start/completion timestamps, selected-scope snapshots, module results, and captured events. The session API reads saved per-session JSON and compatible legacy root-level or embedded results without rewriting them. Legacy scan types that were never recorded are labelled as unknown rather than guessed.

Tools & setup displays the active process ID, start time, project path, web asset path, and configured data path from `/api/diagnostics`. If the current frontend receives 404 from that diagnostic route, the backend may be stale; stop the intended local process deliberately and relaunch `python app.py` from this project folder. ReconDeck does not stop or replace an existing process automatically.

The evidence panels are Scan event log, In-scope host topology, DNS & TLS evidence, Email posture, HTTP & technology, Pages & endpoints, and Findings summary. Values come from the selected saved result; unavailable, absent, timed-out, not-run, and not-collected states are represented separately. Email DNS evidence is stored under each scan result's `email_posture` field and alongside `modules.email_posture`; each query includes its DNS wire response in hex, query name, resolver, record values, and timestamp. The email module reads configured OS DNS resolvers, issues only MX/TXT queries for the selected root-domain scope, and has no public-resolver fallback. User-entered DKIM selectors are validated and queried exactly; it never guesses selectors. Exact-hostname and URL scopes mark this module not run. To add a scanner module, extend the existing results/events and scope handling in `recondeck/scanner.py`, then add a readable module label and evidence rendering in `web/app.js`. Keep bounded request behavior and existing scope enforcement intact. The front end escapes displayed target, finding, imported, note, and scanner values.

Targets, Findings, Reports and Tools & setup remain available from the compact top navigation. Scan authorization confirmation stays in the bottom status bar. Scope boundaries are chosen explicitly and are not expanded automatically.

Scope normalization supports exact root domains, exact hostnames, explicit wildcard subdomains, and URL path prefixes. An exact `example.com` scope authorizes only the apex; `*.example.com` authorizes matching subdomains only and excludes the apex. Passive candidates are prepared separately, filtered against confirmed selected scopes, and shown with counts, exclusions, exact active hosts, and planned checks before the user confirms active requests. Candidates outside that list never reach DNS, HTTP, crawling, or port checks. Empty active-host lists are blocked. The frontend escapes target, finding, imported, note-name and scanner-supplied content before inserting it into HTML.

Legacy `root_domain` scope records without explicit coverage metadata are treated as ambiguous and fail closed for future scans. Users must explicitly review them as exact-domain or wildcard-subdomain coverage and reconfirm authorization. This review updates only the active scope record; historical sessions and their saved scope snapshots remain readable and unchanged. Legacy reports identify the old coverage semantics as unclear.

Legacy targets with a `domain` property are projected into a stable-ID root-domain scope when loaded. The original result remains intact. The next write persists the expanded target record; the reader can also reconstruct a workspace index from per-target files when `workspace.json` is unavailable.

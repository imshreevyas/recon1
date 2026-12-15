# ReconDeck

ReconDeck is a local workbench for organizing authorized attack-surface reviews. The interface and Python server run on your computer; its only Python runtime dependency is `publicsuffixlist`, a pure-Python Public Suffix List parser. ReconDeck is not a vulnerability verdict engine. Scan output is evidence to review.

It is intended for security researchers and program participants who need a local place to track authorized scopes, run bounded reconnaissance, retain evidence and notes, and prepare reports. It collects passive and active surface observations through optional tools; it does not prove exploitability or replace a manual security assessment.

## Screenshots

**Synthetic demo data — not scan results.** These screenshots use reserved example domains and fictional local records. No DNS, HTTP, or other scans were run to create them.

<p>
  <img src="docs/images/recondeck-demo-findings.png" alt="ReconDeck Console with a synthetic training example finding" width="49%">
  <img src="docs/images/recondeck-demo-targets.png" alt="Targets page showing a synthetic example target and saved demo session" width="49%">
</p>
<p>
  <img src="docs/images/recondeck-demo-hosts-dns.png" alt="Console showing fictional example hosts and DNS and TLS evidence" width="98%">
</p>

## Docker quick start (recommended for new users)

Docker keeps ReconDeck's Python runtime and reconnaissance tools inside a ready-to-run image. Install Docker Desktop once, then start ReconDeck from this project folder:

- **Windows:** double-click `Start-ReconDeck-Docker.bat`.
- **macOS/Linux:** run `./start-recondeck-docker.sh` in a terminal.
- Open [http://127.0.0.1:8888](http://127.0.0.1:8888). The first launch downloads the image; later launches reuse it.
- Stop the app with `Stop-ReconDeck-Docker.bat` or `./stop-recondeck-docker.sh`. This stops the container and keeps your data.
- Target folders, scan evidence, notes, and reports remain under `recondeck-data/` beside the project.

The launcher uses the fixed host port **8888** and publishes it on `127.0.0.1` only. If another app already uses that port, stop that app before starting ReconDeck. Do not expose the container port to a LAN or public interface. The image includes ReconDeck's declared Python dependency, Subfinder, dnsx, ProjectDiscovery httpx, Katana, and Nmap; passive source coverage may still depend on provider availability or API keys. Docker is the only prerequisite users need to install separately.

The image is published to GitHub Container Registry by the repository workflow after changes reach `main`. The first published package must be made public in GitHub's package settings before community users can pull it. Docker users need the project files (for example, the repository ZIP) for the Compose file and one-click launchers.

## Requirements

- Declared Python range: 3.10–3.13 (64-bit recommended; reflected in the CI matrix). Local Windows verification used Python 3.12.14.
- A current browser for the local interface and print-to-PDF reports.
- The Public Suffix List parser is installed from `requirements.txt`; its list is bundled locally and is not fetched at runtime.
- For the Docker quick start, install Docker Desktop or Docker Engine. Python and Go are not required on the host. For the manual setup below, install Python; optional scanner tools remain optional.

## Platform status — early community release

Local hands-on verification was performed on Windows. The current GitHub Actions matrix passed the Python and JavaScript suites on Ubuntu, macOS, and Windows with Python 3.10–3.13; browser E2E passed on Ubuntu and Windows. CI installs the declared dependencies and runs the automated suites, but does not establish compatibility across every operating-system version, Linux distribution, browser, or machine configuration.

We welcome feedback from security researchers and other users. Use the [bug report](https://github.com/imshreevyas/recon1/issues/new?template=bug_report.yml), [feature request](https://github.com/imshreevyas/recon1/issues/new?template=feature_request.yml), or [usability feedback](https://github.com/imshreevyas/recon1/issues/new?template=usability_feedback.yml) form. Bug reports request the ReconDeck version, operating system, Python version, browser when relevant, reproduction steps, expected and actual behavior, and sanitized logs or synthetic screenshots. Never submit credentials, tokens, private target data, personal paths, notes, or scan evidence in a public issue. For security vulnerabilities, use GitHub's private **Report a vulnerability** option described in [SECURITY.md](SECURITY.md); do not post vulnerability details publicly.

The Docker quick start above does not require host Python. For manual setup, use the `python` command on Windows and `python3` on macOS/Linux only to create the project virtual environment. After setup, all commands use that environment's Python; the Windows Python Launcher (`py`) is not required.

## Install and run

Follow these steps from a clean checkout. Windows received local hands-on verification. The dependency installation and automated test suites passed in CI on Ubuntu, macOS, and Windows. This does not cover every macOS version, Linux distribution, or local machine configuration.

### Windows (PowerShell)

1. Install Python 3.10–3.13 from [python.org](https://www.python.org/downloads/). A 64-bit installer is recommended. If the installer offers **Add python.exe to PATH**, select it, then open a new PowerShell window.
2. Get the source code. If Git is installed, run these commands from the folder where you want the project:

```powershell
git clone https://github.com/imshreevyas/recon1.git
cd recon1
```

   If you do not use Git, download and extract the source from [the repository page](https://github.com/imshreevyas/recon1), then open PowerShell in the extracted folder containing `README.md`.
3. Confirm Python is available and create a project-specific environment. The version shown by the first command should be between 3.10 and 3.13:

```powershell
python --version
python -m venv .venv
```

4. Install the declared runtime and development requirements into that environment:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt
```

5. Start ReconDeck:

```powershell
.\.venv\Scripts\python.exe app.py
```

6. Open [http://127.0.0.1:8765](http://127.0.0.1:8765) in your browser. Keep the PowerShell window open while using ReconDeck; press **Ctrl+C** in it to stop the server. The server listens on loopback only.

To run the test suite after installation, use:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```



### macOS and Linux (early preview)

The Linux and macOS commands below passed in the CI environment. They are included for community use and feedback; local setup can still vary by distribution and system configuration. Install Python 3.10–3.13, open a terminal in the project folder, and run:

```sh
python3 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt -r requirements-dev.txt
./.venv/bin/python -m unittest discover -s tests -v
./.venv/bin/python app.py
```

Then open [http://127.0.0.1:8765](http://127.0.0.1:8765) and keep the terminal open. Press **Ctrl+C** to stop the server. Alternatively, after setup, run `./run-recondeck.sh`. If needed, make it executable with `chmod +x run-recondeck.sh`.

The install and test steps require no third-party Python packages today. `requirements.txt` lists runtime dependencies; `requirements-dev.txt` includes it and records that tests use the standard library. The full suite command is `python -m unittest discover -s tests -v`, run through the virtual environment's Python executable as shown above.

Open `http://127.0.0.1:8765`. Keep the terminal open while using ReconDeck; press Ctrl+C there to stop it. The server binds to loopback only. It does not expose an option to bind to a public or LAN interface.

### Browser acceptance tests

The dedicated Playwright suite uses Chromium, an isolated temporary workspace, synthetic scan fixtures, and a mocked public program import. It does not scan third-party systems.

```powershell
npm ci
npm run install:browser
npm run test:browser
```

Screenshots and failure traces are written under the ignored `test-results/` directory. Chromium is installed under the ignored `.playwright-browsers/` directory.

See [release-readiness evidence](docs/RELEASE-READINESS.md) for the tested action inventory, observed results, and remaining acceptance gaps.

Responsive viewport coverage runs at 1280×720, 1366×768, 1440×900, and 1920×1080. Browser zoom must be checked in a visible desktop browser because changing Playwright's device scale factor does not reproduce browser zoom. At each of 100%, 125%, and 150%, open Console, Targets, Manage Scopes, Workspace, and Tools & setup; check for clipped labels, horizontal scrolling, covered buttons, and modal controls below the viewport. Capture a screenshot for each zoom level if recording a release review. The automated viewport checks do not claim zoom coverage.

## Workflow

1. **Console** shows the active project, next-scan scope selection, field notes, and saved evidence. Use **+ New Target** in the header for first-time setup.
2. The **New Target** wizard records project details, a public program URL/reference, authorization notes, and an initial scope. Creating a project does not confirm authorization or start reconnaissance. Open the scope list, compare it with the current program policy, and explicitly confirm each authorized boundary before scanning. Add explicit exclusions where the program policy requires them; exclusions override exact and wildcard inclusions.
3. **Targets** shows each project's default scope, scope count, program reference, authorization state, saved-session count, and last scan. Open the workspace, edit project details, manage scopes, export project evidence, or delete a project with a data-removal confirmation.
4. **Target console** holds manual notes and separate panels for next-scan configuration and saved evidence. Scan preparation now opens with elapsed time and real job events, then presents the existing review gate. Active checks do not start until you confirm the exact authorized host list.
   A scan marked **Partial** has incomplete module evidence, for example because an optional tool or provider was unavailable, a request timed out, or a collection limit applied. Read the module statuses and limitations; missing evidence is not a clean security result.
5. **Findings & Reports** lets you record reviewed evidence and prepare a local print view that can be saved as PDF.
6. **Tools & setup** checks optional scanner availability and displays the running process, project, web asset, and data paths. ReconDeck does not install tools at startup. Installation requires choosing the install action and confirming it; the action may install Go, Nmap, or the allow-listed ProjectDiscovery tools/images using the detected package manager or Docker. Review the displayed commands and tool list before confirming.
7. **Workspace** reports local storage totals, downloads a ZIP backup, and offers a destructive reset that requires typing `RESET WORKSPACE`. Create and verify a backup outside the workspace first. Reset is blocked while scan preparation or execution is active.

Only assess targets and scopes for which you have current authorization. An exact domain scope such as `example.com` covers only that hostname. A wildcard scope such as `*.example.com` covers matching subdomains but not the apex, and must be added and confirmed explicitly. Discovered hostnames are candidates, never authorization. Target scans use the saved default scope; scope scans use only the explicitly selected scopes (up to four). Before discovered candidates are resolved or other active checks run, scan preparation shows discovered, authorized, and excluded candidate counts plus the exact host allowlist. Active checks require a second confirmation for that list; an empty list is blocked. See [`docs/TOOLS.md`](docs/TOOLS.md) for module limits and evidence caveats. No exploitation, credential testing, brute force, form submission, or access-control bypass is included.

The **Email posture** panel runs passive MX, SPF TXT, and DMARC TXT queries only when the selected exact scope represents a registrable root domain. A legacy `root_domain` entry such as `www.example.com` is shown as not applicable; the module never expands that authorization to `example.com`. Common multi-label public suffixes (such as `.co.uk`) are recognized locally; unknown suffix layouts are treated conservatively. Exact-hostname and URL scopes are not queried. These mail-domain queries use the operating system's configured DNS resolver and are reported separately from web-host A/AAAA inventory. Set `RECONDECK_DNS_SERVER` to one or more resolver IP addresses (comma- or space-separated) only if you want to choose resolvers explicitly; ReconDeck has no public-resolver fallback. DKIM queries run only for selector names explicitly entered for that scan (maximum 10); no selector list is guessed or enumerated. Record values, query names, resolver, raw DNS response bytes, statuses, and timestamps are stored in the scan session and included in the printable report. An absent record is a DNS observation, not a security verdict. No email is sent and no SMTP connection or authentication is attempted.

## Local data and privacy

By default, all local records are stored beside the project in `recondeck-data/`:

- `workspace.json`: workspace index, targets, findings, and activity.
- `<target-id>/target.json`: target details, scope authorization, program imports, latest result, and session references.
- `<target-id>/findings.json`: that target's findings.
- `<target-id>/scans/<session-id>.json`: saved scan evidence and event snapshots.
- `<target-id>/notes/`: Markdown note files and the note index.

These files can contain target names, authorized scope values, notes, imported program details, and scan evidence. They are intentionally ignored by Git. The editor saves notes to these local files; browser storage is used only for legacy note import and open-tab preferences. ReconDeck does not send workspace records to an external AI service.

Use **Workspace → Backup / export workspace** to download a ZIP of locally stored project data, scopes, notes, scan sessions, findings, and raw evidence. Project cards also provide a per-project ZIP export. Browser print-to-PDF reports are saved wherever you choose and are not included in the workspace backup. To reset data through the app, create an external backup, choose **Reset workspace**, review the listed data categories, and type `RESET WORKSPACE`. Reset is limited to the configured local data folder and leaves source code, dependencies, tools, and application settings in place. Deleting a target removes its local project folder and associated findings; review that confirmation carefully.

For isolated use, set `RECONDECK_DATA_DIR` to a directory you control. To use another available local port, set `RECONDECK_PORT` to an integer from 1 to 65535. The bind address remains `127.0.0.1`. `RECONDECK_OPEN_BROWSER=0` starts the server without opening a browser (useful for headless checks). For example, in PowerShell:

```powershell
$env:RECONDECK_DATA_DIR = "$env:TEMP\recondeck-data"
$env:RECONDECK_PORT = "18765"
$env:RECONDECK_OPEN_BROWSER = "0"
.\.venv\Scripts\python.exe app.py
```

## Troubleshooting

- **`python`/`python3` is not found:** install a supported Python release and ensure its executable is on PATH. The Windows setup does not require `py`; macOS/Linux setup uses `python3`.
- **Virtual environment or pip errors:** remove only the project `.venv` directory and recreate it with the command for your OS above. Confirm that the installed Python is 3.10–3.13.
- **Address already in use / port 8765 is busy:** stop the other local process using that port, or set `RECONDECK_PORT` to an unused port and open the matching `http://127.0.0.1:<port>` address. Origin checks use the configured port.
- **Page says API offline:** keep the server process running and open the URL it prints. Check that the browser is using the same port as the server.
- **Saved session or notes show “Not found”:** open Tools & setup and check the active project and data paths. If runtime paths are unavailable, the backend may predate the current UI. Stop the intended local server process deliberately and restart with `python app.py` from this project folder. ReconDeck does not kill or replace a running process automatically.
- **Optional tools unavailable:** the application remains usable for notes and saved evidence. Open Tools & setup to inspect status. Installing tools is optional, explicit, and may require administrator approval or Docker/Go configuration.
- **Tests cannot bind a local socket:** check local firewall or endpoint-security settings. The API tests use only a temporary loopback server and do not scan external targets.

## Development and verification

Run the complete suite with the virtual environment's Python:

```sh
python -m unittest discover -s tests -v
node --test tests/notes-autosave.test.js tests/report.test.js
```

Then run static syntax checks:

```sh
python -m compileall -q app.py recondeck tests
node --check web/app.js
```

The latest full CI run passed the Python and JavaScript suites on Ubuntu, macOS, and Windows with Python 3.10–3.13, plus browser E2E on Ubuntu and Windows ([workflow run](https://github.com/imshreevyas/recon1/actions/runs/47597983614)). CI does not run reconnaissance scans or install optional reconnaissance tools, and cannot establish compatibility across every system configuration. See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`docs/PROJECT-STRUCTURE.md`](docs/PROJECT-STRUCTURE.md), and [`docs/TOOLS.md`](docs/TOOLS.md).

## Security reporting

Do not report vulnerability details in public issues, discussions, or pull requests. GitHub Private vulnerability reporting is enabled for this repository; use the **Report a vulnerability** option on the repository's Security page. See [`SECURITY.md`](SECURITY.md) for what to include and how to protect sensitive information.

## License

ReconDeck is distributed under the [MIT License](LICENSE).

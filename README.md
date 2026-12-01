# ReconDeck

ReconDeck is a local workbench for organizing authorized attack-surface reviews. The interface and Python server run on your computer; runtime dependencies use only the Python standard library. ReconDeck is not a vulnerability verdict engine. Scan output is evidence to review.

## Screenshots

**Synthetic demo data — not scan results.** These screenshots use reserved example domains and fictional local records. No DNS, HTTP, or other scans were run to create them.

<p>
  <img src="docs/images/recondeck-demo-findings.png" alt="ReconDeck Console with a synthetic training example finding" width="49%">
  <img src="docs/images/recondeck-demo-targets.png" alt="Targets page showing a synthetic example target and saved demo session" width="49%">
</p>
<p>
  <img src="docs/images/recondeck-demo-hosts-dns.png" alt="Console showing fictional example hosts and DNS and TLS evidence" width="98%">
</p>

## Requirements

- Declared Python range: 3.10–3.13 (64-bit recommended; reflected in the CI matrix). The exact Python version used for current Windows verification is not recorded.
- A current browser for the local interface and print-to-PDF reports.
- Optional scanners, Go, Docker, and OS package managers are not needed to install or run the app. They are only relevant if you choose to use or install optional scanners.

## Platform status — early community release

ReconDeck has currently been tested on Windows only. The project contains launch instructions and CI configuration for macOS and Linux, but those platforms have not been verified for this release and are not guaranteed to work. The declared Python range above comes from project configuration; it does not mean every Python/platform combination has been tested.

We welcome feedback and issue reports from people trying ReconDeck on other platforms. Include the operating system and version, Python version, exact launch command, complete error message, and relevant logs after removing personal paths and other sensitive information. Do not attach target or workspace data, notes, cookies, credentials, tokens, or scan evidence. For security vulnerabilities, use the private process in [SECURITY.md](SECURITY.md), not a public issue.

Use the `python` command on Windows and `python3` on macOS/Linux only to create the project virtual environment. After setup, all commands use that environment's Python; the Windows Python Launcher (`py`) is not required.

## Install and run

Follow these steps from a clean checkout. ReconDeck has been tested on Windows only; macOS and Linux instructions are provided for feedback and remain unverified.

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



### macOS and Linux (unverified)

These commands are provided for community feedback; macOS and Linux have not yet been verified for this release. Install Python 3.10–3.13, open a terminal in the project folder, and run:

```sh
python3 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt -r requirements-dev.txt
./.venv/bin/python -m unittest discover -s tests -v
./.venv/bin/python app.py
```

Then open [http://127.0.0.1:8765](http://127.0.0.1:8765) and keep the terminal open. Press **Ctrl+C** to stop the server. Alternatively, after setup, run `./run-recondeck.sh`. If needed, make it executable with `chmod +x run-recondeck.sh`.

The install and test steps require no third-party Python packages today. `requirements.txt` lists runtime dependencies; `requirements-dev.txt` includes it and records that tests use the standard library. The full suite command is `python -m unittest discover -s tests -v`, run through the virtual environment's Python executable as shown above.

Open `http://127.0.0.1:8765`. Keep the terminal open while using ReconDeck; press Ctrl+C there to stop it. The server binds to loopback only. It does not expose an option to bind to a public or LAN interface.

## Workflow

1. **Home** shows the local readiness state, selected target, and saved evidence. Start here on first use.
2. **Targets** lets you create a project and review its authorized scope. Confirm authorization and scope eligibility before scanning.
3. **Target console** holds manual notes and compact panels for saved sessions, hosts, DNS/TLS, Email posture, HTTP clues, endpoints, and findings. Missing evidence is shown as unavailable or not collected; results are observations, not confirmed vulnerabilities.
4. **Findings & Reports** lets you record reviewed evidence and prepare a local print view that can be saved as PDF.
5. **Tools & setup** checks optional scanner availability and displays the running process, project, web asset, and data paths. ReconDeck does not install tools at startup. Installation requires choosing the install action and confirming it; the action may install Go, Nmap, or the allow-listed ProjectDiscovery tools/images using the detected package manager or Docker. Review the displayed commands and tool list before confirming.

Only assess targets and scopes for which you have current authorization. An exact domain scope such as `example.com` covers only that hostname. A wildcard scope such as `*.example.com` covers matching subdomains but not the apex, and must be added and confirmed explicitly. Discovered hostnames are candidates, never authorization. Target scans use the saved default scope; scope scans use only the explicitly selected scopes (up to four). Before discovered candidates are resolved or other active checks run, scan preparation shows discovered, authorized, and excluded candidate counts plus the exact host allowlist. Active checks require a second confirmation for that list; an empty list is blocked. See [`docs/TOOLS.md`](docs/TOOLS.md) for module limits and evidence caveats. No exploitation, credential testing, brute force, form submission, or access-control bypass is included.

The **Email posture** panel runs passive MX, SPF TXT, and DMARC TXT queries for each selected authorized root-domain scope. These mail-domain queries use the operating system's configured DNS resolver and are reported separately from web-host A/AAAA inventory. Set `RECONDECK_DNS_SERVER` to one or more resolver IP addresses (comma- or space-separated) only if you want to choose resolvers explicitly; ReconDeck has no public-resolver fallback. DKIM queries run only for selector names explicitly entered for that scan (maximum 10); no selector list is guessed or enumerated. Exact-hostname and URL scopes show the module as not run. Record values, query names, resolver, raw DNS response bytes, statuses, and timestamps are stored in the scan session and included in the printable report. An absent record is a DNS observation, not a security verdict. No email is sent and no SMTP connection or authentication is attempted.

## Local data and privacy

By default, all local records are stored beside the project in `recondeck-data/`:

- `workspace.json`: workspace index, targets, findings, and activity.
- `<target-id>/target.json`: target details, scope authorization, program imports, latest result, and session references.
- `<target-id>/findings.json`: that target's findings.
- `<target-id>/scans/<session-id>.json`: saved scan evidence and event snapshots.
- `<target-id>/notes/`: Markdown note files and the note index.

These files can contain target names, authorized scope values, notes, imported program details, and scan evidence. They are intentionally ignored by Git. The editor saves notes to these local files; browser storage is used only for legacy note import and open-tab preferences. ReconDeck does not send workspace records to an external AI service.

To back up data, stop the app and copy the entire `recondeck-data/` directory to a secure location. To remove it, stop the app and delete that directory. Reports saved from the browser's print dialog are stored wherever you choose and are not included in the workspace backup. Deleting a target in the app also deletes that target's local folder and related findings; review the confirmation carefully.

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
```

Then run static syntax checks:

```sh
python -m compileall -q app.py recondeck tests
node --check web/app.js
```

The CI workflow is configured for Windows, macOS, and Linux with Python 3.10–3.13, but the current release has been tested on Windows only. macOS and Linux remain unverified; workflow configuration is not a compatibility guarantee. CI does not run scans or install reconnaissance tools. See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`docs/PROJECT-STRUCTURE.md`](docs/PROJECT-STRUCTURE.md), and [`docs/TOOLS.md`](docs/TOOLS.md).

## Security reporting

Please do not report a vulnerability in a public issue. Follow [`SECURITY.md`](SECURITY.md) for private reporting guidance.

## License

ReconDeck is distributed under the [MIT License](LICENSE).

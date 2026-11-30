# Contributing

Thanks for helping improve ReconDeck. Keep contributions focused on local operation, clear evidence presentation, and authorized scope handling.

## Set up and verify

The project declares Python 3.10–3.13 in its CI configuration. ReconDeck has currently been tested on Windows only; macOS and Linux remain unverified for this early community release. The exact Python version used for the current Windows verification is not recorded. Follow the platform-specific virtual environment commands in [README.md](README.md), noting that its macOS/Linux commands are unverified. From the repository root, the full test command is:

```sh
python -m unittest discover -s tests -v
```

Also run:

```sh
python -m compileall -q app.py recondeck tests
node --check web/app.js
```

The test suite uses temporary workspaces and loopback API servers. Do not point tests at a personal ReconDeck data directory. CI runs tests and static syntax checks only; it does not install scanners or perform scans.

## Platform feedback and issue reports

We welcome reports from users trying ReconDeck on macOS, Linux, or other environments. Please include the operating system and version, Python version, exact launch command, complete error message, and relevant sanitized logs. Remove personal paths and redact secrets. Never attach target or workspace data, notes, cookies, credentials, tokens, or scan evidence. Report security vulnerabilities through the private process in [SECURITY.md](SECURITY.md), not in a public issue.

## Contribution expectations

- Preserve local API contracts, existing workspace formats, and user data unless a separately reviewed migration is required.
- Keep the server bound to loopback and validate user-controlled IDs and paths before file access.
- Keep authorization confirmation visible and never expand a saved scope automatically.
- Do not add exploitation, credential testing, brute force, form submission, or access-control bypass.
- Treat scan output as evidence, with unavailable, partial, failed, and empty results represented accurately.
- Optional tool setup must remain an explicit user action and name what it can install.
- Add or update tests for behavior changes. Never include real target details, scan evidence, secrets, personal paths, or machine-specific configuration in a change.

## Pull requests

Describe the user-visible change, compatibility impact, and verification commands/results. Keep unrelated formatting or generated files out of the change. For security issues, use the private process in [SECURITY.md](SECURITY.md), not a public pull request.

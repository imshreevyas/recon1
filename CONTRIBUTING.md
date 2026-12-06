# Contributing to ReconDeck

Thanks for helping improve ReconDeck. It is an open-source, local-first reconnaissance and security research workspace. Contributions should keep authorization boundaries explicit, preserve evidence integrity, and make limitations visible. ReconDeck is not a comprehensive automated vulnerability scanner.

## Before opening a pull request

- Open an issue first for broad changes; keep pull requests focused.
- Do not add telemetry, expose the loopback-only server, or add reconnaissance integrations without a separately reviewed proposal.
- Use synthetic fixtures, reserved example domains, and isolated temporary workspaces in tests. Do not run scans against third-party systems for development or CI.
- Do not commit real workspace data, target details, scan evidence, personal paths, credentials, tokens, browser binaries, virtual environments, or generated test artifacts.
- Preserve explicit authorization, scope exclusions, process cleanup, local storage boundaries, and evidence provenance.

## Local checks

Create the project virtual environment and install the declared requirements as described in [README.md](README.md). Run:

```sh
python -m unittest discover -s tests -v
node --test tests/notes-autosave.test.js tests/report.test.js
node --check web/app.js
```

For browser acceptance tests, install Node dependencies and the Playwright Chromium browser, then run `npm run test:browser`. The browser harness uses synthetic data and an isolated temporary workspace.

## Reporting changes

Describe the user-visible behavior, security or data implications, tests run, and any platform limitations. Screenshots should contain only synthetic information. For suspected vulnerabilities, follow [SECURITY.md](SECURITY.md); do not disclose them in a public issue or pull request.

# Security policy

ReconDeck handles locally stored scope, notes, and scan evidence. Do not report a suspected vulnerability in a public GitHub issue, discussion, or pull request. Do not include credentials, tokens, private target data, or scan evidence in a public report.

## Private vulnerability reporting

GitHub Private vulnerability reporting is enabled for this repository. To report a suspected security issue, open the repository's **Security** page and select **Report a vulnerability**. This creates a private advisory visible to the maintainers; do not report vulnerability details through public issues, discussions, or pull requests.

Include the affected version or commit, a concise description of the impact, and reproducible steps. Use a synthetic example where possible. Do not include real credentials, tokens, private target data, or scan evidence unless the maintainers request it through the private advisory. Please allow maintainers time to assess and respond; no response-time commitment has been established.

## Docker deployment

The provided Compose file publishes the application only on `127.0.0.1:8888`. The container listens on its internal interface so Docker can forward that loopback port; the application still accepts browser Host and Origin values only for `127.0.0.1` or `localhost`. Do not change the published address to `0.0.0.0`, expose the port through a reverse proxy, or attach the Docker socket. The Compose service drops Linux capabilities, enables `no-new-privileges`, and does not mount the host Docker socket.

The workspace is stored in the host-side `recondeck-data/` folder as plaintext. Protect that folder and back it up securely. Container images bundle third-party reconnaissance tools; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Use scans only for scopes you are authorized to assess.

## Supported versions

ReconDeck is an early community release. No supported-version or response-time commitment has been established yet. Include the affected version or commit so maintainers can assess the report accurately.

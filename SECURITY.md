# Security policy

ReconDeck is intended for local use with targets and scopes for which the operator has current authorization.

## Threat model and deployment boundary

ReconDeck is a single-user local desktop application, not a hosted service. Its HTTP server binds to `127.0.0.1`, validates each request's `Host` against `127.0.0.1` or `localhost` on the active port, and rejects cross-origin `POST` requests when an `Origin` header is present. It does not use account authentication, API tokens, or a browser session cookie. Do not bind it to a LAN/public interface, reverse-proxy it, forward its port, or otherwise expose it to other machines. Loopback binding is not a substitute for Host and browser-origin checks.

The browser UI is the normal API client. Local processes running as the same user can access the service and local files and are outside this boundary. Treat the browser profile and the configured data directory as trusted, private local resources. ReconDeck stores workspace records and scan evidence as ordinary files; they are not encrypted. Protect the account and device with operating-system permissions and back up the data directory securely.

The API limits JSON request bodies and validates target, scope, note, finding, and session identifiers before use. Target, note, and session paths are checked for containment after path resolution. These checks prevent traversal and symlink escapes in ordinary operation; they do not defend against a malicious process concurrently changing files in the same user's data directory.

Untrusted target, imported policy, scanner, note, and finding content is HTML-escaped before rendering. Printable reports redact common cookie, authorization, bearer, token, and secret fields by default; raw evidence is excluded unless the user explicitly opts in, and the opt-in appendix applies best-effort redaction. Saved local scan evidence intentionally retains the original scanner output. Review it before sharing or exporting it because secret-like values can use application-specific formats that automatic redaction does not recognize. Local console logs may contain request paths, hostnames, module names, and error details; do not treat them as a sanitized export.

Reconnaissance tools are invoked through fixed tool metadata and argument arrays with `shell=False`, timeouts, and a combined output cap enforced while stdout and stderr are read. Timeout and output-limit handling terminates the process tree (POSIX process groups; Windows Job Objects with a `taskkill /T` fallback). Setup is user-initiated and accepts only a confirmation flag; install commands are constructed from fixed package-manager and tool allowlists. Tool installation and scans can still execute programs or make network requests as the local user. Review the displayed setup plan and exact scan host list before confirming.

The public program importer accepts only HTTP(S) URLs on their standard ports, without URL credentials. It validates every system-resolver A/AAAA answer and connects to one of those numeric addresses directly; HTTPS keeps the original hostname for SNI and certificate validation. Each redirect is revalidated, with at most three redirects, connection/read timeouts, and a 1 MB body cap. Import only policy URLs you trust; this importer is not a general-purpose URL fetcher and its checks are not a reason to expose ReconDeck remotely.

ReconDeck must not be presented or relied on as safe to expose publicly. It has no remote-user authentication, authorization service, encrypted data store, or hardened multi-user isolation.

## Reporting a vulnerability

Please do not disclose vulnerabilities, exploit details, target data, or scan evidence in a public issue. Use the repository host's private vulnerability reporting feature if it is enabled. Otherwise, contact the repository maintainers privately through the hosting service and ask for a secure reporting channel before sending sensitive details. If no private channel is available, report only a high-level description and request one; do not attach target records, credentials, or private evidence.

Include the affected version or commit, impact, and safe reproduction steps. Allow maintainers reasonable time to investigate and prepare a fix before public disclosure. Do not test ReconDeck against systems you do not own or have authorization to assess.

## Supported versions

Security fixes are developed against the latest published source. Users should update to the latest release or commit after a fix is available.

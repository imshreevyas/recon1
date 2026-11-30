# Integrated tools and source guidance

ReconDeck integrates a focused set of open-source tools. It does not claim to install every security tool or provide a complete vulnerability assessment.

| Tool | Role | Official source |
|---|---|---|
| Subfinder | Passive subdomain discovery for root-domain scopes | [ProjectDiscovery/Subfinder](https://github.com/projectdiscovery/subfinder) |
| dnsx | DNS resolution and record evidence for filtered names | [ProjectDiscovery/dnsx](https://github.com/projectdiscovery/dnsx) |
| httpx | HTTP metadata and technology clues for public, in-scope hosts | [ProjectDiscovery/httpx](https://github.com/projectdiscovery/httpx) |
| Katana | Shallow crawl restricted to the fully qualified hostname | [ProjectDiscovery/Katana](https://github.com/projectdiscovery/katana) |
| Nmap | Bounded TCP service discovery against root-host public IPs | [Nmap installation guide](https://nmap.org/book/install.html) |

The app checks for an existing executable first. If Docker is available, setup can pull the official ProjectDiscovery images already listed in `recondeck/config.py`. Otherwise, setup uses Go and fixed official Go module paths on the host. Nmap uses the detected OS package manager. These install steps require an explicit UI action and confirmation. The app never runs commands supplied by a target or by scan output.

## Scope boundaries and limits

- Scan preparation runs passive CT/Subfinder discovery only. It shows discovered candidates, candidates covered by the selected scopes, excluded candidates, and the exact host list and planned active checks. DNS resolution, HTTP probing, crawling, and port checks run only after the user confirms that list.
- An exact `root_domain` scope such as `example.com` authorizes only `example.com`. An explicit `wildcard` scope such as `*.example.com` authorizes matching subdomains, never the apex, and never unrelated suffixes such as `example.com.attacker.test`.
- ReconDeck does not add hosts discovered after confirmation to the active allowlist. DNS, dnsx, httpx, and result processing are constrained to prepared authorized hosts; redirects, crawler outputs, and module results are checked against the same boundary.
- Crawling uses depth 2, concurrency 2, rate limit 2 requests/second, and a two-minute cap, and only starts from an authorized exact host. Nmap uses TCP connect scans, top 100 ports, low-rate options, and only addresses resolved for an authorized exact root-domain host.
- Exact-hostname, wildcard-host, and URL checks use only the exact hosts in the confirmed preparation. Narrow scopes do not invoke passive discovery, Katana, or Nmap. URL redirects must remain inside the approved host and path prefix.
- At most four selected scopes run sequentially in one scan request. A saved default is only a selection convenience; the scan API revalidates scope IDs, confirmation and expiry.
- Legacy confirmed `root_domain` scopes lacking coverage metadata are ambiguous because older behavior included subdomains. They remain readable and unchanged, but cannot be used for a new scan until explicitly reviewed as exact or wildcard coverage and reconfirmed. Historical session files and recorded scope snapshots are not rewritten.
- Missing tools, blocked requests, errors, timeouts, empty outputs, and partial coverage are recorded distinctly. A zero result from a passive provider does not prove there is no attack surface.
- No exploitation, brute force, credential testing, form submission, or access-control bypass is included. Tool output is evidence; reviewers validate findings manually.

## Email posture DNS evidence

For an authorized root-domain scope, ReconDeck makes passive DNS MX and TXT queries for the exact selected domain, plus TXT for `_dmarc.<domain>`. SPF candidates are TXT answers beginning with `v=spf1`; DMARC candidates are TXT answers beginning with `v=DMARC1`. The panel shows MX preference/host, raw SPF and DMARC text, parsed basic SPF mechanisms and DMARC tags, queried name, resolver, timestamp, status, and raw DNS response bytes. It keeps this mail-domain evidence separate from web-host A/AAAA inventory.

DKIM is queried only for selectors manually entered for the scan (up to ten). A query is made for each supplied selector at `<selector>._domainkey.<selected-domain>`. ReconDeck does not use a common-selector dictionary, brute-force selectors, or infer selectors from out-of-scope data. If no selector is entered, DKIM is `not_checked`. Exact-hostname and URL scopes mark email posture `not_run`, because this module requires an explicit root-domain scope.

Queries use the system-configured DNS resolvers. An optional `RECONDECK_DNS_SERVER` environment variable can specify one or more resolver IP addresses separated by commas or spaces; no public resolver is selected automatically. DNS queries do not connect to mail servers, send email, authenticate to SMTP, enumerate mailboxes, or perform SMTP tests. `observed`, `absent`, `unavailable`, `timed_out`, `resolver_error`, `malformed`, and `not_checked` are kept distinct. An absent record or resolver failure is not interpreted as a security conclusion.

## Public policy import

The program importer performs unauthenticated requests only to the user-entered public HTTP(S) URL and validated public redirect destinations. It accepts only standard ports (80/443), rejects URL credentials, and validates every A/AAAA answer, including mapped IPv6 addresses. It connects directly to the selected numeric address without resolving the hostname again; HTTPS still uses the URL hostname for SNI and certificate verification. Every redirect is revalidated and at most three are followed. Connections and reads have eight-second timeouts, and response bodies are capped at 1 MB. It does not authenticate, bypass a block, or use an AI service. Extraction is heuristic: program names, in-scope/out-of-scope assets and policy text are candidates for review, not confirmed authorization. Imported assets are never scanned automatically.

## Subprocess limits

Tool and setup subprocesses use fixed argument arrays with `shell=False`. Stdout and stderr are drained concurrently under one combined output cap, so full output is never accumulated before truncation. The default cap is 2,000,000 bytes and can be adjusted with `RECONDECK_MAX_TOOL_OUTPUT_BYTES` (bounded to 1,024 through 50,000,000 bytes). Exceeding the cap stops the process tree and reports `truncated`; timeouts preserve bounded partial diagnostics and report `timeout`. POSIX uses a dedicated process group; Windows assigns the process to a kill-on-close Job Object and falls back to `taskkill /T /F` if job assignment is unavailable.

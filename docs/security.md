# Security and authorized use

ReconForge is intended for systems that the operator owns or is explicitly authorized to assess. The operator is responsible for scope accuracy and legal authorization.

## Scope enforcement

- The positional assessment workflow does not use a configured target list. Each run creates a scope containing only the supplied IP address, exact hostname, or (for web/TLS only) URL origin and requires explicit operator confirmation.
- Scope validation rejects malformed targets and ambiguous numeric IP spellings.
- HTTP URLs cannot include user credentials. URL query values are omitted from persisted assessment targets, redirects, and reports.
- Hostnames are resolved once immediately before connection; all answers are pinned for the current operation. No DNS or OSINT result automatically expands active scan scope.
- HTTP/TLS sockets connect only to those validated numeric addresses. The original hostname is retained for the HTTP Host header, TLS SNI, and certificate hostname verification, preventing a second lookup from changing the destination.
- Every primary, robots.txt, and sitemap.xml redirect is checked against the same per-run target scope. Metadata requests are limited to those two same-origin paths; page links are never crawled.
- Every active CLI operation displays its target and requires confirmation; `--yes` is an explicit operator confirmation.
- HTTP/TLS/DNS APIs and Nmap adapter also require a scope object; active APIs require explicit confirmation.
- Nmap invocations are capped at 256 explicit targets and 256 total addresses; HTTP analysis is capped at 20 URLs.

## Safe operations

Nmap runs with a fixed version-light profile and no intrusive NSE scripts; XML input/output and raw evidence have explicit size limits. HTTP uses GET only, caps each response, shares an overall timeout across redirects and metadata requests, and stores cookie attributes without cookie names or values. TLS uses the platform trust store and hostname verification. DNS queries use bounded lifetimes and do not recurse into discovered names or addresses. HTML reports escape untrusted values and have no external dependencies. SQLite stores local result metadata; it does not store credentials or tokens.

No exploitation, brute-force, credential attacks, evasion, persistence, or security-control bypasses are implemented. External Python plugins are not auto-discovered or executed.

## Limitations

TLS verification errors can prevent retrieval of the complete peer certificate; such failures are not mislabeled as confirmed certificate findings. Chain length is only available on Python runtimes exposing the verified-chain API; trust validation still uses the platform SSL context. The implementation does not separately probe TLS 1.0/1.1 support. DNS queries cover only A, AAAA, CNAME, MX, NS, TXT, and SOA for the supplied name; there is no subdomain enumeration or recursive follow-up. Explicit hostname scope permits the current validated DNS answers for that exact hostname; the transport pins those answers rather than resolving again during connect.

Results are observations, not proof of exploitability. A host absent from a later scan may simply have been unavailable. Confirm findings independently before making risk or remediation decisions.

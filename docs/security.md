# Security and authorized use

ReconForge is intended for systems that the operator owns or is explicitly authorized to assess. The operator is responsible for scope accuracy and legal authorization.

## Scope enforcement

- Default target: `127.0.0.1`.
- Scope supports individual IPs, strict CIDRs, and exact hostnames.
- URLs must use HTTP or HTTPS and cannot include user credentials.
- Resolved addresses are checked against configured CIDRs when a hostname is authorized through a network range.
- Redirect destinations are checked against the same configured scope.
- Every active CLI operation displays targets and requires confirmation; `--yes` is an explicit operator confirmation.
- HTTP/TLS/DNS APIs and Nmap adapter also require a scope object; active APIs require explicit confirmation.
- Nmap invocations are capped at 256 explicit targets and 256 total addresses; HTTP analysis is capped at 20 URLs.

## Safe operations

Nmap runs with a fixed version-light profile and no intrusive NSE scripts. HTTP inspection makes a single GET request, limits response reads, and enforces timeouts. TLS uses the platform trust store and hostname verification. HTML reports escape untrusted values and have no external dependencies. SQLite stores local result metadata; it does not store credentials or tokens.

No exploitation, brute-force, credential attacks, evasion, persistence, or security-control bypasses are implemented. External Python plugins are not auto-discovered or executed.

## Limitations

TLS verification errors can prevent retrieval of the complete peer certificate; such failures are not mislabeled as confirmed certificate findings. The implementation does not separately probe TLS 1.0/1.1 support. DNS resolution reports addresses from the system resolver only and does not query arbitrary RR types or enumerate subdomains. Scope validation and subsequent hostname resolution cannot eliminate DNS time-of-check/time-of-use changes in all operating-system networking paths; exact IP targets or dedicated lab DNS are preferable for sensitive assessments.

Results are observations, not proof of exploitability. A host absent from a later scan may simply have been unavailable. Confirm findings independently before making risk or remediation decisions.

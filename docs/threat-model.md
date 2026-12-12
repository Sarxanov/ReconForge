# Threat model

## Assets and trust boundaries

- **Operator input:** targets, URLs, configuration, and output paths.
- **Local state:** SQLite history, reports, NVD cache, and environment variables.
- **External services:** Nmap, DNS, HTTP/TLS endpoints, crt.sh, NVD, CISA KEV,
  and EPSS.
- **Trusted code:** built-in module registry and local Python package.

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| Out-of-scope active probing | Per-run `ScopeManager` validation and pinned resolved addresses |
| DNS rebinding | Resolve once, validate all answers, and connect to numeric addresses |
| Redirect widening | Revalidate every HTTP redirect against the original scope |
| Certificate bypass | Platform trust store and hostname verification remain enabled |
| Arbitrary plugin execution | Explicit built-in registry; no filesystem plugin discovery |
| Path traversal in report output | Filename validation and safe overwrite behavior |
| Secret persistence | API keys are environment-only; cache stores public responses |
| Untrusted report content | Escaped HTML, encoded JSON/CSV/SARIF fields, and bounded output |
| False vulnerability claims | CPE matches are potential; verification status remains unconfirmed |

## Residual risks

- An authorized hostname can resolve to a local address through the system
  resolver; operators must verify their scope and resolver configuration.
- Public intelligence can lag, be incomplete, or not apply to the target's
  configuration.
- CPE mapping is intentionally conservative and unknown technologies are not
  guessed.
- TLS protocol support is not separately probed; only the negotiated protocol
  is recorded.

# Architecture

ReconForge is a Python 3.10+ CLI. Runtime dependencies are intentionally small;
`dnspython` provides typed DNS record resolution.

## Layers

- `cli.py` owns argparse parsing, confirmations, user output, and exit codes.
- `config.py` retains legacy general settings and validates legacy scope configuration; the positional workflow builds a per-run `ScopeManager` for exactly one target.
- `core/engine.py` coordinates built-in modules, XML imports, asset completion, and persistence. It contains no scanner implementation.
- `core/orchestrator.py` runs selected modules independently for a single per-execution scope, normalizes available results, records explicit unavailable/failure statuses, persists history, and attempts all report formats.
- `core/models.py` defines shared dataclasses for assets, hosts, ports, services, observations, evidence, relationships, module results, findings, and scan results, with JSON conversion.
- `core/registry.py` registers trusted built-in modules explicitly. It never searches the filesystem for executable plugins.
- `integrations/nmap.py` runs a fixed Nmap argument profile as a list, captures exit status and bounded stderr/XML evidence, enforces a total timeout, and reports execution and XML-parse status separately.
- `modules/` contains network, web, security-check, and comparison behavior.
- `modules/web/dns.py` performs bounded, non-recursive queries for common record types; `ScopeManager` remains the active-connection address pinning boundary.
- `modules/web/tls.py` uses verified platform trust and hostname checking, recording SANs and chain-validation status where the Python runtime exposes it.
- `core/registry.py` explicitly registers only implemented network, web, DNS, and TLS adapters. OSINT, vulnerability intelligence, and visualization are reported unavailable.
- `storage/database.py` migrates the existing version 1 schema non-destructively and stores full scan snapshots alongside normalized observations, evidence links, relationships, module results, assets, findings, and report metadata.
- `reporting/` renders JSON and HTML; `reporter.py` retains the compatible Markdown API.

## Data flow

The CLI accepts positional IP/hostname targets, plus HTTP(S) URL targets for
web/TLS only. Each run requires operator confirmation and constructs a
target-specific `ScopeManager`; active hostnames become immutable
`ResolvedTarget` records, and HTTP/TLS connect to pinned numeric addresses.
Web metadata requests are limited to the same origin and every redirect is
checked. DNS record results are observations only and do not widen active scope.
The orchestrator merges evidence-backed normalized results, compares successful
network inventory with prior matching history, persists one assessment, and
attempts Markdown, HTML, and JSON output. Existing version 1 history, assets,
findings, and report references are retained by the version 2 migration.

## Extension boundary

New built-ins must expose the common module metadata and `run` interface, accept the central scope for active behavior, and return shared models. Registration must be explicit in `built_in_registry`. There is intentionally no directory-based or implicit third-party plugin execution.

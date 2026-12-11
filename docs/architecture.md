# Architecture

ReconForge is a Python 3.10+ CLI. Runtime dependencies are intentionally small;
`dnspython` provides typed DNS record resolution.

## Layers

- `cli.py` owns argparse parsing, mandatory scope validation, Rich/plain terminal output, and exit codes.
- `config.py` retains legacy general settings and validates legacy scope configuration; the positional workflow builds a per-run `ScopeManager` for exactly one target.
- `core/engine.py` coordinates built-in modules, XML imports, asset completion, and persistence. It contains no scanner implementation.
- `core/orchestrator.py` validates one canonical target, runs selected modules independently, supplies validated network observations to dependent Web/TLS checks, records explicit module statuses, persists history, and generates Markdown/JSON reports.
- `core/models.py` defines shared dataclasses for assets, hosts, ports, services, observations, evidence, relationships, module results, findings, and scan results, with JSON conversion.
- `core/registry.py` registers trusted built-in modules explicitly. It never searches the filesystem for executable plugins.
- `integrations/nmap.py` runs a fixed Nmap argument profile as a list, captures exit status and bounded stderr/XML evidence, enforces a total timeout, and reports execution and XML-parse status separately.
- `modules/` contains network, web, security-check, and comparison behavior.
- `modules/web/dns.py` performs bounded, non-recursive queries for common record types; `ScopeManager` remains the active-connection address pinning boundary.
- `modules/web/tls.py` uses verified platform trust and hostname checking, recording SANs and chain-validation status where the Python runtime exposes it.
- `core/registry.py` registers implemented network, web, DNS, TLS, OSINT,
  vulnerability intelligence, and MAP adapters explicitly.
- `storage/database.py` migrates the existing version 1 schema non-destructively and stores full scan snapshots alongside normalized observations, evidence links, relationships, module results, assets, findings, and report metadata.
- `reporting/` renders JSON and HTML; `reporter.py` retains the compatible Markdown API.

## Data flow

The CLI accepts positional IP/hostname targets, plus HTTP(S) URL targets for
web/TLS only. Each run constructs a target-specific `ScopeManager`; active hostnames become immutable
`ResolvedTarget` records, and HTTP/TLS connect to pinned numeric addresses.
Web metadata requests are limited to the same origin and every redirect is
checked. DNS record results are observations only and do not widen active scope.
For bare targets, selected Web/TLS checks use bounded defaults unless a selected
network scan supplies validated open-service observations; those observations
select exact schemes and ports. The orchestrator merges evidence-backed
normalized results, compares successful network inventory with prior matching
history, persists one assessment, and generates Markdown and JSON. HTML remains
an explicit export format. Existing version 1 history, assets,
findings, and report references are retained by the version 2 migration.

Module states are `completed` (applicable checks succeeded), `partial` (some
applicable work failed or was incomplete), `failed` (the requested operation
could not run), `skipped` (intentionally not run), `not_applicable` (the module
does not apply to the target), and `unavailable` (not implemented or not
provided). A module failure does not stop independent selected modules.

## Extension boundary

New built-ins must expose the common module metadata and `run` interface, accept the central scope for active behavior, and return shared models. Registration must be explicit in `built_in_registry`. There is intentionally no directory-based or implicit third-party plugin execution.

## ReconForge 3.1 components

- `core/registry.py` provides deterministic static registration, module metadata,
  dependency declarations, availability checks, missing-dependency checks, and
  circular-dependency validation.
- `core/dependencies.py` implements the ASK policy. An additional module is
  never selected without approval; non-interactive sessions deny it and retain
  the original module selection separately.
- `core/correlation.py` creates only evidence-supported relationships such as
  DNS `resolves_to`, certificate `uses_certificate`, and asset graph links.
- `modules/osint/` provides passive provider adapters with status and provenance.
- `modules/vuln/` provides conservative public CVE/NVD enrichment. Version
  matches remain potential and not_confirmed; it never exploits or verifies
  vulnerabilities by intrusive activity.
- `modules/map/` builds normalized graph nodes and relationships for JSON and
  interactive HTML report rendering.
- The execution layer uses bounded independent-module futures and runs
  evidence-dependent VULN/MAP work after collected observations are available.

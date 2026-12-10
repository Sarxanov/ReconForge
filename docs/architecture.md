# Architecture

ReconForge is a Python 3.10+ CLI with standard-library runtime dependencies.

## Layers

- `cli.py` owns argparse parsing, confirmations, user output, and exit codes.
- `config.py` reads and validates the INI configuration; `ScopeManager` validates authorized IPs, strict CIDRs, hostnames, URLs, and resolved addresses.
- `core/engine.py` coordinates built-in modules, XML imports, asset completion, and persistence. It contains no scanner implementation.
- `core/models.py` defines shared dataclasses for assets, hosts, ports, services, findings, and scans, with JSON conversion.
- `core/registry.py` registers trusted built-in modules explicitly. It never searches the filesystem for executable plugins.
- `integrations/nmap.py` runs a fixed Nmap argument profile as a list, captures output, enforces timeouts, and parses XML.
- `modules/` contains network, web, security-check, and comparison behavior.
- `storage/database.py` creates a versioned SQLite schema and stores full scan snapshots, assets, findings, and report paths.
- `reporting/` renders JSON and HTML; `reporter.py` retains the compatible Markdown API.

## Data flow

Active CLI operations load config, show the selected target, require user confirmation, and pass a configured `ScopeManager` to the module. Hostname targets become immutable `ResolvedTarget` records: each DNS answer is checked once and consumers revalidate the pinned addresses without another lookup. HTTP/TLS transports connect to those IP literals while preserving the original hostname for Host/SNI/certificate verification. Results use `ScanResult` and related dataclasses, then the engine saves a snapshot to SQLite. Reports and comparisons consume those same result models. Existing Nmap XML is imported as data and does not start a scan.

## Extension boundary

New built-ins must expose the common module metadata and `run` interface, accept the central scope for active behavior, and return shared models. Registration must be explicit in `built_in_registry`. There is intentionally no directory-based or implicit third-party plugin execution.

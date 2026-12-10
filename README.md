# ReconForge 2.1

**THE PENTESTER'S SWISS ARMY KNIFE**

ReconForge is a Linux-first command-line toolkit for authorized reconnaissance and non-exploitative security configuration assessment. It combines scoped Nmap service inventory, bounded HTTP inspection, TLS/DNS observations, local scan history, evidence-based comparisons, and offline reports behind one CLI.

ReconForge is an assessment aid, not an exploitation framework. It does not implement credential attacks, exploitation, stealth, persistence, or security-control bypasses.

## Features

- Import existing Nmap XML and preserve host, hostname, port state, and service metadata.
- Optionally invoke Nmap with a fixed `-sV --version-light -T3` profile. Nmap targets must be configured in scope; every scan requires confirmation.
- Inspect explicitly scoped HTTP(S) URLs with timeouts, an enforced response-size cap, scope-checked redirects, response metadata, passive technology hints, and security-header observations.
- Resolve one authorized hostname at a time (system resolver A/AAAA results only), validate all answers, and pin the resulting IP addresses for active connections.
- Inspect HTTPS using the platform trust store; certificate verification is never disabled.
- Store scans, assets, findings, and report paths in a versioned local SQLite database.
- Compare observed assets, open services, and findings without claiming that an absent asset was removed.
- Generate Markdown, self-contained HTML, or JSON reports; existing files are protected unless `--force` is used.
- Load only built-in modules registered in code; arbitrary plugin files are never auto-executed.
- Runtime dependencies are from the Python standard library.

## Architecture

The CLI delegates to a small core engine. The shared dataclasses in `reconforge/core/models.py` are used by Nmap parsing, HTTP checks, persistence, comparisons, and report renderers. `ScopeManager` is the authorization boundary for active targets; the trusted module registry does not discover Python files from disk. SQLite stores complete result snapshots for reproducible history and comparison.

```text
reconforge/
  core/          models, scope, engine, registry, exceptions
  integrations/  safe subprocess adapter for Nmap
  modules/       network, web, security checks, analysis
  reporting/     standalone HTML and JSON renderers
  storage/       versioned SQLite database and history
  cli.py         argparse interface
  nmap_parser.py compatibility-preserving Nmap XML parser
  http_inspector.py scoped HTTP inspection
  reporter.py    Markdown reporting and safe file writes
tests/           unit and mocked integration tests
docs/            architecture, usage, installation, modules, security
```

See [docs/architecture.md](docs/architecture.md) for the responsibility boundaries.

## Requirements and installation

- Python 3.10 or newer
- Nmap is optional for XML import and reporting; it is required only for `reconforge scan`.
- No runtime Python packages are required. Pytest is used for development tests.

```bash
git clone https://github.com/Sarxanov/ReconForge.git
cd ReconForge
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[test]"
```

Install Nmap separately using your distribution's package manager, for example `sudo apt install nmap` on Debian/Ubuntu/Kali. ReconForge never installs system packages or requires root itself. See [docs/installation.md](docs/installation.md).

Both entry points are supported:

```bash
reconforge --help
reconforge --version
reconforge doctor
python -m reconforge
```

## Configuration and scope

Initialize a private default config (the command refuses to overwrite an existing file):

```bash
reconforge config init
reconforge config show
```

The default config path is `~/.config/reconforge/config.ini`; defaults authorize only `127.0.0.1`. Edit `scope.targets` to the exact IP addresses, strict CIDRs, or hostnames covered by written authorization:

```ini
[general]
output_directory = reports
# Optional. Defaults to ~/.local/share/reconforge/history.sqlite3
# database_path = ~/.local/share/reconforge/history.sqlite3

[scope]
targets = 127.0.0.1, lab.example.test
require_confirmation = true

[network]
enabled = true

[web]
enabled = true
```

`require_confirmation` cannot be disabled. Validate the file and test scope before an operation:

```bash
reconforge config validate
reconforge scope
reconforge scope --target 127.0.0.1
```

The CLI displays the authorized targets and prompts before active operations. `--yes` is an explicit confirmation for scripted use, not a way to bypass configured scope. CIDR ranges are validated strictly; each Nmap invocation is capped at 256 explicit targets and 256 total target addresses. One analysis can inspect at most 20 URLs. Redirect destinations must also be in configured scope.

## CLI reference and examples

```text
reconforge doctor
reconforge modules
reconforge scope [--target TARGET]
reconforge scan [--target TARGET] [--timeout SECONDS] [--yes]
reconforge analyze --input scan.xml [--format markdown|html|json]
reconforge web (--url URL | --dns HOST) [--tls] [--yes]
reconforge inspect-http --url URL [--timeout SECONDS] [--yes]
reconforge assets
reconforge report SCAN_ID [--format markdown|html|json]
reconforge compare PREVIOUS_SCAN_ID CURRENT_SCAN_ID
reconforge history
reconforge config (show|init|validate)
```

Import previously collected Nmap XML without starting a scan:

```bash
reconforge analyze --input scan.xml --format html
```

Run a configured, confirmed Nmap inventory (Nmap must be installed):

```bash
reconforge scan --target 127.0.0.1
# For an unattended, explicitly authorized run:
reconforge scan --target 127.0.0.1 --yes
```

Inspect an explicitly scoped web service or resolve one authorized hostname:

```bash
reconforge web --url https://lab.example.test
reconforge web --url https://lab.example.test --tls
reconforge web --dns lab.example.test
```

Use the scan ID printed after import/scan to retrieve history and compare results:

```bash
reconforge history
reconforge assets
reconforge report SCAN_ID --format json
reconforge compare OLDER_SCAN_ID NEWER_SCAN_ID
```

Use `--config PATH` before the command to select another configuration. `--output` on `analyze`/`report` explicitly selects another report directory. Reports use unique scan-ID filenames and do not overwrite by default.

## Reports and persistence

- **Markdown** includes assessment metadata, scope, executive summary, assets, open services, web observations, findings, severity counts, recommendations, and limitations.
- **HTML** is a responsive, offline dark-theme report with escaped untrusted data and no remote scripts, stylesheets, or fonts.
- **JSON** serializes the shared model with stable field names, enum values, nulls, and ISO 8601 timestamps.
- SQLite defaults to `~/.local/share/reconforge/history.sqlite3`; the file is created with owner-only permissions. Report files are also created with owner-only permissions. Configure `database_path` to use another location.
- Missing assets/services in a later scan are described as “no longer observed,” not as confirmed removals.

## Modules and checks

`reconforge modules` lists the registered built-in network scanner and web inspector. The registry accepts explicitly registered implementations but does not load external plugins automatically. Header checks report absence as informational and flag clear weak patterns as low-severity potential issues. Uncommon service/port mappings are informational observations. A detected service banner is not a confirmed vulnerability.

## Testing

```bash
python -m pytest
bash -n scripts/reconforge.sh
```

Tests use fixtures and mocks for HTTP/TLS/DNS and Nmap subprocess behavior. An optional integration test runs Nmap against `127.0.0.1` only and skips when Nmap is not installed; no test scans a public or external network.

## Troubleshooting

- **Nmap unavailable:** install it separately; XML import, web inspection, reporting, and history remain available.
- **Target outside scope:** add only the exact authorized target/range to the selected config, then run `reconforge scope --target TARGET`.
- **Redirect blocked:** configure the redirect destination only if it is independently authorized.
- **TLS verification failed:** this is reported as an inspection error. ReconForge does not disable certificate checks to obtain a result.
- **Report exists:** choose a new output directory or pass `--force` to intentionally replace the same generated path.

## Security limitations

Use the toolkit only within explicitly authorized scope. Nmap execution is fixed to a conservative service-detection profile and arbitrary scanner arguments/NSE scripts are not exposed. HTTP reads at most 64 KiB and follows only in-scope redirects. Each HTTP/TLS connection resolves the authorized URL once, validates the answer set, connects to a numeric pinned address, and retains the original hostname for HTTP Host, TLS SNI, and certificate checks. CIDR-only hostname authorization requires every answer to belong to the configured network. Legacy TLS protocol support is not probed separately. DNS collection uses the local resolver for A/AAAA address results and does not enumerate subdomains. Findings are observations and configuration indicators, not exploitability claims.

For detailed authorization, trust, and safe-use guidance, see [docs/security.md](docs/security.md).

## Development and license

Run `python -m pytest` after changes. Keep network activity behind `ScopeManager`, add no arbitrary shell execution or auto-loaded plugins, and use only mocked or local controlled targets in tests. See [docs/usage.md](docs/usage.md) and [docs/modules.md](docs/modules.md).

Released under the MIT License; see [LICENSE](LICENSE). Author: Tuncay Sarxanlı.

# ReconForge Scope 3.1.0

**Scoped reconnaissance and security assessment**

ReconForge Scope is a Linux-first command-line toolkit for authorized reconnaissance and non-exploitative security configuration assessment. The CLI accepts a positional target and orchestrates explicitly registered network, web, DNS, and TLS modules into a saved assessment with Markdown and JSON reports.

ReconForge is an assessment aid, not an exploitation framework. It does not implement credential attacks, exploitation, stealth, persistence, or security-control bypasses.

## Features

- Import existing Nmap XML and preserve host, hostname, port state, and service metadata.
- Normalize imported host and port data into typed observations linked to source evidence and module status.
- Invoke Nmap with a fixed `-sV --version-light -T3` profile after mandatory scope validation.
- Inspect one HTTP(S) endpoint with bounded response sizes and an overall timeout, validated redirects, cookie attribute checks, page metadata, and same-origin robots/sitemap metadata.
- Resolve one authorized hostname at a time (system resolver A/AAAA results only), validate all answers, and pin the resulting IP addresses for active connections.
- Query A, AAAA, CNAME, MX, NS, TXT, and SOA records using bounded DNS queries; discovered addresses are never scanned automatically.
- Inspect HTTPS using the platform trust store, including certificate SANs and verification status; certificate verification is never disabled.
- Preserve bounded Nmap XML evidence, normalize network observations, and compare hosts/services with prior assessments using cautious "no longer observed" language.
- Store scans, assets, observations, evidence, findings, module results, relationships, and report paths in a versioned local SQLite database.
- Compare observed assets, open services, and findings without claiming that an absent asset was removed.
- Automatically generate Markdown and JSON reports; HTML remains available only through explicit report export.
- Present assessment results with Rich tables and a dark-violet accent; piped output stays plain.
- Load only built-in modules registered in code; arbitrary plugin files are never auto-executed.
- OSINT is an experimental provider adapter with no active public-source collection; VULN conservatively enriches normalized technology versions through public NVD intelligence; MAP builds the normalized asset graph.
- Target-specific authorization is per run and is never loaded from target lists in configuration.

## Architecture

The positional CLI delegates to a central orchestrator that validates one per-run target scope, executes explicitly registered modules independently, persists standardized results, and generates reports. Shared dataclasses in `reconforge/core/models.py` are used by Nmap parsing, HTTP checks, storage, comparisons, and report renderers. `ScopeManager` is the authorization boundary for active targets; the trusted module registry does not discover Python files from disk. SQLite stores complete result snapshots for reproducible history and comparison.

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

The positional CLI and orchestrator are implemented for the currently available modules. See
[docs/modules.md](docs/modules.md) for implemented and unavailable module status.

## Terminal and report design

Terminal output and HTML reports share one centralized theme module (`reconforge/theme.py`) for status colors, symbols, severity palette, and section labels:

- **Terminal UI (Rich):**
  - Compact banner at the start of runs (hidden with `-q` / `--quiet`).
  - Live per-module progress rows updated as modules start and complete.
  - Consistent status colors and symbols (`completed` green `✓` / `[+]`, `partial` yellow `!` / `[!]`, `skipped` dim `-` / `[-]` with reason, `no_data` cyan `o` / `[o]`, `failed` red `✗` / `[x]` with reason), automatically switching to ASCII borders and symbols when `--no-color` is passed or output is non-TTY.
  - End-of-run summary panel with counts by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`) and a severity-sorted findings table.
- **Self-contained HTML report (`--format html`):**
  - Single offline file with inline CSS and JS (zero CDN or external assets).
  - Top KPI summary cards, inline SVG severity bar chart, collapsible `<details>` sections, sticky table headers, dark theme with `@media (prefers-color-scheme: light)` support (plus theme toggle), `@media print` stylesheet, and HTML escaping of all tool-provided data.

### Example terminal output

```text
╭────────────────────────────── RECONFORGE SCOPE ──────────────────────────────╮
│ RECONFORGE SCOPE v3.1.0                                                      │
│ Authorized reconnaissance and security assessment · target: 192.0.2.10         │
╰──────────────────────────────────────────────────────────────────────────────╯
  scan             ✓ completed (1.42s, 4 obs)
  web              ✓ completed (0.61s, 6 obs)
  vuln             ✓ completed (0.11s, 2 obs)

╭────────────────────────── Summary (✓ completed) ─────────────────────────────╮
│ Overall: ✓ completed | 2 asset(s) | 2 open port(s) | 2 finding(s) | 0 error  │
│ Severity breakdown: CRITICAL: 1 | HIGH: 0 | MEDIUM: 1 | LOW: 0 | INFO: 0    │
│ markdown: reports/reconforge-fixture-demo-001.md                             │
│ json: reports/reconforge-fixture-demo-001.json                               │
╰──────────────────────────────────────────────────────────────────────────────╯
```

### Example report generated from fixture data

Generated from `tests/fixtures/sample_scan.xml`, `tests/fixtures/web_httpx.jsonl`, and `tests/fixtures/vuln_nuclei.jsonl`:

```markdown
# ReconForge Assessment Report

## 2. Executive Summary

Assessment **COMPLETED** for the explicitly supplied scope (192.0.2.10, 192.0.2.11).

Observed 2 host(s), 0 distinct asset(s), 2 open service endpoint(s), and 2 finding(s). No finding does not establish that no vulnerabilities exist.

Operational errors: **0**.

Open services: **2**

## 3. Assessment Overview

| Field | Value |
| --- | --- |
| Product | ReconForge Scope 3.1.0 |
| Assessment ID | `fixture-demo-001` |
| Type | nmap |
| Status | completed |
| Scope | 192.0.2.10, 192.0.2.11 |
| Total assessment duration | 2.14s |
| Input | tests/fixtures/sample_scan.xml |

## 6. Open Ports and Services

| Host | Port | Protocol | Service | Product | Version |
| --- | ---: | --- | --- | --- | --- |
| 192.0.2.10 | 22 | tcp | ssh | OpenSSH | 9.0 |
| 192.0.2.10 | 443 | tcp | https | nginx | 1.24 |

## 7. Web Assessment

### Web Fingerprinting (httpx)

| URL | HTTP status | Title | Server | Technologies |
| --- | ---: | --- | --- | --- |
| https://example.test/ | 200 | Example Portal | nginx/1.25.4 | Nginx:1.25.4, Bootstrap |

## 10. Security Findings

### [CRITICAL] [CVE-2021-41773] Apache HTTP Server 2.4.49 - Path Traversal
- Affected asset: `https://app.example.test/cgi-bin/.%2e/.%2e/etc/passwd?token=%5Bredacted%5D`
- Category: nuclei
- Confidence: observed
- Evidence: template_id=CVE-2021-41773; matched_url=https://app.example.test/cgi-bin/.%2e/.%2e/etc/passwd?token=%5Bredacted%5D; matcher=passwd
- References: https://httpd.apache.org/security/vulnerabilities_24.html, https://nvd.nist.gov/vuln/detail/CVE-2021-41773

### [MEDIUM] [exposed-panel-example] Admin Login Panel
- Affected asset: `https://app.example.test/admin/login`
- Category: nuclei
- Confidence: observed
- Evidence: template_id=exposed-panel-example; matched_url=https://app.example.test/admin/login
- References: https://owasp.org/www-project-top-ten/
```

## Requirements and installation

- Python 3.10 or newer
- Nmap is optional except for `-scan`; XML import and the web modules do not require it.
- DNS record intelligence uses `dnspython`; Rich provides terminal presentation. Nmap is optional, and pytest is a development dependency.

```bash
git clone https://github.com/PhoenixAze/reconforge-scope.git
cd reconforge-scope
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[test]"
```

Install Nmap separately using your distribution's package manager, for example `sudo apt install nmap` on Debian/Ubuntu/Kali. ReconForge never installs system packages or requires root itself. See [docs/installation.md](docs/installation.md).

Both entry points are supported:

```bash
reconforge-scope --help
reconforge-scope --version
reconforge-scope -h
python -m reconforge
```

## Targets and authorization

Ordinary assessments need no configuration file or target registration. Each
run accepts exactly one IPv4/IPv6 address or hostname, or an HTTP(S) URL for
`-web`/`-tls`. The assessment starts immediately after mandatory scope
validation; this is not an authorization grant. The per-run scope contains
only the supplied target. DNS discoveries are recorded as data and are never
automatically scanned.

## CLI reference and examples

```bash
reconforge-scope -A lab.example.test
reconforge-scope -scan 192.0.2.10
reconforge-scope -web -tls lab.example.test
reconforge-scope -web http://127.0.0.1/
reconforge-scope -tls https://localhost
reconforge-scope -dns -web lab.example.test
reconforge-scope -scan -web 192.0.2.10
reconforge-scope -dns -osint -tls -map lab.example.test
reconforge-scope -web -tls -vuln lab.example.test
reconforge-scope --non-interactive -vuln lab.example.test
reconforge-scope modules
reconforge-scope modules --info web
```

`-A` takes precedence over individual module flags. A target is required when
modules are selected; without modules, ReconForge prints concise usage. If
network discovery identifies open HTTP(S) services, Web and TLS inspections
use those observed ports (including non-standard ports). A standalone Web
assessment of a bare host checks only the bounded default HTTP and HTTPS
endpoints. Each assessment displays module status, persists history, and
generates Markdown and JSON reports. `--output-dir` and `--database` select
output paths; `--no-color` disables terminal color.
HTTP(S) URL targets are accepted only for `-web` and `-tls`; URLs cannot widen
the target scope for DNS or network scans.

Built-in modules: `-scan`, `-web`, `-dns`, `-tls`, `-osint`, `-vuln`, and
`-map`. A module failure is isolated from independent modules. Selecting
`-vuln` without `-web` requests WEB when complete, valid, current-scope
technology/version evidence is unavailable. Use `--approve-dependencies` to
approve added modules explicitly or `--non-interactive` to default to denial.
A denied, unavailable, or disabled required dependency is not executed, and
the module requiring it is also withheld. Decisions and evidence references
are recorded; reports present these states as coverage limitations.

Offline Nmap XML import and history maintenance remain available through
`reconforge-scope analyze --input scan.xml`, `history`, `assets`, `compare`, and
`report`. Legacy commands may still accept `--config`; the positional
assessment workflow does not use target lists from configuration.

## Reports and persistence

- **Markdown** includes assessment metadata, scope, summary statistics, assets, open services, web/DNS/TLS results, findings, module execution, recommendations, limitations, and evidence provenance.
- **HTML** is an explicit export option (`reconforge-scope report ... --format html`), with escaped untrusted data and no remote scripts, stylesheets, or fonts.
- **JSON** serializes the shared model with stable field names, enum values, nulls, and ISO 8601 timestamps.
- **SARIF** and **CSV** are available through `reconforge-scope report <scan-id> --format sarif|csv`.
- Reports include module status/duration, evidence-backed normalized observations, sanitized cookie attributes, DNS record/query status, TLS SAN/validation details, and network history comparisons when a prior matching assessment exists.
- SQLite defaults to `~/.local/share/reconforge/history.sqlite3`; use `--database` to select another path. Reports are written under `reports` by default; use `--output-dir` to change it.
- Missing assets/services in a later scan are described as “no longer observed,” not as confirmed removals.

## Modules and checks

`reconforge-scope modules` lists explicitly registered implementations. It does not load external plugins. Header checks report absence as informational and flag clear weak patterns as low-severity potential issues. A service banner is not a confirmed vulnerability.

## Testing

```bash
python -m pytest
bash -n scripts/reconforge.sh
```

Tests use fixtures and mocks for HTTP/TLS/DNS and Nmap subprocess behavior. An optional integration test runs Nmap against `127.0.0.1` only and skips when Nmap is not installed; no test scans a public or external network.

## Troubleshooting

- **Nmap unavailable:** install it separately; XML import, web inspection, reporting, and history remain available.
- **Target rejected:** provide one well-formed address, hostname, or supported URL that is authorized for this assessment.
- **Redirect blocked:** redirects remain restricted to the per-run target scope.
- **TLS verification failed:** this is reported as an inspection error. ReconForge does not disable certificate checks to obtain a result.
- **Report exists:** choose a new output directory or pass `--force` to intentionally replace the same generated path.

## Security limitations

Use the toolkit only within explicitly authorized scope. Nmap execution is fixed to a conservative service-detection profile and arbitrary scanner arguments/NSE scripts are not exposed; XML input/output and raw evidence have explicit size limits. HTTP uses GET only, caps each response, shares an overall timeout across redirects and metadata requests, and stores cookie attributes without cookie names or values. Every primary, robots.txt, and sitemap.xml redirect is validated. Each HTTP/TLS connection resolves the authorized URL once, validates the answer set, connects to a numeric pinned address, and retains the original hostname for HTTP Host, TLS SNI, and certificate checks. CIDR-only hostname authorization requires every answer to belong to the configured network. Legacy TLS protocol support is not probed separately. DNS queries cover only A, AAAA, CNAME, MX, NS, TXT, and SOA for the supplied name; there is no subdomain enumeration or recursive follow-up. Findings are observations and configuration indicators, not exploitability claims.

For detailed authorization, trust, and safe-use guidance, see [docs/security.md](docs/security.md).

## Development and license

Run `python -m pytest` after changes. Keep network activity behind `ScopeManager`, add no arbitrary shell execution or auto-loaded plugins, and use only mocked or local controlled targets in tests. See [docs/usage.md](docs/usage.md) and [docs/modules.md](docs/modules.md).

Released under the MIT License; see [LICENSE](LICENSE). Author: Tuncay Sarxanlı.

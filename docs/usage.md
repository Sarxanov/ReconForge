# Usage

## Positional-target assessments

No target-registration command or target list in configuration is needed.
Supply one IPv4/IPv6 address or hostname after one or more module flags. For
web/TLS-only assessments, an HTTP(S) URL is also accepted:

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
```

`-A` selects every known module and takes precedence over other flags. Each selected module reports `completed`, `partial`, `failed`, `skipped`,
`not_applicable`, `unavailable`, `awaiting_approval`, or `denied`; failures do
not stop independent modules. The built-in modules are network scan, web
inspection, DNS record intelligence (A/AAAA/CNAME/MX/NS/TXT/SOA), verified TLS,
passive OSINT, conservative VULN enrichment, and MAP graph analysis.
HTTP(S) URLs are restricted to `-web`/`-tls`; network scans and DNS require a
hostname or IP target.

Active work starts immediately after mandatory scope validation; this does not
assert authorization.
A run creates scope for only its supplied target. DNS results are evidence, not
permission to expand active scope; no discovered host is scanned automatically. HTTP
connections use pinned, validated DNS answers and redirects are not followed
outside the target's authorized scope. Web inspection may make same-origin
requests for `robots.txt` and `sitemap.xml`; it does not crawl page links.

When `-scan` is selected, identified open HTTP(S) services supply endpoint
scheme and port to the Web/TLS modules; endpoints are attempted independently.
Without network discovery, bare Web targets use only the fixed default HTTP and
HTTPS endpoints, while bare TLS targets use the HTTPS default. Explicit URL
scheme, port, path, and query are preserved during inspection, but query values
are omitted from persisted report targets. Use `--no-color` to disable Rich
styling; piped output is plain text.

## Dependency approval behavior

Selecting `-vuln` without `-web` checks whether current-assessment evidence
already satisfies its technology and version input. Only evidence tied to a
valid asset and supporting evidence record, matching the target and explicit
scope, can satisfy the requirement. Otherwise WEB is requested as an additional
module. A TTY prompt asks separately and defaults to denial. Use
`--approve-dependencies` to explicitly approve suggested modules, or
`--non-interactive` to default to denial in automation. A denied, unavailable,
or disabled dependency is not executed, and a module that requires it is not
run without its input. Independent selected modules continue. Decisions,
including their source and evidence references, are included in assessment
metadata and JSON; reports describe them as coverage limitations.

Dependencies are declared by canonical module identifiers in registry metadata.
The resolver plans transitive requirements and prevents duplicate execution.
Approval is required for every added dependency; an explicitly selected
dependency does not generate a redundant request.

```bash
reconforge-scope -vuln lab.example.test --approve-dependencies
reconforge-scope -vuln lab.example.test --non-interactive
reconforge-scope modules
reconforge-scope modules --info vuln
```

The positional assessment `--timeout` option caps each selected module's
timeout. By default, the Nmap module uses the `[network.scan]` `timeout` value
from the INI config (600 seconds unless configured otherwise); other modules
retain their own registry defaults.

Optional `ToolAdapter` integrations read `[tool.<name>]` settings. Generic
defaults are a 60-second timeout, 5 threads, and a rate limit of 10; OSINT
providers use shorter per-tool defaults shown in `docs/modules.md`. Configured
values are bounded before use. Active adapters require `--authorized`, and
`--dry-run` prints their exact argument list without executing it. Each adapter
requires an explicit `ScopeManager` and records its command, tool version,
timestamp, scope decision, result, and output digest as audit evidence.
`doctor` and `modules` show the availability and install hint for registered
external tools.

`-osint` requires a hostname in scope and combines crt.sh with the optional
subfinder, theHarvester, and dnsx binaries. Install them with:

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
pipx install theHarvester
```

crt.sh uses its public HTTPS JSON API and needs no local binary. Discovered
names are checked against explicit scope before DNS resolution; out-of-scope
names and DNS addresses are reported but never promoted to assets or resolved.
For example, use `reconforge -osint your-authorized-domain.example` only for a
domain you are authorized to assess. Tool timeouts, dnsx/subfinder rates, and
theHarvester worker count are configurable in the corresponding `[tool.*]`
sections; see `docs/modules.md`.

Reports are automatically generated in Markdown and JSON under `reports/`.
HTML is available only through explicit `report --format html` or
`analyze --format html` export. History defaults to
`~/.local/share/reconforge/history.sqlite3`. Override paths with:

```bash
reconforge-scope -dns lab.example.test --output-dir ./assessment-reports \
  --database ./assessment-history.sqlite3
```

With no module selected, the CLI prints a concise usage hint. Use `reconforge
-h` to list flags and options.

## Offline compatibility commands

Importing an existing Nmap XML file remains passive:

```bash
reconforge-scope analyze --input scan.xml
reconforge-scope analyze --input scan.xml --format html --output reports
```

History and comparison commands remain available:

```bash
reconforge-scope history
reconforge-scope assets
reconforge-scope report SCAN_ID --format json
reconforge-scope compare PREVIOUS_SCAN_ID CURRENT_SCAN_ID
```

These maintenance commands retain their existing legacy command interface.
Legacy configuration can still set history/report paths, but target lists in
that configuration are not used by the new positional assessment workflow.

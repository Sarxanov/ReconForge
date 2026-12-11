# Usage

## Positional-target assessments

No target-registration command or target list in configuration is needed.
Supply one IPv4/IPv6 address or hostname after one or more module flags. For
web/TLS-only assessments, an HTTP(S) URL is also accepted:

```bash
reconforge -A lab.example.test
reconforge -scan 192.0.2.10
reconforge -web -tls lab.example.test
reconforge -web http://127.0.0.1/
reconforge -tls https://localhost
reconforge -dns -web lab.example.test
reconforge -scan -web 192.0.2.10 --yes
```

`-A` selects every known module and takes precedence over other flags. Each
selected module reports `completed`, `partial`, `failed`, `skipped`, or
`unavailable`; failures do not stop independent modules. The current implemented
modules are network scan, advanced web inspection, DNS record intelligence
(A/AAAA/CNAME/MX/NS/TXT/SOA), and verified TLS inspection. OSINT, vulnerability
intelligence, and visualization are reported as unavailable until implemented.
HTTP(S) URLs are restricted to `-web`/`-tls`; network scans and DNS require a
hostname or IP target.

Active work prompts for operator confirmation. `--yes` is intended only for
scripted assessments that already have explicit authorization. A run creates
scope for only its supplied target. DNS results are evidence, not permission to
expand active scope; no discovered host is scanned automatically. HTTP
connections use pinned, validated DNS answers and redirects are not followed
outside the target's authorized scope. Web inspection may make same-origin
requests for `robots.txt` and `sitemap.xml`; it does not crawl page links.

Reports are automatically attempted in Markdown, self-contained HTML, and JSON
under `reports/`. History defaults to
`~/.local/share/reconforge/history.sqlite3`. Override paths with:

```bash
reconforge -dns lab.example.test --output-dir ./assessment-reports \
  --database ./assessment-history.sqlite3
```

With no module selected, the CLI prints a concise usage hint. Use `reconforge
-h` to list flags and options.

## Offline compatibility commands

Importing an existing Nmap XML file remains passive:

```bash
reconforge analyze --input scan.xml
reconforge analyze --input scan.xml --format html --output reports
```

History and comparison commands remain available:

```bash
reconforge history
reconforge assets
reconforge report SCAN_ID --format json
reconforge compare PREVIOUS_SCAN_ID CURRENT_SCAN_ID
```

These maintenance commands retain their existing legacy command interface.
Legacy configuration can still set history/report paths, but target lists in
that configuration are not used by the new positional assessment workflow.

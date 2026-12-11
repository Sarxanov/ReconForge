# Built-in modules

The positional CLI exposes `-scan`, `-web`, `-dns`, `-tls`, `-osint`, `-vuln`,
and `-map`. Only implementations explicitly registered in
`built_in_registry` execute; requested modules without an implementation are
reported as unavailable.

## `network.scan`

`-scan` runs the fixed Nmap profile `-sV --version-light -T3 -oX -` for the one
per-run authorized target. It accepts no arbitrary arguments and enables no NSE
scripts. Nmap XML is size-limited, parsed into host/port observations, and
retained as evidence when under the evidence cap. Process execution and XML
parsing have separate module statuses. Successful inventory is compared with
the latest matching historical scan; absence is reported as "not observed,"
not proof of removal.

## `web.inspect`

`-web` makes a bounded GET inspection of one explicitly scoped HTTP(S) endpoint.
It pins validated destination addresses, checks every redirect, limits response
bytes and total duration, and stores no cookie values or names. It records
response headers/status/content metadata, cookie security attributes, redirect
chains, passive technology and HTML metadata, and informational/low-confidence
security-header observations. On HTML responses it may also request same-origin
`robots.txt` and `sitemap.xml`; page links and discovered hosts are never
crawled.

## `dns`

`-dns` independently queries A, AAAA, CNAME, MX, NS, TXT, and SOA for one
authorized hostname using `dnspython`. Queries have a shared timeout budget,
bounded record counts, and per-type statuses for answers, empty responses,
NXDOMAIN, timeout, and resolver failures. Results are evidence-backed and do
not expand active scope or trigger scans of returned addresses.

## `tls`

`-tls` independently inspects an HTTPS endpoint using the system trust store,
hostname verification, and bounded connection timeouts. Results include
certificate subject/issuer, SANs, validity dates, expiry, hostname match,
negotiated protocol, and chain validation status. The verified chain length is
included when exposed by the Python runtime. Certificate errors are not
silently accepted.

## Not yet implemented

`-osint`, `-vuln`, and `-map` have no registered provider/engine in this phase.
The orchestrator records these selections as `unavailable`; it does not return
fabricated observations or findings.

## Security checks

Security-header absence is informational. Clearly weak configurations are potential low-severity observations. TLS verification failures are reported as inspection failures unless the failure specifically establishes hostname mismatch or expiration. Service versions alone do not assert vulnerabilities.

## Extension rules

Built-in module registration is explicit and code-controlled. There is no auto-loader for plugin directories and no external plugin execution in this release. New active modules must accept and validate the central scope and return shared result models.

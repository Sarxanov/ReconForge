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

`-web` makes bounded GET inspections of explicitly scoped HTTP(S) endpoints.
An explicit URL preserves its scheme, port, and path. When `-scan` is selected,
validated open-service observations identify exact HTTP endpoints, including
non-standard ports; each is attempted independently. A standalone bare target
uses only fixed default HTTP and HTTPS endpoints. It pins validated destination
addresses, checks every redirect, limits response bytes and total duration, and
stores no cookie values or names. Same-origin `robots.txt` and `sitemap.xml`
checks may be made for HTML responses; page links and discovered hosts are
never crawled.

## `dns`

`-dns` independently queries A, AAAA, CNAME, MX, NS, TXT, and SOA for one
authorized hostname using `dnspython`. An IP-only target is `not_applicable`;
reverse DNS is not substituted for forward record queries. Queries have a shared timeout budget,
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

With a selected network scan, TLS endpoints are selected only from validated
open services identified as HTTPS/TLS. For bare targets without network
discovery, explicitly selecting `-tls` checks the bounded default HTTPS endpoint.

## `osint`

`-osint` combines crt.sh certificate-transparency JSON, ProjectDiscovery
subfinder JSONL, theHarvester's JSON export (using the passive `crtsh` source),
and dnsx JSONL DNS records. The external command options are limited to
documented passive modes and bounded by `[tool.crtsh]`, `[tool.subfinder]`,
`[tool.theharvester]`, and `[tool.dnsx]` timeout/rate/thread settings. Install
subfinder and dnsx with `go install`; install theHarvester with `pipx`.

Every discovered name is checked against the assessment's `ScopeManager`.
Names outside scope remain listed in the OSINT report but are not passed to
dnsx and do not become assets. DNS-derived addresses and CNAMEs are checked
again before being added as assets; rejected addresses are retained in the
report as out of scope. Discovery never expands authorization or triggers
active probing. Missing optional binaries are reported as skipped, and each
provider has an independent outcome.

The generated INI template includes conservative defaults. For example:

```ini
[tool.crtsh]
timeout = 10

[tool.subfinder]
timeout = 60
rate_limit = 10

[tool.theharvester]
timeout = 120
threads = 2

[tool.dnsx]
timeout = 30
threads = 5
rate_limit = 10
```

## `vuln`

`-vuln` performs conservative public NVD keyword/version enrichment. A version
match is reported as a potential intelligence match, never as confirmed
vulnerability. It requires explicit technology and normalized version evidence.
Provider failures are reported as partial/provider failures, not invented
findings.

Selecting `-vuln` without `-web` requests WEB only when complete, valid
technology-and-version evidence for the current in-scope assessment is absent.
Evidence must reference a registered asset and supporting evidence record;
missing technology names, missing or malformed versions, or evidence for a
different/out-of-scope asset do not satisfy the requirement. `--approve-dependencies`
explicitly approves WEB; `--non-interactive` or a non-TTY session defaults to
denial. A denied, disabled, or unavailable WEB dependency is not executed, and
VULN is also not executed without its required input. The decision and reason
are recorded as a coverage limitation, not an operational failure. Decision
sources distinguish interactive prompts, `--approve-dependencies`, legacy
boolean callback decisions, and non-interactive default denial.

Dependency declarations use canonical registry identifiers, support multiple
and transitive dependencies, and are planned once in deterministic
dependency-first order. CLI aliases such as `web` and `vuln` remain separate
from those identifiers. Each decision records its source (`interactive`,
`explicit_approval`, `non_interactive_default`, or `existing_evidence`),
assessment context, reason, and evidence references where applicable.

## `map`

`-map` consumes only normalized assets and evidence-backed relationships. It
exports graph nodes and relationships in JSON and renders a self-contained,
interactive HTML graph with node/relationship filtering and search. MAP never
discovers or actively assesses assets.

## Security checks

Security-header absence is informational. Clearly weak configurations are potential low-severity observations. TLS verification failures are reported as inspection failures unless the failure specifically establishes hostname mismatch or expiration. Service versions alone do not assert vulnerabilities.

## Extension rules

Built-in module registration is explicit and code-controlled. There is no auto-loader for plugin directories and no external plugin execution in this release. New active modules must accept and validate the central scope and return shared result models.

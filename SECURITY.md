# Security policy

ReconForge is an authorized-assessment toolkit. Use it only for systems you own or
have explicit permission to assess.

## Reporting vulnerabilities

Please report suspected vulnerabilities privately through GitHub Security
Advisories for this repository. Do not publish exploit details before a fix is
available. Include the affected version, reproduction steps, expected behavior,
and impact.

## Security boundaries

- Scope validation occurs before network activity.
- HTTP/TLS connections pin validated addresses and retain the original hostname
  for SNI, Host, and certificate verification.
- TLS certificate verification is never disabled.
- Nmap uses a fixed conservative service-detection profile.
- External plugins are not discovered or executed.
- Reports escape or encode untrusted values.
- SQLite and cache files are local; API keys are read only from environment
  variables and are never persisted.

## Supported versions

The latest release branch is supported. Security fixes are applied to the current
minor release; older releases may require upgrading.

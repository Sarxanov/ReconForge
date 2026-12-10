# Built-in modules

Run `reconforge modules` to list module names, descriptions, categories, and enabled state.

## `network.scan`

Uses the Nmap integration for explicitly scoped targets. Its fixed profile is `-sV --version-light -T3 -oX -`; it does not accept arbitrary command-line options or enable NSE scripts. It requires Nmap, scope validation, and explicit confirmation.

## `web.inspect`

Makes one HTTP(S) GET request for an explicitly scoped URL. It has a bounded timeout and response read size, checks redirect scope, records response metadata, identifies passive header/HTML metadata hints, and runs security-header checks. TLS is a separate verified inspection. `web --dns` resolves a single authorized hostname.

## Security checks

Security-header absence is informational. Clearly weak configurations are potential low-severity observations. TLS verification failures are reported as inspection failures unless the failure specifically establishes hostname mismatch or expiration. Service versions alone do not assert vulnerabilities.

## Extension rules

Built-in module registration is explicit and code-controlled. There is no auto-loader for plugin directories and no external plugin execution in this release. New active modules must accept and validate the central scope and return shared result models.

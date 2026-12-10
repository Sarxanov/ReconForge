# Usage

## Configure scope first

Run `reconforge config init`, then edit the `scope.targets` comma-separated values to the exact authorized IPs, strict CIDRs, or hostnames. Confirmation is mandatory. Validate with:

```bash
reconforge config validate
reconforge scope
reconforge scope --target 127.0.0.1
```

Pass `--config PATH` before any command to select a separate configuration file.

For compatibility, the previous `reconforge inspect-http --url URL` command remains available; it now requires configured scope and confirmation just like `reconforge web`.

## Import Nmap XML

Importing is passive and does not invoke Nmap:

```bash
reconforge analyze --input scan.xml
reconforge analyze --input scan.xml --format html --output reports
```

Supported report formats are `markdown`, `html`, and `json`. Existing report files are not overwritten unless `--force` is explicitly supplied.

## Authorized network inventory

Install Nmap, configure the target, then run:

```bash
reconforge scan --target 127.0.0.1
```

The command displays the target and asks for confirmation; after confirmation it displays resolved IP destinations. Scripted workflows may use `--yes` as an explicit confirmation. Nmap uses the fixed service/version-light profile; hostnames are resolved once and replaced with validated IP destinations, and CIDR scan size is limited.

## Web and DNS inspection

```bash
reconforge web --url https://lab.example.test
reconforge web --url https://lab.example.test --tls
reconforge web --dns lab.example.test
```

Each operation requires confirmation and target scope. HTTP sends one GET request, reads no more than 64 KiB, pins the validated DNS answers for connection, and follows redirects only to authorized targets. HTTPS keeps the original host for SNI and certificate checking. DNS resolves one hostname through the system resolver; it does not enumerate names.

## History, assets, reports, comparisons

```bash
reconforge history
reconforge assets
reconforge report SCAN_ID --format json
reconforge compare PREVIOUS_SCAN_ID CURRENT_SCAN_ID
```

Comparison reports assets/services/findings observed in the later result and clearly marks absent assets as “no longer observed.” It does not infer removal or downtime.

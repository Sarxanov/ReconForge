
"""Generate Markdown reports from ReconForge data."""

from __future__ import annotations

import os
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from .core.observation_details import format_observation_details
from .core.outcomes import (
    format_duration_ms,
    module_error_text,
    module_status_description,
    operational_errors,
)
from .http_inspector import HttpInspectionResult
from .nmap_parser import Host, Port, ScanResult


def _cell(value: object) -> str:
    return escape(
        str(value).replace("|", "\\|").replace("`", "\\`").replace("\n", " ")
    )


def _reason(value: object) -> str:
    """Render a sentence fragment without duplicating trailing punctuation."""
    return _cell(value).strip().rstrip(".!?")


def generate_report(
    scan: ScanResult,
    http_results: Iterable[HttpInspectionResult] = (),
    generated_at: datetime | None = None,
) -> str:
    """Return a concise Markdown report derived from the canonical assessment."""
    timestamp = generated_at or datetime.now(timezone.utc)
    findings_by_id = {item.id: item for item in scan.findings}
    provided_http_results = list(http_results)
    for result in provided_http_results:
        findings_by_id.update({item.id: item for item in result.findings})
    findings = list(findings_by_id.values())
    assets_by_id = {item.id: item for item in scan.assets}
    assets = list(assets_by_id.values())
    open_ports_by_key: dict[
        tuple[str, str, int | None],
        tuple[Host, Port],
    ] = {}
    for host in scan.hosts:
        for port in host.ports:
            if port.state.lower() == "open":
                open_ports_by_key.setdefault(
                    (host.address, port.protocol, port.number), (host, port)
                )
    open_ports = list(open_ports_by_key.values())
    distinct_open_ports = set(open_ports_by_key)
    host_addresses = {host.address for host in scan.hosts if host.address != "unknown"}
    errors = operational_errors(scan)
    web_items = scan.metadata.get("http_inspections", [])
    if not web_items and isinstance(scan.metadata.get("http"), dict):
        web_items = [scan.metadata["http"]]
    web_items = [item for item in web_items if item]
    web_items.extend(
        {
            "url": item.url,
            "status_code": item.status_code,
            "content_type": item.content_type,
            "error": item.error,
        }
        for item in provided_http_results
    )
    tls_items = scan.metadata.get("tls_inspections", [])
    if not tls_items and isinstance(scan.metadata.get("tls"), dict):
        tls_items = [scan.metadata["tls"]]
    module_by_name = {item.module: item for item in scan.module_results}
    duration_ms = scan.metadata.get("duration_ms")

    lines = [
        "# ReconForge Assessment Report",
        "",
        "## 1. Report Header",
        "",
        f"Generated: {timestamp.astimezone(timezone.utc).isoformat()}",
        f"Assessment ID: `{_cell(scan.scan_id)}`",
        "",
        "## 2. Executive Summary",
        "",
        (f"Assessment **{_cell(scan.status.upper())}** for the explicitly supplied scope "
        f"({ _cell(', '.join(scan.targets) or 'not recorded') })."),
        "",
        (f"Observed {len(host_addresses)} host(s), {len(assets)} distinct asset(s), "
        f"{len(distinct_open_ports)} open service endpoint(s), and {len(findings)} "
        "finding(s). No finding does not establish that no vulnerabilities exist."),
        "",
        f"Operational errors: **{len(errors)}**.",
        "",
        f"Open services: **{len(distinct_open_ports)}**",
        "",
        "## 3. Assessment Overview",
        "",
        "| Field | Value |",
        "| --- | --- |",
        "| Product | ReconForge Scope 3.1.0 |",
        f"| Assessment ID | `{_cell(scan.scan_id)}` |",
        f"| Type | {_cell(scan.scan_type)} |",
        f"| Status | {_cell(scan.status)} |",
        f"| Scope | {_cell(', '.join(scan.targets) or 'not recorded')} |",
        f"| Started | {_cell(scan.start_time or 'not recorded')} |",
        f"| Completed | {_cell(scan.end_time or 'not recorded')} |",
        f"| Total assessment duration | {_cell(format_duration_ms(duration_ms))} |",
        f"| Input | {_cell(scan.input_path or 'not applicable')} |",
        "",
        "## 4. Assessment Statistics",
        "",
        "| Measure | Count |",
        "| --- | ---: |",
        f"| Hosts observed | {len(host_addresses)} |",
        f"| Distinct assets (by asset ID) | {len(assets)} |",
        f"| Open host/port/protocol tuples | {len(distinct_open_ports)} |",
        f"| Normalized observations | {len(scan.observations)} |",
        f"| Evidence records | {len(scan.evidence)} |",
        f"| Findings | {len(findings)} |",
        f"| Operational errors | {len(errors)} |",
        "",
        "## 5. Discovered Assets",
        "",
    ]
    if assets:
        lines.extend(
            [
                "| Asset ID | Address | Hostname | Type | First seen | Last seen |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for asset in assets:
            lines.append(
                "| "
                + " | ".join(
                    _cell(value)
                    for value in (
                        asset.id,
                        asset.address,
                        asset.hostname or "—",
                        asset.asset_type,
                        asset.first_seen or "not recorded",
                        asset.last_seen or "not recorded",
                    )
                )
                + " |"
            )
    else:
        lines.append("No assets were recorded by the executed modules.")
    osint = scan.metadata.get("osint")
    if isinstance(osint, dict):
        lines.extend(["", "## Passive OSINT Collection", ""])
        lines.append(f"Collection status: **{_cell(osint.get('status', 'unknown'))}**.")
        provider_rows = osint.get("providers", [])
        if provider_rows:
            lines.extend(
                [
                    "",
                    "| Provider | Status | Observations | Errors |",
                    "| --- | --- | ---: | --- |",
                ]
            )
            for provider in provider_rows:
                if not isinstance(provider, dict):
                    continue
                lines.append(
                    "| "
                    + " | ".join(
                        _cell(value)
                        for value in (
                            provider.get("provider", "unknown"),
                            provider.get("status", "unknown"),
                            provider.get("observation_count", 0),
                            "; ".join(provider.get("errors", [])) or "—",
                        )
                    )
                    + " |"
                )
        out_of_scope_names = osint.get("out_of_scope_names", [])
        lines.extend(["", "Out-of-scope names not processed further:"])
        if out_of_scope_names:
            lines.extend(f"- `{_cell(name)}`" for name in out_of_scope_names)
        else:
            lines.append("None.")
        out_of_scope_addresses = osint.get("out_of_scope_addresses", [])
        lines.extend(["", "Out-of-scope addresses excluded from assets:"])
        if out_of_scope_addresses:
            lines.extend(f"- `{_cell(address)}`" for address in out_of_scope_addresses)
        else:
            lines.append("None.")
    comparison = scan.metadata.get("network_comparison")
    if isinstance(comparison, dict):
        lines.extend(["", "### Historical comparison", ""])
        if comparison.get("available") is False:
            lines.append(
                f"Comparison unavailable: {_reason(comparison.get('reason') or 'no comparable assessment') }."
            )
        else:
            lines.append(
                f"- First observed assets: {len(comparison.get('first_observed_assets', []))}"
            )
            lines.append(
                f"- Previously observed assets: {len(comparison.get('previously_observed_assets', []))}"
            )
            lines.append(
                f"- Re-observed after an interval: {len(comparison.get('reobserved_assets', []))}"
            )
            lines.append(
                f"- Newly observed since the previous assessment: "
                f"{len(comparison.get('newly_observed_assets') or comparison.get('new_assets') or [])}"
            )
            lines.append(
                f"- Assets no longer observed: {len(comparison.get('no_longer_observed_assets', []))}"
            )
            lines.append(
                f"- New services observed: {len(comparison.get('new_open_services', []))}"
            )
            lines.append(
                f"- Services no longer observed: {len(comparison.get('no_longer_observed_open_services', []))}"
            )
            lines.append(
                _cell(
                    comparison.get(
                        "asset_absence_note",
                        "Missing assets are described as not observed, not removed.",
                    )
                )
            )
            if comparison.get("finding_absence_note"):
                lines.append(_cell(comparison["finding_absence_note"]))
    elif any(item.module == "scan" for item in scan.module_results):
        lines.extend(
            [
                "",
                "### Historical comparison",
                "",
                "Comparison unavailable: no comparable prior network assessment was recorded.",
            ]
        )
    lines.extend(["", "## 6. Open Ports and Services", ""])
    if open_ports:
        lines.extend(
            [
                "| Host | Port | Protocol | Service | Product | Version |",
                "| --- | ---: | --- | --- | --- | --- |",
            ]
        )
        for host, port in open_ports:
            lines.append(
                "| "
                + " | ".join(
                    _cell(value)
                    for value in (
                        host.address,
                        port.number if port.number is not None else "unknown",
                        port.protocol,
                        port.service or "unknown",
                        port.product or "—",
                        port.version or "—",
                    )
                )
                + " |"
            )
    else:
        lines.append("No open ports were recorded; this is not evidence that no services exist.")
    lines.extend(["", "## 7. Web Assessment", ""])
    web_tools = (
        scan.metadata.get("web_tools")
        if isinstance(scan.metadata.get("web_tools"), dict)
        else None
    )
    if web_items:
        lines.extend(
            [
                "| Endpoint | HTTP status | Content type | Result |",
                "| --- | ---: | --- | --- |",
            ]
        )
        for item in web_items:
            lines.append(
                "| "
                + " | ".join(
                    _cell(value)
                    for value in (
                        item.get("url") or "endpoint not recorded",
                        item.get("status_code") or "not received",
                        item.get("content_type") or "unknown",
                        item.get("error") or "response received",
                    )
                )
                + " |"
            )
    elif web_tools is None:
        web_module = module_by_name.get("web")
        if web_module:
            lines.append(
                f"No endpoint result is available: module status "
                f"**{_cell(web_module.status)}**"
                + (
                    f" — {_reason(module_error_text(web_module, errors))}"
                    if module_error_text(web_module, errors)
                    else ""
                )
                + "."
            )
        else:
            lines.append("Web assessment was not requested.")
    if isinstance(web_tools, dict):
        if web_tools.get("source_assessment_id"):
            lines.extend(
                [
                    "",
                    f"Reused in-scope targets from assessment `{_cell(web_tools['source_assessment_id'])}`.",
                ]
            )
        tools_meta = (
            web_tools.get("tools")
            if isinstance(web_tools.get("tools"), dict)
            else {}
        )
        httpx_rows = web_tools.get("httpx") or []
        if "httpx" in tools_meta or httpx_rows:
            lines.extend(["", "### Web Fingerprinting (httpx)", ""])
            httpx_meta = tools_meta.get("httpx") if isinstance(tools_meta.get("httpx"), dict) else {}
            if httpx_rows:
                lines.extend(
                    [
                        "| URL | HTTP status | Title | Server | Technologies |",
                        "| --- | ---: | --- | --- | --- |",
                    ]
                )
                for item in httpx_rows:
                    lines.append(
                        "| "
                        + " | ".join(
                            _cell(value)
                            for value in (
                                item.get("url") or "—",
                                item.get("status_code") or "—",
                                item.get("title") or "—",
                                item.get("server") or "—",
                                ", ".join(map(str, item.get("technologies") or ())) or "—",
                            )
                        )
                        + " |"
                    )
            else:
                status = httpx_meta.get("status", "no_data")
                errs = "; ".join(httpx_meta.get("errors", []))
                lines.append(
                    f"httpx status: **{_cell(status)}**"
                    + (f" — {_reason(errs)}" if errs else "")
                    + "."
                )
        katana_rows = web_tools.get("katana") or []
        if "katana" in tools_meta or katana_rows:
            lines.extend(["", "### Web Crawling (katana)", ""])
            katana_meta = tools_meta.get("katana") if isinstance(tools_meta.get("katana"), dict) else {}
            if katana_rows:
                lines.extend(
                    [
                        "| Method | URL | HTTP status | Source URL | Content type |",
                        "| --- | --- | ---: | --- | --- |",
                    ]
                )
                for item in katana_rows:
                    lines.append(
                        "| "
                        + " | ".join(
                            _cell(value)
                            for value in (
                                item.get("method") or "GET",
                                item.get("url") or "—",
                                item.get("status_code") or "—",
                                item.get("source_url") or "—",
                                item.get("content_type") or "—",
                            )
                        )
                        + " |"
                    )
            else:
                status = katana_meta.get("status", "no_data")
                errs = "; ".join(katana_meta.get("errors", []))
                lines.append(
                    f"katana status: **{_cell(status)}**"
                    + (f" — {_reason(errs)}" if errs else "")
                    + "."
                )
        ffuf_rows = web_tools.get("ffuf") or []
        if "ffuf" in tools_meta or ffuf_rows:
            lines.extend(["", "### Content Discovery (ffuf)", ""])
            ffuf_meta = tools_meta.get("ffuf") if isinstance(tools_meta.get("ffuf"), dict) else {}
            if ffuf_rows:
                lines.extend(
                    [
                        "| URL | Input | HTTP status | Length | Words | Redirect |",
                        "| --- | --- | ---: | ---: | ---: | --- |",
                    ]
                )
                for item in ffuf_rows:
                    lines.append(
                        "| "
                        + " | ".join(
                            _cell(value)
                            for value in (
                                item.get("url") or "—",
                                item.get("input") or "—",
                                item.get("status_code") or "—",
                                item.get("length") if item.get("length") is not None else "—",
                                item.get("words") if item.get("words") is not None else "—",
                                item.get("redirect_location") or "—",
                            )
                        )
                        + " |"
                    )
            else:
                status = ffuf_meta.get("status", "no_data")
                errs = "; ".join(ffuf_meta.get("errors", []))
                lines.append(
                    f"ffuf status: **{_cell(status)}**"
                    + (f" — {_reason(errs)}" if errs else "")
                    + "."
                )
        out_of_scope_urls = web_tools.get("out_of_scope_urls") or []
        if out_of_scope_urls:
            lines.extend(["", "Out-of-scope URLs excluded from processing:"])
            lines.extend(f"- `{_cell(url)}`" for url in out_of_scope_urls)
    lines.extend(["", "## 8. DNS Assessment", ""])
    dns = scan.metadata.get("dns")
    if isinstance(dns, dict):
        lines.append(f"Query name: `{_cell(dns.get('hostname', 'unknown'))}`")
        records = dns.get("records", [])
        if records:
            lines.extend(["", "| Type | Value | TTL |", "| --- | --- | ---: |"])
            for record in records:
                lines.append(
                    "| "
                    + " | ".join(
                        _cell(value)
                        for value in (
                            record.get("type", ""),
                            record.get("value", ""),
                            record.get("ttl") if record.get("ttl") is not None else "unknown",
                        )
                    )
                    + " |"
                )
        else:
            lines.append("No supported DNS records were returned.")
        for record_type, status in dns.get("query_status", {}).items():
            lines.append(f"- { _cell(record_type) }: {_cell(status)}")
        for error in dns.get("errors", []):
            lines.append(f"- Query limitation: {_cell(error)}")
    else:
        dns_module = module_by_name.get("dns")
        if dns_module:
            lines.append(
                f"No forward DNS record data: module status **{_cell(dns_module.status)}**"
                + (
                    f" — {_reason(module_error_text(dns_module, errors))}"
                    if module_error_text(dns_module, errors)
                    else ""
                )
                + "."
            )
        else:
            lines.append("DNS record queries were not requested.")
    lines.extend(["", "## 9. TLS Assessment", ""])
    if tls_items:
        for item in tls_items:
            lines.extend(
                [
                    f"### {_cell(item.get('host') or item.get('endpoint_address') or 'TLS endpoint')}",
                    "",
                    f"- Port: {_cell(item.get('port', 'unknown'))}",
                    f"- Certificate verified: {_cell(item.get('certificate_verified') if item.get('certificate_verified') is not None else 'unknown')}",
                    f"- Hostname matches: {_cell(item.get('hostname_matches') if item.get('hostname_matches') is not None else 'unknown')}",
                    f"- Expired: {_cell(item.get('expired') if item.get('expired') is not None else 'unknown')}",
                    f"- Negotiated TLS: {_cell(item.get('tls_version') or 'not negotiated')}",
                    f"- Error: {_cell(item.get('error') or 'none')}",
                    "",
                ]
            )
    else:
        tls_module = module_by_name.get("tls")
        if tls_module:
            lines.append(
                f"No TLS endpoint result is available: module status "
                f"**{_cell(tls_module.status)}**"
                + (
                    f" — {_reason(module_error_text(tls_module, errors))}"
                    if module_error_text(tls_module, errors)
                    else ""
                )
                + "."
            )
        else:
            lines.append("TLS assessment was not requested.")
    lines.extend(["", "## 10. Security Findings", ""])
    if findings:
        for finding in findings:
            lines.extend(
                [
                    f"### [{_cell(finding.severity.value.upper())}] {_cell(finding.title)}",
                    "",
                    f"- Affected asset: `{_cell(finding.affected_asset)}`",
                    f"- Category: {_cell(finding.category)}",
                    f"- Confidence: {_cell(finding.confidence)}",
                    f"- Evidence: {_cell(finding.evidence or 'no evidence text recorded')}",
                    f"- Evidence IDs: {_cell(', '.join(finding.evidence_ids) or 'not linked')}",
                ]
            )
            if finding.references:
                lines.append(
                    f"- References: {_cell(', '.join(finding.references))}"
                )
            lines.extend(
                [
                    f"- Recommendation: {_cell(finding.recommendation)}",
                    "",
                    _cell(finding.description),
                    "",
                ]
            )
    else:
        lines.append(
            "No findings were recorded. This does not establish that no vulnerabilities exist."
        )
    vuln_tools = (
        scan.metadata.get("vuln_tools")
        if isinstance(scan.metadata.get("vuln_tools"), dict)
        else None
    )
    if isinstance(vuln_tools, dict):
        tools_meta = (
            vuln_tools.get("tools")
            if isinstance(vuln_tools.get("tools"), dict)
            else {}
        )
        nuclei_rows = vuln_tools.get("nuclei") or []
        if "nuclei" in tools_meta or nuclei_rows:
            lines.extend(["", "### Nuclei Checks (nuclei)", ""])
            nuclei_meta = (
                tools_meta.get("nuclei")
                if isinstance(tools_meta.get("nuclei"), dict)
                else {}
            )
            if nuclei_rows:
                lines.extend(
                    [
                        "| Severity | Template ID | Matched URL | References |",
                        "| --- | --- | --- | --- |",
                    ]
                )
                for item in nuclei_rows:
                    lines.append(
                        "| "
                        + " | ".join(
                            _cell(value)
                            for value in (
                                str(item.get("severity") or "informational").upper(),
                                item.get("template_id") or "—",
                                item.get("matched_url") or "—",
                                ", ".join(map(str, item.get("references") or ())) or "—",
                            )
                        )
                        + " |"
                    )
            else:
                status = nuclei_meta.get("status", "no_data")
                errs = "; ".join(nuclei_meta.get("errors", []))
                lines.append(
                    f"nuclei status: **{_cell(status)}**"
                    + (f" — {_reason(errs)}" if errs else "")
                    + "."
                )
        searchsploit_rows = vuln_tools.get("searchsploit") or []
        if "searchsploit" in tools_meta or searchsploit_rows:
            lines.extend(
                [
                    "",
                    "### Potentially Relevant Exploits (searchsploit)",
                    "",
                    "Note: Local Exploit-DB lookup only; a version match is not proof of exploitability.",
                    "",
                ]
            )
            ss_meta = (
                tools_meta.get("searchsploit")
                if isinstance(tools_meta.get("searchsploit"), dict)
                else {}
            )
            if searchsploit_rows:
                lines.extend(
                    [
                        "| EDB-ID | Title | Product / Version | Asset | References |",
                        "| --- | --- | --- | --- | --- |",
                    ]
                )
                for item in searchsploit_rows:
                    pv = " ".join(
                        part
                        for part in (item.get("product") or "", item.get("version") or "")
                        if part
                    )
                    lines.append(
                        "| "
                        + " | ".join(
                            _cell(value)
                            for value in (
                                item.get("edb_id") or "—",
                                item.get("title") or "—",
                                pv or "—",
                                item.get("affected_asset") or "—",
                                ", ".join(map(str, item.get("references") or ())) or "—",
                            )
                        )
                        + " |"
                    )
            else:
                status = ss_meta.get("status", "no_data")
                errs = "; ".join(ss_meta.get("errors", []))
                lines.append(
                    f"searchsploit status: **{_cell(status)}**"
                    + (f" — {_reason(errs)}" if errs else "")
                    + "."
                )
        nmap_vuln_rows = vuln_tools.get("nmap_vuln") or []
        if "nmap_vuln" in tools_meta or nmap_vuln_rows:
            lines.extend(["", "### Nmap NSE Vulnerability Checks (nmap --script vuln)", ""])
            nv_meta = (
                tools_meta.get("nmap_vuln")
                if isinstance(tools_meta.get("nmap_vuln"), dict)
                else {}
            )
            if nmap_vuln_rows:
                lines.extend(
                    [
                        "| Host | Port | Script ID | State | CVEs | Output |",
                        "| --- | --- | --- | --- | --- | --- |",
                    ]
                )
                for item in nmap_vuln_rows:
                    port_label = (
                        f"{item.get('port')}/{item.get('protocol')}"
                        if item.get("port") is not None
                        else "host"
                    )
                    lines.append(
                        "| "
                        + " | ".join(
                            _cell(value)
                            for value in (
                                item.get("address") or "—",
                                port_label,
                                item.get("script_id") or "—",
                                item.get("state") or "—",
                                ", ".join(map(str, item.get("cves") or ())) or "—",
                                str(item.get("output") or "")[:160] or "—",
                            )
                        )
                        + " |"
                    )
            else:
                status = nv_meta.get("status", "no_data")
                errs = "; ".join(nv_meta.get("errors", []))
                lines.append(
                    f"nmap_vuln status: **{_cell(status)}**"
                    + (f" — {_reason(errs)}" if errs else "")
                    + "."
                )
        out_of_scope_targets = vuln_tools.get("out_of_scope_targets") or []
        if out_of_scope_targets:
            lines.extend(["", "Out-of-scope vulnerability targets excluded from findings:"])
            lines.extend(f"- `{_cell(item)}`" for item in out_of_scope_targets)
    lines.extend(["", "## 11. Module Execution", ""])
    if scan.module_results:
        lines.extend(
            [
                "| Module | Status | Module duration | Observations | Error |",
                "| --- | --- | ---: | ---: | --- |",
            ]
        )
        for module in scan.module_results:
            lines.append(
                "| "
                + " | ".join(
                    _cell(value)
                    for value in (
                        module.module,
                        module.status.upper(),
                        format_duration_ms(module.summary.get("duration_ms")),
                        module.summary.get("observation_count", 0),
                        module_error_text(module, errors) or "—",
                    )
                )
                + " |"
            )
    else:
        lines.append("No module execution statuses were recorded.")
    lines.extend(["", "## 12. Recommendations", ""])
    recommendations_by_category: dict[str, list[str]] = {}
    seen_recommendations: set[str] = set()
    for finding in findings:
        recommendation = finding.recommendation.strip()
        if recommendation and recommendation not in seen_recommendations:
            category = finding.category or "general"
            recommendations_by_category.setdefault(category, [])
            recommendations_by_category[category].append(recommendation)
            seen_recommendations.add(recommendation)
    if recommendations_by_category:
        for category, recommendations in sorted(recommendations_by_category.items()):
            lines.extend([f"### {_cell(category)}", ""])
            lines.extend(f"- {_cell(item)}" for item in recommendations)
            lines.append("")
    else:
        lines.append("No actionable, evidence-supported recommendations were identified.")
    lines.extend(["", "## 13. Limitations", ""])
    limitations = []
    for module in scan.module_results:
        if module.status in {"partial", "failed"}:
            limitations.append(
                f"**{module.module}**: {module_status_description(module.status)} "
                "See "
                "Module Execution for its operational error details."
            )
        elif module.status == "skipped" or module.status == "unavailable":
            limitations.append(
                f"**{module.module}**: {module_status_description(module.status)} "
                f"{module.error}".rstrip()
            )
        elif module.status == "not_applicable":
            limitations.append(
                f"**{module.module}**: {module_status_description(module.status)} "
                "This is not an execution failure."
            )
        elif module.status in {"awaiting_approval", "denied"}:
            limitations.append(
                f"**{module.module}**: {module_status_description(module.status)}"
            )
    if limitations:
        lines.extend(f"- {_cell(item)}" for item in dict.fromkeys(limitations))
    else:
        lines.append("No additional coverage limitations were recorded.")
    coverage_status = {
        "denied": "was explicitly denied",
        "unavailable": "is unavailable",
        "disabled": "is disabled",
    }
    for dependency in scan.metadata.get("dependency_decisions", []):
        if not isinstance(dependency, dict):
            continue
        state = coverage_status.get(str(dependency.get("status") or ""))
        if not state:
            continue
        requesting = _cell(dependency.get("requesting_module") or "module")
        required = _cell(dependency.get("required_module") or "dependency")
        reason = _cell(dependency.get("reason") or "No reason recorded")
        lines.append(
            f"- Dependency {required} requested by {requesting} {state}: {reason}"
        )
    lines.extend(["", "## 14. Evidence and Provenance", ""])
    evidence_by_id = {item.id: item for item in scan.evidence}
    if scan.observations:
        lines.extend(
            [
                "| Observation | Asset | Details | Source | Evidence references | Observed at |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for observation in scan.observations[:500]:
            refs = [
                f"{identifier} ({evidence_by_id[identifier].source})"
                for identifier in observation.evidence_ids
                if identifier in evidence_by_id
            ]
            details = format_observation_details(observation)
            lines.append(
                "| "
                + " | ".join(
                    _cell(value)
                    for value in (
                        observation.kind,
                        observation.asset_id,
                        details,
                        observation.source,
                        ", ".join(refs) or "no evidence reference",
                        observation.observed_at,
                    )
                )
                + " |"
            )
        if len(scan.observations) > 500:
            lines.append(
                f"{len(scan.observations) - 500} additional observations omitted from this report view."
            )
    else:
        lines.append("No normalized observations were recorded.")
    if scan.evidence:
        lines.append("")
        lines.append(f"Evidence records retained: **{len(scan.evidence)}**.")
    else:
        lines.append("")
        lines.append("No evidence records were retained.")
    lines.append("")
    return "\n".join(lines)


def write_report(
    report: str,
    output_directory: str | Path = "reports",
    filename: str = "reconforge-report.md",
    overwrite: bool = False,
) -> Path:
    """Write a report, refusing to overwrite an existing file by default."""

    if not filename or Path(filename).name != filename:
        raise ValueError("Report filename must not contain directory components")
    directory = Path(output_directory).expanduser()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    destination = directory / filename
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    flags |= os.O_TRUNC if overwrite else os.O_EXCL
    try:
        descriptor = os.open(destination, flags, 0o600)
    except FileExistsError:
        raise FileExistsError(
            f"Report already exists: {destination}. Use --force to overwrite it."
        ) from None
    with os.fdopen(descriptor, "w", encoding="utf-8") as file:
        os.fchmod(file.fileno(), 0o600)
        file.write(report)
    return destination

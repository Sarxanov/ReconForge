
"""Generate Markdown reports from ReconForge data."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Iterable
from xml.sax.saxutils import escape

from .http_inspector import HttpInspectionResult
from .nmap_parser import Host, ScanResult


def _cell(value: object) -> str:
    return escape(
        str(value).replace("|", "\\|").replace("`", "\\`").replace("\n", " ")
    )


def generate_report(
    scan: ScanResult,
    http_results: Iterable[HttpInspectionResult] = (),
    generated_at: datetime | None = None,
) -> str:
    """Return a Markdown report without writing to disk."""

    timestamp = generated_at or datetime.now(timezone.utc)
    results = list(http_results)
    if not results:
        stored = scan.metadata.get("http_inspections", [])
        if not stored and isinstance(scan.metadata.get("http"), dict):
            stored = [scan.metadata["http"]]
        results = [
            HttpInspectionResult(
                url=item.get("url", ""),
                final_url=item.get("final_url", ""),
                status_code=item.get("status_code"),
                headers=item.get("headers", {}),
                error=item.get("error", ""),
                response_time_ms=item.get("response_time_ms"),
                content_type=item.get("content_type", ""),
                content_length=item.get("content_length"),
                https_inspected=item.get("https_inspected", False),
                server=item.get("server", ""),
                technologies=item.get("technologies", []),
                cookies=item.get("cookies", []),
                redirect_chain=item.get("redirect_chain", []),
                page_metadata=item.get("page_metadata", {}),
                public_metadata=item.get("public_metadata", {}),
                response_body_truncated=item.get("response_body_truncated", False),
            )
            for item in stored
        ]
    asset_lines = [
        f"- `{_cell(asset.address)}`"
        + (f" ({_cell(asset.hostname)})" if asset.hostname else "")
        for asset in scan.assets
    ] or ["No assets were recorded."]
    findings = list(scan.findings)
    findings.extend(finding for result in results for finding in result.findings)
    findings = list({finding.id: finding for finding in findings}.values())
    lines = [
        "# ReconForge Assessment Report",
        "",
        "**Product:** THE PENTESTER'S SWISS ARMY KNIFE",
        "",
        f"**Generated:** {timestamp.astimezone(timezone.utc).isoformat()}",
        f"**Assessment ID:** `{_cell(scan.scan_id)}`",
        f"**Assessment type:** {_cell(scan.scan_type)}",
        f"**Status:** {_cell(scan.status)}",
        f"**Started:** {_cell(scan.start_time or 'not recorded')}",
        f"**Completed:** {_cell(scan.end_time or 'not recorded')}",
        f"**Scope:** {_cell(', '.join(scan.targets) or 'Not recorded')}",
        f"**Input:** `{_cell(scan.input_path or 'not specified')}`",
        "",
        "## Executive Summary",
        "",
        f"- Hosts discovered: **{len(scan.hosts)}**",
        f"- Hosts with open ports: **{sum(any(port.state.lower() == 'open' for port in host.ports) for host in scan.hosts)}**",
        f"- Open services: **{sum(port.state.lower() == 'open' for host in scan.hosts for port in host.ports)}**",
        f"- HTTP inspections: **{len(results)}**",
        f"- Security findings: **{len(findings)}**",
        f"- Normalized observations: **{len(scan.observations)}**",
        "",
        "## Module Execution Summary",
        "",
    ]
    if scan.module_results:
        for module in scan.module_results:
            detail = f" — {_cell(module.error)}" if module.error else ""
            duration = module.summary.get("duration_ms")
            observation_count = module.summary.get("observation_count", 0)
            lines.append(
                f"- **{_cell(module.module)}:** {_cell(module.status)} "
                f"({ _cell(duration if duration is not None else 'unknown') } ms; "
                f"{_cell(observation_count)} observation(s)){detail}"
            )
    else:
        lines.append("No module execution status was recorded.")
    lines.extend(
        [
            "",
            "## Discovered Assets",
            "",
            *asset_lines,
            "",
            "## Host Analysis",
            "",
        ]
    )
    if not scan.hosts:
        lines.append("No hosts were discovered.")
    for host in scan.hosts:
        lines.extend(_render_host(host))
    if results:
        lines.extend(["## HTTP Inspection Results", ""])
        for result in results:
            lines.extend(_render_http_result(result))
    else:
        lines.extend(["## HTTP Inspection Results", "", "No HTTP inspection was requested.", ""])
    dns = scan.metadata.get("dns")
    lines.extend(["## DNS Observations", ""])
    if isinstance(dns, dict):
        lines.append(f"- Hostname: `{_cell(dns.get('hostname', ''))}`")
        records = dns.get("records", [])
        if records:
            for record in records:
                lines.append(
                    f"- **{_cell(record.get('type', ''))}** "
                    f"`{_cell(record.get('value', ''))}` "
                    f"(TTL: {_cell(record.get('ttl') if record.get('ttl') is not None else 'unknown')})"
                )
        else:
            lines.append("No DNS records were returned.")
        for record_type, status in dns.get("query_status", {}).items():
            lines.append(f"- Query {record_type}: {_cell(status)}")
        for error in dns.get("errors", []):
            lines.append(f"- DNS limitation: {_cell(error)}")
    else:
        lines.append("No DNS lookup was requested.")
    lines.append("")
    tls = scan.metadata.get("tls")
    lines.extend(["## TLS Inspection Results", ""])
    if isinstance(tls, dict):
        for label, key in (
            ("Host", "host"),
            ("Certificate subject", "certificate_subject"),
            ("Certificate issuer", "certificate_issuer"),
            ("Subject alternative names", "subject_alt_names"),
            ("Valid from", "not_before"),
            ("Valid until", "not_after"),
            ("Certificate expired", "expired"),
            ("Hostname matches", "hostname_matches"),
            ("Certificate verified", "certificate_verified"),
            ("Certificate chain validated", "chain_validated"),
            ("Certificate chain length", "chain_certificate_count"),
            ("Negotiated TLS version", "tls_version"),
            ("Inspection error", "error"),
        ):
            lines.append(f"- {label}: {_cell(tls.get(key) if tls.get(key) is not None else 'unknown')}")
    else:
        lines.append("No TLS inspection was requested.")
    lines.append("")
    comparison = scan.metadata.get("network_comparison")
    lines.extend(["## Historical Network Comparison", ""])
    if isinstance(comparison, dict):
        for label, key in (
            ("Newly observed hosts", "new_assets"),
            ("Hosts no longer observed", "no_longer_observed_assets"),
            ("Newly observed open services", "new_open_services"),
            ("Services no longer observed", "no_longer_observed_open_services"),
            ("Changed host states", "changed_host_states"),
            ("Changed service metadata", "changed_service_metadata"),
        ):
            lines.append(
                f"- {label}: {_cell(json.dumps(comparison.get(key, []), sort_keys=True))}"
            )
        lines.append(_cell(comparison.get("asset_absence_note", "")))
        lines.append(_cell(comparison.get("service_absence_note", "")))
    else:
        lines.append("No prior comparable network assessment was available.")
    lines.append("")
    evidence_by_id = {item.id: item for item in scan.evidence}
    lines.extend(["## Normalized Observations and Evidence", ""])
    if scan.observations:
        for observation in scan.observations[:1000]:
            evidence_details = [
                f"{item} ({evidence_by_id[item].source}, {evidence_by_id[item].collected_at})"
                for item in observation.evidence_ids
                if item in evidence_by_id
            ]
            value = json.dumps(observation.value, sort_keys=True, ensure_ascii=True)
            if len(value) > 500:
                value = value[:497] + "..."
            lines.append(
                f"- `{_cell(observation.kind)}` on `{_cell(observation.asset_id)}` "
                f"(evidence: {_cell('; '.join(evidence_details) or observation.source)}, "
                f"confidence: {_cell(observation.confidence)}, "
                f"observed: {_cell(observation.observed_at)}): "
                f"`{_cell(value)}`"
            )
        if len(scan.observations) > 1000:
            lines.append(
                f"- {len(scan.observations) - 1000} additional observations omitted from this report view."
            )
    else:
        lines.append("No normalized observations were recorded.")
    lines.append("")
    operational_errors = scan.metadata.get("operational_errors", [])
    lines.extend(["## Operational Errors and Incomplete Checks", ""])
    if operational_errors:
        for item in operational_errors:
            lines.append(
                f"- {_cell(item.get('component', 'inspection'))} "
                f"for `{_cell(item.get('target') or item.get('url') or 'unknown target')}`: "
                f"{_cell(item.get('error', 'unknown error'))}"
            )
    else:
        lines.append("No operational errors were recorded.")
    lines.append("")
    lines.extend(["## Security Findings", ""])
    if findings:
        severity_order = ("critical", "high", "medium", "low", "informational")
        for severity in severity_order:
            count = sum(finding.severity.value == severity for finding in findings)
            lines.append(f"- {severity.title()}: **{count}**")
        lines.append("")
        for finding in findings:
            lines.extend(
                [
                    f"### [{_cell(finding.severity.value.upper())}] {_cell(finding.title)}",
                    "",
                    f"- Affected asset: `{_cell(finding.affected_asset)}`",
                    f"- Category: {_cell(finding.category)}",
                    f"- Confidence: {_cell(finding.confidence)}",
                    f"- Evidence: {_cell(finding.evidence)}",
                    f"- Recommendation: {_cell(finding.recommendation)}",
                    "",
                    _cell(finding.description),
                    "",
                ]
            )
    else:
        lines.append("No security findings were recorded.\n")
    lines.extend(
        [
            "## Limitations",
            "",
            "Results reflect only the supplied scan data and explicitly requested HTTP inspections. Service banners and configuration observations do not establish exploitability.",
            "",
            "## Conclusion",
            "",
            "This report contains collected reconnaissance observations and any explicitly requested HTTP inspections. "
            "Missing security headers are informational findings and are not, by themselves, proof of a vulnerability.",
            "",
        ]
    )
    return "\n".join(lines)


def _render_host(host: Host) -> list[str]:
    title = _cell(host.address)
    if host.hostnames:
        title += f" ({_cell(', '.join(host.hostnames))})"
    lines = [f"### {title}", "", f"**State:** {_cell(host.state)}", ""]
    if not host.ports:
        return lines + ["No ports were reported.", ""]
    lines += [
        "| Port | Protocol | State | Service | Product | Version | Extra information |",
        "| ---: | --- | --- | --- | --- | --- | --- |",
    ]
    for port in host.ports:
        lines.append(
            "| "
            + " | ".join(
                _cell(value)
                for value in (
                    port.number if port.number is not None else "",
                    port.protocol,
                    port.state,
                    port.service,
                    port.product,
                    port.version,
                    port.extra_info,
                )
            )
            + " |"
        )
    return lines + [""]


def _render_http_result(result: HttpInspectionResult) -> list[str]:
    lines = [f"### {_cell(result.url)}", ""]
    if result.status_code is not None:
        lines.append(f"- Status: **{result.status_code}**")
    if result.content_type:
        lines.append(f"- Content type: {_cell(result.content_type)}")
    if result.content_length is not None:
        lines.append(f"- Declared content length: {_cell(result.content_length)} bytes")
    lines.append(f"- HTTPS inspected: {'yes' if result.https_inspected else 'no'}")
    if result.server:
        lines.append(f"- Server: {_cell(result.server)}")
    if result.response_time_ms is not None:
        lines.append(f"- Response time: {_cell(result.response_time_ms)} ms")
    if result.final_url and result.final_url != result.url:
        lines.append(f"- Final URL: `{_cell(result.final_url)}`")
    if result.response_body_truncated:
        lines.append("- Response body: truncated at the configured inspection limit.")
    if result.error:
        lines.append(f"- Error: {_cell(result.error)}")
    if result.missing_security_headers:
        lines.append(
            "- Missing security headers: "
            + ", ".join(f"`{_cell(header)}`" for header in result.missing_security_headers)
        )
    else:
        lines.append("- Missing security headers: none observed")
    for technology in result.technologies:
        lines.append(
            f"- Technology hint: {_cell(technology.get('name', ''))} "
            f"(confidence: {_cell(technology.get('confidence', 'unknown'))})"
        )
    for metadata_name, metadata in result.page_metadata.items():
        lines.append(f"- Page {metadata_name}: {_cell(metadata)}")
    for cookie in result.cookies:
        lines.append(
            "- Cookie attributes only (value and name omitted): "
            f"Secure={_cell(cookie.get('secure'))}, "
            f"HttpOnly={_cell(cookie.get('httponly'))}, "
            f"SameSite={_cell(cookie.get('samesite') or 'not set')}"
        )
    for redirect in result.redirect_chain:
        lines.append(
            f"- Redirect: {_cell(redirect.get('status'))} "
            f"`{_cell(redirect.get('from', ''))}` → "
            f"`{_cell(redirect.get('to', ''))}`"
        )
    for name, metadata in result.public_metadata.items():
        lines.append(
            f"- {name}: status {_cell(metadata.get('status', 'unknown'))}; "
            f"{_cell(metadata.get('available', 'availability unknown'))}"
        )
        for directive in metadata.get("directives", []):
            lines.append(
                f"  - {_cell(directive.get('directive', ''))}: "
                f"`{_cell(directive.get('value', ''))}`"
            )
        if "location_count" in metadata:
            lines.append(
                f"  - Sitemap locations observed: {_cell(metadata['location_count'])}"
            )
        if metadata.get("error"):
            lines.append(f"  - Inspection error: {_cell(metadata['error'])}")
    lines.append("")
    return lines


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

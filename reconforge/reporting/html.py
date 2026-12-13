"""Self-contained, escaped HTML assessment report with dark/light and print themes."""

from __future__ import annotations

import json
from collections.abc import Mapping
from html import escape

from ..core.models import Evidence, ScanResult
from ..core.observation_details import format_observation_details
from ..core.outcomes import (
    format_duration_ms,
    module_error_text,
    module_status_description,
    operational_errors,
)
from ..theme import (
    BANNER_TITLE,
    REPORT_LABELS,
    SEVERITY_ORDER,
    build_html_theme_css,
    severity_label,
    severity_rank,
)


def _esc(value: object) -> str:
    return escape("" if value is None else str(value), quote=True)


def _table_wrap(inner_html: str) -> str:
    return f'<div class="table-wrap">{inner_html}</div>'


def _section(
    title: str,
    body_html: str,
    *,
    meta: str = "",
    open_by_default: bool = True,
) -> str:
    open_attr = " open" if open_by_default else ""
    meta_html = f'<span class="section-meta">{_esc(meta)}</span>' if meta else ""
    return (
        f'<details class="report-section"{open_attr}>'
        f'<summary class="section-summary"><h2>{_esc(title)}</h2>{meta_html}</summary>'
        f'<div class="section-body">{body_html}</div>'
        "</details>"
    )


def _render_severity_svg(counts: Mapping[str, int]) -> str:
    max_count = max(counts.values(), default=0)
    bar_max_width = 300.0
    row_height = 32
    top_pad = 16
    svg_height = top_pad + len(SEVERITY_ORDER) * row_height + 10
    rows_svg: list[str] = []
    for index, sev in enumerate(SEVERITY_ORDER):
        count = int(counts.get(sev, 0))
        y = top_pad + index * row_height
        label = _esc(severity_label(sev))
        width = round((count / max_count) * bar_max_width, 1) if max_count > 0 else 0.0
        rows_svg.append(
            f'<text x="8" y="{y + 15}" class="svg-label">{label}</text>'
            f'<rect x="136" y="{y + 3}" width="{bar_max_width}" height="16" rx="4" class="svg-track" />'
            f'<rect x="136" y="{y + 3}" width="{width}" height="16" rx="4" style="fill:var(--sev-{_esc(sev)})" />'
            f'<text x="450" y="{y + 15}" class="svg-count">{count}</text>'
        )
    return (
        f'<svg class="sev-chart" viewBox="0 0 500 {svg_height}" role="img" '
        'aria-label="Findings severity breakdown">'
        + "".join(rows_svg)
        + "</svg>"
    )


def generate_html_report(scan: ScanResult) -> str:
    """Render a single self-contained HTML report with inline CSS/JS and zero CDN calls."""
    hosts: list[str] = []
    open_port_count = 0
    for host in scan.hosts:
        open_port_count += sum(1 for port in host.ports if port.state.lower() == "open")
        no_ports = '<tr><td colspan="6">No ports reported</td></tr>'
        ports = [
            f"<tr><td>{port.number if port.number is not None else ''}</td>"
            f"<td>{_esc(port.protocol)}</td><td>{_esc(port.state)}</td>"
            f"<td>{_esc(port.service)}</td><td>{_esc(port.product)}</td>"
            f"<td>{_esc(port.version)}</td></tr>"
            for port in host.ports
        ]
        hosts.append(
            f'<article class="card"><h3>{_esc(host.address)}</h3>'
            f'<p>Host state: {_esc(host.state)}'
            f"{' · ' + _esc(', '.join(host.hostnames)) if host.hostnames else ''}</p>"
            + _table_wrap(
                "<table><thead><tr><th>Port</th><th>Protocol</th><th>State</th>"
                "<th>Service</th><th>Product</th><th>Version</th></tr></thead>"
                f"<tbody>{''.join(ports) or no_ports}</tbody></table>"
            )
            + "</article>"
        )

    sorted_findings = sorted(
        scan.findings,
        key=lambda item: (severity_rank(item.severity.value), item.title),
    )
    findings: list[str] = []
    for finding in sorted_findings:
        sev_key = finding.severity.value
        refs_html = (
            f"<p><strong>References:</strong> {_esc(', '.join(finding.references))}</p>"
            if finding.references
            else ""
        )
        findings.append(
            f'<article class="finding sev-{_esc(sev_key)}" data-severity="{_esc(sev_key)}">'
            f'<div class="finding-head"><h3>{_esc(finding.title)}</h3>'
            f'<span class="badge sev-badge-{_esc(sev_key)}">{_esc(severity_label(sev_key))}</span></div>'
            f"<p>{_esc(finding.description)}</p>"
            f"<p><strong>Asset:</strong> {_esc(finding.affected_asset)}</p>"
            f"<p><strong>Evidence:</strong> {_esc(finding.evidence)}</p>"
            f"{refs_html}"
            f"<p><strong>Recommendation:</strong> {_esc(finding.recommendation)}</p>"
            "</article>"
        )

    counts = {
        severity: sum(finding.severity.value == severity for finding in scan.findings)
        for severity in SEVERITY_ORDER
    }
    total_findings = len(scan.findings)
    rows = "".join(
        f'<tr><th><span class="badge sev-badge-{_esc(severity)}">{_esc(severity_label(severity))}</span></th>'
        f"<td>{count}</td>"
        f"<td>{(round((count / total_findings) * 100, 1) if total_findings else 0.0)}%</td></tr>"
        for severity, count in counts.items()
    )
    severity_section_body = (
        '<div class="severity-layout">'
        + _render_severity_svg(counts)
        + _table_wrap(
            "<table><thead><tr><th>Severity</th><th>Count</th><th>Share</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
        + "</div>"
    )

    web_observations = scan.metadata.get("http_inspections", [])
    if not web_observations and isinstance(scan.metadata.get("http"), dict):
        web_observations = [scan.metadata["http"]]
    web_cards = "".join(_render_web_item(item) for item in web_observations)
    web_tools = scan.metadata.get("web_tools")
    if isinstance(web_tools, dict):
        web_cards += _render_web_tools(web_tools)

    tls = scan.metadata.get("tls")
    tls_card = ""
    if isinstance(tls, dict):
        tls_card = (
            '<article class="card"><h3>TLS inspection</h3><p>Host: '
            + _esc(tls.get("host") or "unknown")
            + " · Version: "
            + _esc(tls.get("tls_version") or "unknown")
            + "</p><p>Certificate verified: "
            + _esc(tls.get("certificate_verified") if tls.get("certificate_verified") is not None else "unknown")
            + " · Certificate expired: "
            + _esc(tls.get("expired") if tls.get("expired") is not None else "unknown")
            + " · Hostname matches: "
            + _esc(tls.get("hostname_matches") if tls.get("hostname_matches") is not None else "unknown")
            + "</p><p>Subject: "
            + _esc(tls.get("certificate_subject") or "unknown")
            + "</p><p>Issuer: "
            + _esc(tls.get("certificate_issuer") or "unknown")
            + "</p><p>Subject alternative names: "
            + _esc(
                ", ".join(
                    f"{item.get('type', '')}: {item.get('value', '')}"
                    for item in tls.get("subject_alt_names", [])
                )
                or "not available"
            )
            + "</p><p>Validity: "
            + _esc(tls.get("not_before") or "unknown")
            + " - "
            + _esc(tls.get("not_after") or "unknown")
            + "</p><p>Certificate chain validated: "
            + _esc(tls.get("chain_validated") if tls.get("chain_validated") is not None else "unknown")
            + " · Certificates observed: "
            + _esc(tls.get("chain_certificate_count") if tls.get("chain_certificate_count") is not None else "unknown")
            + "</p><p>Error: "
            + _esc(tls.get("error") or "none")
            + "</p></article>"
        )

    dns = scan.metadata.get("dns")
    dns_card = ""
    if isinstance(dns, dict):
        dns_card = (
            '<article class="card"><h3>DNS intelligence</h3><p>'
            + _esc(dns.get("hostname") or "")
            + "</p><ul>"
            + "".join(
                "<li><strong>"
                + _esc(item.get("type", ""))
                + "</strong> "
                + _esc(item.get("value", ""))
                + " (TTL: "
                + _esc(item.get("ttl") if item.get("ttl") is not None else "unknown")
                + ")</li>"
                for item in dns.get("records", [])
            )
            + "</ul><p>Query statuses: "
            + _esc(
                ", ".join(
                    f"{kind}={status}" for kind, status in dns.get("query_status", {}).items()
                )
            )
            + "</p><p>Errors: "
            + _esc("; ".join(str(item) for item in dns.get("errors", [])) or "none")
            + "</p></article>"
        )

    classified_errors = operational_errors(scan)
    error_cards = "".join(
        '<article class="finding"><h3>Operational error</h3><p>'
        + _esc(item.get("component") or "inspection")
        + " · "
        + _esc(item.get("target") or item.get("url") or "")
        + "</p><p>"
        + _esc(item.get("error") or "unknown error")
        + "</p></article>"
        for item in classified_errors
    )

    module_cards = "".join(
        '<article class="card"><h3>'
        + _esc(item.module)
        + ' <span class="badge status-badge-'
        + _esc(item.status.replace("_", "-"))
        + '">'
        + _esc(item.status)
        + "</span></h3><p>Status: "
        + _esc(item.status)
        + " — "
        + _esc(module_status_description(item.status))
        + "</p><p>Module duration: "
        + _esc(format_duration_ms(item.summary.get("duration_ms")))
        + " · Observations: "
        + _esc(item.summary.get("observation_count", "not recorded"))
        + "</p>"
        + (
            "<p>Operational error: "
            + _esc(module_error_text(item, classified_errors))
            + "</p>"
            if module_error_text(item, classified_errors)
            else ""
        )
        + "</article>"
        for item in scan.module_results
    )

    state_limitations = "".join(
        "<li>"
        + _esc(item.module)
        + ": "
        + _esc(module_status_description(item.status))
        + (
            " " + _esc(item.error)
            if item.status in {"skipped", "unavailable", "awaiting_approval", "denied"}
            and item.error
            else ""
        )
        + (
            " This is not an execution failure."
            if item.status == "not_applicable"
            else ""
        )
        + "</li>"
        for item in scan.module_results
        if item.status
        in {
            "partial",
            "failed",
            "skipped",
            "unavailable",
            "not_applicable",
            "awaiting_approval",
            "denied",
        }
    )
    coverage_status = {
        "denied": "was explicitly denied",
        "unavailable": "is unavailable",
        "disabled": "is disabled",
    }
    dependency_limitations = "".join(
        "<li>Dependency "
        + _esc(item.get("required_module") or "unknown")
        + " requested by "
        + _esc(item.get("requesting_module") or "unknown")
        + " "
        + _esc(coverage_status[str(item["status"])])
        + ": "
        + _esc(item.get("reason") or "No reason recorded")
        + "</li>"
        for item in scan.metadata.get("dependency_decisions", [])
        if isinstance(item, dict) and item.get("status") in coverage_status
    )

    comparison = scan.metadata.get("network_comparison")
    comparison_card = ""
    if isinstance(comparison, dict):
        if comparison.get("available") is False:
            comparison_summary = (
                "<p>Comparison unavailable: "
                + _esc(comparison.get("reason") or "no comparable assessment")
                + "</p>"
            )
        else:
            comparison_summary = (
                "<ul><li>First observed assets: "
                + str(len(comparison.get("first_observed_assets") or []))
                + "</li><li>Previously observed assets: "
                + str(len(comparison.get("previously_observed_assets") or []))
                + "</li><li>Re-observed after an interval: "
                + str(len(comparison.get("reobserved_assets") or []))
                + "</li><li>Newly observed assets: "
                + str(
                    len(
                        comparison.get("newly_observed_assets")
                        or comparison.get("new_assets")
                        or []
                    )
                )
                + "</li><li>Assets no longer observed: "
                + str(len(comparison.get("no_longer_observed_assets") or []))
                + "</li><li>New services: "
                + str(len(comparison.get("new_open_services") or []))
                + "</li><li>Services no longer observed: "
                + str(len(comparison.get("no_longer_observed_open_services") or []))
                + "</li></ul><p>"
                + _esc(comparison.get("asset_absence_note", ""))
                + "</p><p>"
                + _esc(comparison.get("service_absence_note", ""))
                + "</p>"
            )
        comparison_card = (
            '<article class="card"><h3>Historical network comparison</h3>'
            + comparison_summary
            + "</article>"
        )
    elif any(item.module == "scan" for item in scan.module_results):
        comparison_card = (
            '<article class="card"><h3>Historical network comparison</h3>'
            "<p>Comparison unavailable: no comparable prior network assessment was recorded.</p>"
            "</article>"
        )

    evidence_by_id = {item.id: item for item in scan.evidence}
    evidence_cards = "".join(
        _render_observation(observation, evidence_by_id)
        for observation in scan.observations[:1000]
    )
    if len(scan.observations) > 1000:
        evidence_cards += (
            "<p>"
            + str(len(scan.observations) - 1000)
            + " additional observations omitted from this report view.</p>"
        )

    graph_nodes = [
        {"id": asset.id, "label": asset.address, "type": asset.asset_type}
        for asset in scan.assets
    ]
    graph_relationships = [
        {
            "id": relationship.id,
            "source": relationship.source_asset_id,
            "target": relationship.target_asset_id,
            "type": relationship.relationship_type,
            "confidence": relationship.confidence,
        }
        for relationship in scan.relationships
    ]
    graph_card = (
        '<article class="card"><h3>Asset relationship graph</h3>'
        '<p class="no-print"><label>Search <input id="graph-search" type="search" placeholder="asset or relationship"></label> '
        '<label>Node type <select id="node-filter"><option value="">all</option>'
        + "".join(
            f'<option value="{_esc(node_type)}">{_esc(node_type)}</option>'
            for node_type in sorted({node["type"] for node in graph_nodes})
        )
        + "</select></label></p>"
        '<div id="graph-empty" class="muted">No graph data was recorded.</div>'
        '<ul id="graph-list"></ul>'
        '<script id="graph-data" type="application/json">'
        + json.dumps(
            {"nodes": graph_nodes, "relationships": graph_relationships},
            sort_keys=True,
        )
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        + "</script></article>"
    )

    vuln_tools = scan.metadata.get("vuln_tools")
    vuln_tools_cards = (
        _render_vuln_tools(vuln_tools) if isinstance(vuln_tools, dict) else ""
    )

    findings_filter_bar = (
        '<div class="filter-bar no-print" role="group" aria-label="Filter findings by severity">'
        '<button type="button" class="chip active" data-sev-filter="all">All ('
        + str(total_findings)
        + ")</button>"
        + "".join(
            f'<button type="button" class="chip" data-sev-filter="{_esc(sev)}">'
            f"{_esc(severity_label(sev))} ({counts[sev]})</button>"
            for sev in SEVERITY_ORDER
            if counts[sev] > 0
        )
        + "</div>"
        if findings
        else ""
    )
    findings_body = (
        findings_filter_bar
        + ("".join(findings) or "<p>No findings were recorded.</p>")
        + vuln_tools_cards
    )

    limitations_body = (
        "<p>Results reflect only collected observations. Missing assets may simply "
        "have been unavailable during a later assessment; service and configuration "
        "observations do not establish exploitability.</p>"
        + (
            "<ul>" + state_limitations + dependency_limitations + "</ul>"
            if state_limitations or dependency_limitations
            else "<p>No additional module coverage limitations were recorded.</p>"
        )
    )

    status_slug = _esc(scan.status.replace("_", "-"))
    duration_display = format_duration_ms(scan.metadata.get("duration_ms"))
    summary_cards = (
        '<section class="summary-grid" aria-label="Assessment summary cards">'
        f'<article class="card kpi-card"><span class="kpi-label">Assessment</span>'
        f'<strong class="kpi-value">{_esc(scan.scan_id)}</strong></article>'
        f'<article class="card kpi-card"><span class="kpi-label">Type / status</span>'
        f'<strong class="kpi-value">{_esc(scan.scan_type)} / '
        f'<span class="badge status-badge-{status_slug}">{_esc(scan.status)}</span></strong></article>'
        f'<article class="card kpi-card"><span class="kpi-label">Scope</span>'
        f'<strong class="kpi-value">{_esc(", ".join(scan.targets) or "Not recorded")}</strong></article>'
        f'<article class="card kpi-card"><span class="kpi-label">Assets / open ports</span>'
        f'<strong class="kpi-value">{len(scan.assets)} / {open_port_count}</strong></article>'
        f'<article class="card kpi-card"><span class="kpi-label">Findings / errors</span>'
        f'<strong class="kpi-value">{total_findings} / {len(classified_errors)}</strong></article>'
        f'<article class="card kpi-card"><span class="kpi-label">Observations / duration</span>'
        f'<strong class="kpi-value">{len(scan.observations)} / {_esc(duration_display)}</strong></article>'
        "</section>"
    )

    sections_html = "".join(
        [
            _section(
                REPORT_LABELS["executive_summary"],
                f"<p>Observed {len(scan.assets)} asset(s), {len(scan.findings)} finding(s), "
                f"and {len(classified_errors)} operational error(s). Findings describe collected "
                "evidence and are not proof of exploitability.</p>",
                meta=f"{total_findings} findings",
            ),
            _section(
                REPORT_LABELS["severity_breakdown"],
                severity_section_body,
                meta=f"{total_findings} total",
            ),
            _section(
                REPORT_LABELS["module_execution"],
                module_cards or "<p>No module execution status was recorded.</p>",
                meta=f"{len(scan.module_results)} modules",
            ),
            _section(
                REPORT_LABELS["discovered_assets"],
                "".join(hosts) or "<p>No hosts were recorded.</p>",
                meta=f"{len(scan.hosts)} hosts",
            ),
            _section(
                REPORT_LABELS["web_observations"],
                (web_cards or "<p>No web observations were recorded.</p>") + dns_card,
                meta=f"{len(web_observations)} endpoints",
            ),
            _section(
                REPORT_LABELS["tls_observations"],
                tls_card or "<p>No TLS inspection was recorded.</p>",
            ),
            _section(
                REPORT_LABELS["historical_comparison"],
                comparison_card or "<p>No prior comparable assessment was available.</p>",
                open_by_default=bool(comparison_card),
            ),
            _section(
                REPORT_LABELS["asset_graph"],
                graph_card,
                meta=f"{len(graph_nodes)} nodes",
                open_by_default=bool(graph_nodes or graph_relationships),
            ),
            _section(
                REPORT_LABELS["normalized_observations"],
                evidence_cards or "<p>No normalized observations were recorded.</p>",
                meta=f"{len(scan.observations)} records",
                open_by_default=bool(scan.observations),
            ),
            _section(
                REPORT_LABELS["security_findings"],
                findings_body,
                meta=f"{total_findings} findings",
            ),
            _section(
                REPORT_LABELS["operational_errors"],
                error_cards or "<p>No operational errors were recorded.</p>",
                meta=f"{len(classified_errors)} errors",
                open_by_default=bool(classified_errors),
            ),
            _section(
                REPORT_LABELS["limitations"],
                limitations_body,
            ),
        ]
    )

    inline_css = (
        build_html_theme_css()
        + "*{box-sizing:border-box}"
        "body{margin:0;background:var(--bg);color:var(--text);font:15px/1.6 system-ui,-apple-system,Segoe UI,sans-serif}"
        "main{max-width:1160px;margin:auto;padding:1.75rem 1.25rem 3rem}"
        ".report-header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:1rem;margin-bottom:1rem;padding-bottom:.75rem;border-bottom:1px solid var(--border)}"
        "h1,h2,h3{color:var(--accent);margin-top:0}"
        "h1{margin-bottom:.2rem;letter-spacing:.03em;font-size:1.55rem}"
        "h2{margin:0;font-size:1.1rem;display:inline}"
        ".muted{color:var(--muted)}"
        ".toolbar{display:flex;flex-wrap:wrap;gap:.5rem}"
        "button,.chip{background:var(--surface-alt);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:.4rem .75rem;font:inherit;font-size:.85rem;cursor:pointer}"
        "button:hover,.chip:hover{border-color:var(--accent)}"
        ".chip.active{background:var(--accent-soft);border-color:var(--accent);color:var(--accent);font-weight:600}"
        ".filter-bar{display:flex;flex-wrap:wrap;gap:.45rem;margin-bottom:.85rem}"
        ".summary-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:.85rem;margin:1rem 0}"
        ".card,.finding{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:1rem;margin:.85rem 0;overflow-wrap:anywhere}"
        ".kpi-card{margin:0;display:flex;flex-direction:column;gap:.3rem}"
        ".kpi-label{font-size:.78rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}"
        ".kpi-value{font-size:1rem;word-break:break-word}"
        ".report-section{background:var(--surface);border:1px solid var(--border);border-radius:12px;margin:1rem 0;padding:.25rem 1rem .75rem}"
        ".section-summary{display:flex;justify-content:space-between;align-items:center;cursor:pointer;list-style:none;padding:.7rem 0;user-select:none}"
        ".section-summary::-webkit-details-marker{display:none}"
        ".section-summary::before{content:'▸';color:var(--muted);margin-right:.5rem;transition:transform .15s ease}"
        ".report-section[open]>.section-summary::before{content:'▾'}"
        ".section-summary h2{flex:1}"
        ".section-meta{font-size:.82rem;color:var(--muted)}"
        ".section-body{padding-top:.25rem}"
        ".table-wrap{overflow:auto;max-height:460px;border:1px solid var(--border);border-radius:8px;margin-top:.75rem}"
        "table{border-collapse:collapse;width:100%;margin:0}"
        "th,td{border-bottom:1px solid var(--border);padding:.55rem .65rem;text-align:left;vertical-align:top}"
        "thead th{position:sticky;top:0;z-index:2;background:var(--surface-header);border-bottom:2px solid var(--border);font-weight:600}"
        "tbody tr:hover{background:var(--row-hover)}"
        ".severity-layout{display:grid;grid-template-columns:minmax(260px,1.2fr) minmax(240px,1fr);gap:1rem;align-items:center}"
        ".sev-chart{width:100%;height:auto;background:var(--surface-alt);border:1px solid var(--border);border-radius:8px;padding:.5rem}"
        ".svg-label{fill:var(--text);font-size:12px;font-weight:600}"
        ".svg-count{fill:var(--muted);font-size:12px;font-weight:600}"
        ".svg-track{fill:var(--border);opacity:.45}"
        ".badge{display:inline-block;padding:.15rem .5rem;border-radius:6px;font-size:.78rem;font-weight:700;letter-spacing:.02em;border:1px solid currentColor}"
        ".finding-head{display:flex;justify-content:space-between;align-items:flex-start;gap:.75rem}"
        ".sev-critical{border-left:4px solid var(--sev-critical)}"
        ".sev-high{border-left:4px solid var(--sev-high)}"
        ".sev-medium{border-left:4px solid var(--sev-medium)}"
        ".sev-low{border-left:4px solid var(--sev-low)}"
        ".sev-informational{border-left:4px solid var(--sev-informational)}"
        ".sev-badge-critical{color:var(--sev-critical);background:var(--sev-critical-bg)}"
        ".sev-badge-high{color:var(--sev-high);background:var(--sev-high-bg)}"
        ".sev-badge-medium{color:var(--sev-medium);background:var(--sev-medium-bg)}"
        ".sev-badge-low{color:var(--sev-low);background:var(--sev-low-bg)}"
        ".sev-badge-informational{color:var(--sev-informational);background:var(--sev-informational-bg)}"
        ".status-badge-completed{color:var(--status-completed)}"
        ".status-badge-partial{color:var(--status-partial)}"
        ".status-badge-skipped,.status-badge-not-applicable,.status-badge-unavailable,.status-badge-denied{color:var(--status-skipped)}"
        ".status-badge-no-data{color:var(--status-no-data)}"
        ".status-badge-failed{color:var(--status-failed)}"
        "@media(max-width:720px){main{padding:1rem}.severity-layout{grid-template-columns:1fr}table{font-size:.85rem}}"
        "@media print{"
        ":root{color-scheme:light;--bg:#ffffff;--surface:#ffffff;--surface-alt:#f8fafc;--surface-header:#e2e8f0;--text:#0f172a;--muted:#475569;--border:#cbd5e1;--accent:#4c1d95}"
        "body{background:#fff;color:#000;font-size:11pt}"
        "main{max-width:none;padding:0}"
        ".no-print{display:none!important}"
        ".report-section{break-inside:auto;border-color:#cbd5e1}"
        ".card,.finding,tr,svg{break-inside:avoid}"
        ".table-wrap{max-height:none;overflow:visible;border:none}"
        "thead{display:table-header-group}"
        "}"
    )

    inline_js = """(function(){
  const root=document.documentElement;
  const themeBtn=document.getElementById('btn-theme-toggle');
  if(themeBtn){
    themeBtn.addEventListener('click',function(){
      const current=root.getAttribute('data-theme')||(window.matchMedia('(prefers-color-scheme: light)').matches?'light':'dark');
      root.setAttribute('data-theme',current==='light'?'dark':'light');
    });
  }
  const expandBtn=document.getElementById('btn-expand-all');
  const collapseBtn=document.getElementById('btn-collapse-all');
  const sections=function(){return Array.from(document.querySelectorAll('details.report-section'));};
  if(expandBtn){expandBtn.addEventListener('click',function(){sections().forEach(function(d){d.open=true;});});}
  if(collapseBtn){collapseBtn.addEventListener('click',function(){sections().forEach(function(d){d.open=false;});});}
  const filterBtns=Array.from(document.querySelectorAll('[data-sev-filter]'));
  const findingCards=Array.from(document.querySelectorAll('.finding[data-severity]'));
  filterBtns.forEach(function(btn){
    btn.addEventListener('click',function(){
      const target=btn.getAttribute('data-sev-filter');
      filterBtns.forEach(function(b){b.classList.toggle('active',b===btn);});
      findingCards.forEach(function(card){
        card.hidden=(target!=='all'&&card.getAttribute('data-severity')!==target);
      });
    });
  });
  const dataEl=document.getElementById('graph-data');
  if(dataEl){
    const data=JSON.parse(dataEl.textContent);
    const search=document.getElementById('graph-search');
    const filter=document.getElementById('node-filter');
    const list=document.getElementById('graph-list');
    const empty=document.getElementById('graph-empty');
    function draw(){
      const query=((search&&search.value)||'').toLowerCase();
      const type=(filter&&filter.value)||'';
      const nodes=data.nodes.filter(function(n){return (!type||n.type===type)&&(!query||(n.id+' '+n.label+' '+n.type).toLowerCase().includes(query));});
      const ids=new Set(nodes.map(function(n){return n.id;}));
      const rels=data.relationships.filter(function(r){return ids.has(r.source)&&ids.has(r.target)&&(!query||(r.source+' '+r.target+' '+r.type).toLowerCase().includes(query));});
      list.innerHTML='';
      nodes.forEach(function(n){const li=document.createElement('li');li.textContent=n.type+': '+n.label+' ('+n.id+')';list.appendChild(li);});
      rels.forEach(function(r){const li=document.createElement('li');li.textContent=r.source+' --'+r.type+'('+r.confidence+')--> '+r.target;list.appendChild(li);});
      empty.style.display=(nodes.length||rels.length)?'none':'block';
    }
    if(search){search.addEventListener('input',draw);}
    if(filter){filter.addEventListener('change',draw);}
    draw();
  }
})();"""

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ReconForge Assessment {_esc(scan.scan_id)}</title>
<style>{inline_css}</style></head><body><main>
<header class="report-header">
  <div>
    <h1>{_esc(BANNER_TITLE)}</h1>
    <p class="muted">{_esc(REPORT_LABELS["report_subtitle"])} · Started: {_esc(scan.start_time or "not recorded")} · Completed: {_esc(scan.end_time or "not recorded")}</p>
  </div>
  <div class="toolbar no-print">
    <button type="button" id="btn-expand-all">Expand all</button>
    <button type="button" id="btn-collapse-all">Collapse all</button>
    <button type="button" id="btn-theme-toggle">Toggle theme</button>
  </div>
</header>
{summary_cards}
{sections_html}
<footer class="muted"><p>Generated by ReconForge Scope 3.1.0. Validate all observations before remediation decisions.</p></footer>
</main><script>{inline_js}</script></body></html>
"""


def _render_web_item(item: dict) -> str:
    cookies = "".join(
        "<li>Cookie name: "
        + _esc(cookie.get("name") or "not recorded")
        + "; cookie value omitted; Secure="
        + _esc(cookie.get("secure"))
        + ", HttpOnly="
        + _esc(cookie.get("httponly"))
        + ", SameSite="
        + _esc(cookie.get("samesite") or "not set")
        + "</li>"
        for cookie in item.get("cookies", [])
    )
    redirects = "".join(
        "<li>"
        + _esc(redirect.get("status"))
        + " "
        + _esc(redirect.get("from", ""))
        + " -> "
        + _esc(redirect.get("to", ""))
        + "</li>"
        for redirect in item.get("redirect_chain", [])
    )
    metadata = "".join(
        "<li>"
        + _esc(name)
        + ": "
        + _esc(value.get("available", value.get("status", "unknown")))
        + (" — " + _esc(value.get("error")) if value.get("error") else "")
        + "</li>"
        for name, value in item.get("public_metadata", {}).items()
    )
    page_metadata = "".join(
        "<li>" + _esc(key) + ": " + _esc(value) + "</li>"
        for key, value in item.get("page_metadata", {}).items()
    )
    technologies = "".join(
        "<li>"
        + _esc(value.get("name", ""))
        + " (confidence: "
        + _esc(value.get("confidence", "unknown"))
        + ")</li>"
        for value in item.get("technologies", [])
    )
    return (
        '<article class="card"><h3>'
        + _esc(item.get("url") or "")
        + "</h3><p>Status: "
        + _esc(item.get("status_code") or "unknown")
        + " · Content type: "
        + _esc(item.get("content_type") or "unknown")
        + " · Declared bytes: "
        + _esc(item.get("content_length") if item.get("content_length") is not None else "unknown")
        + " · HTTPS inspected: "
        + _esc(item.get("https_inspected", False))
        + "</p><p>Server: "
        + _esc(item.get("server") or "not disclosed")
        + "</p><p>Final URL: "
        + _esc(item.get("final_url") or "")
        + "</p><ul>"
        + technologies
        + page_metadata
        + cookies
        + redirects
        + metadata
        + "</ul></article>"
    )


def _render_web_tools(web_tools: Mapping[str, object]) -> str:
    cards: list[str] = []
    tools_meta = web_tools.get("tools")
    tools_info = tools_meta if isinstance(tools_meta, Mapping) else {}

    httpx_rows = web_tools.get("httpx")
    if isinstance(httpx_rows, list) and (httpx_rows or "httpx" in tools_info):
        if httpx_rows:
            body = "".join(
                "<tr><td>"
                + _esc(item.get("url") or "")
                + "</td><td>"
                + _esc(item.get("status_code") or "-")
                + "</td><td>"
                + _esc(item.get("title") or "-")
                + "</td><td>"
                + _esc(item.get("server") or "-")
                + "</td><td>"
                + _esc(", ".join(map(str, item.get("technologies") or ())) or "-")
                + "</td></tr>"
                for item in httpx_rows
                if isinstance(item, Mapping)
            )
            content = _table_wrap(
                "<table><thead><tr><th>URL</th><th>Status</th><th>Title</th>"
                "<th>Server</th><th>Technologies</th></tr></thead><tbody>"
                + body
                + "</tbody></table>"
            )
        else:
            info = tools_info.get("httpx") if isinstance(tools_info.get("httpx"), Mapping) else {}
            content = "<p>Status: " + _esc(info.get("status") or "no_data") + "</p>"
        cards.append('<article class="card"><h3>Web fingerprinting (httpx)</h3>' + content + "</article>")

    katana_rows = web_tools.get("katana")
    if isinstance(katana_rows, list) and (katana_rows or "katana" in tools_info):
        if katana_rows:
            body = "".join(
                "<tr><td>"
                + _esc(item.get("method") or "GET")
                + "</td><td>"
                + _esc(item.get("url") or "")
                + "</td><td>"
                + _esc(item.get("status_code") or "-")
                + "</td><td>"
                + _esc(item.get("source_url") or "-")
                + "</td></tr>"
                for item in katana_rows
                if isinstance(item, Mapping)
            )
            content = _table_wrap(
                "<table><thead><tr><th>Method</th><th>URL</th><th>Status</th>"
                "<th>Source URL</th></tr></thead><tbody>"
                + body
                + "</tbody></table>"
            )
        else:
            info = tools_info.get("katana") if isinstance(tools_info.get("katana"), Mapping) else {}
            content = "<p>Status: " + _esc(info.get("status") or "no_data") + "</p>"
        cards.append('<article class="card"><h3>Web crawling (katana)</h3>' + content + "</article>")

    ffuf_rows = web_tools.get("ffuf")
    if isinstance(ffuf_rows, list) and (ffuf_rows or "ffuf" in tools_info):
        if ffuf_rows:
            body = "".join(
                "<tr><td>"
                + _esc(item.get("url") or "")
                + "</td><td>"
                + _esc(item.get("input") or "-")
                + "</td><td>"
                + _esc(item.get("status_code") or "-")
                + "</td><td>"
                + _esc(item.get("length") if item.get("length") is not None else "-")
                + "</td><td>"
                + _esc(item.get("redirect_location") or "-")
                + "</td></tr>"
                for item in ffuf_rows
                if isinstance(item, Mapping)
            )
            content = _table_wrap(
                "<table><thead><tr><th>URL</th><th>Input</th><th>Status</th>"
                "<th>Length</th><th>Redirect</th></tr></thead><tbody>"
                + body
                + "</tbody></table>"
            )
        else:
            info = tools_info.get("ffuf") if isinstance(tools_info.get("ffuf"), Mapping) else {}
            content = "<p>Status: " + _esc(info.get("status") or "no_data") + "</p>"
        cards.append('<article class="card"><h3>Content discovery (ffuf)</h3>' + content + "</article>")

    out_of_scope = web_tools.get("out_of_scope_urls")
    if isinstance(out_of_scope, list) and out_of_scope:
        cards.append(
            '<article class="card"><h3>Excluded out-of-scope URLs</h3><ul>'
            + "".join("<li>" + _esc(url) + "</li>" for url in out_of_scope)
            + "</ul></article>"
        )
    return "".join(cards)


def _render_vuln_tools(vuln_tools: Mapping[str, object]) -> str:
    cards: list[str] = []
    tools_meta = vuln_tools.get("tools")
    tools_info = tools_meta if isinstance(tools_meta, Mapping) else {}

    nuclei_rows = vuln_tools.get("nuclei")
    if isinstance(nuclei_rows, list) and (nuclei_rows or "nuclei" in tools_info):
        if nuclei_rows:
            body = "".join(
                "<tr><td>"
                + _esc(str(item.get("severity") or "informational").upper())
                + "</td><td>"
                + _esc(item.get("template_id") or "-")
                + "</td><td>"
                + _esc(item.get("matched_url") or "-")
                + "</td><td>"
                + _esc(", ".join(map(str, item.get("references") or ())) or "-")
                + "</td></tr>"
                for item in nuclei_rows
                if isinstance(item, Mapping)
            )
            content = _table_wrap(
                "<table><thead><tr><th>Severity</th><th>Template ID</th>"
                "<th>Matched URL</th><th>References</th></tr></thead><tbody>"
                + body
                + "</tbody></table>"
            )
        else:
            info = tools_info.get("nuclei") if isinstance(tools_info.get("nuclei"), Mapping) else {}
            content = "<p>Status: " + _esc(info.get("status") or "no_data") + "</p>"
        cards.append('<article class="card"><h3>Nuclei checks (nuclei)</h3>' + content + "</article>")

    ss_rows = vuln_tools.get("searchsploit")
    if isinstance(ss_rows, list) and (ss_rows or "searchsploit" in tools_info):
        note_html = (
            '<p class="muted">Note: Local Exploit-DB lookup only; '
            "a version match is not proof of exploitability.</p>"
        )
        if ss_rows:
            body = "".join(
                "<tr><td>"
                + _esc(item.get("edb_id") or "-")
                + "</td><td>"
                + _esc(item.get("title") or "-")
                + "</td><td>"
                + _esc(
                    " ".join(
                        part
                        for part in (str(item.get("product") or ""), str(item.get("version") or ""))
                        if part
                    )
                    or "-"
                )
                + "</td><td>"
                + _esc(item.get("affected_asset") or "-")
                + "</td><td>"
                + _esc(", ".join(map(str, item.get("references") or ())) or "-")
                + "</td></tr>"
                for item in ss_rows
                if isinstance(item, Mapping)
            )
            content = note_html + _table_wrap(
                "<table><thead><tr><th>EDB-ID</th><th>Title</th><th>Product / Version</th>"
                "<th>Asset</th><th>References</th></tr></thead><tbody>"
                + body
                + "</tbody></table>"
            )
        else:
            info = tools_info.get("searchsploit") if isinstance(tools_info.get("searchsploit"), Mapping) else {}
            content = note_html + "<p>Status: " + _esc(info.get("status") or "no_data") + "</p>"
        cards.append(
            '<article class="card"><h3>Potentially relevant exploits (searchsploit)</h3>'
            + content
            + "</article>"
        )

    nv_rows = vuln_tools.get("nmap_vuln")
    if isinstance(nv_rows, list) and (nv_rows or "nmap_vuln" in tools_info):
        if nv_rows:
            body = "".join(
                "<tr><td>"
                + _esc(item.get("address") or "-")
                + "</td><td>"
                + _esc(
                    f"{item.get('port')}/{item.get('protocol')}"
                    if item.get("port") is not None
                    else "host"
                )
                + "</td><td>"
                + _esc(item.get("script_id") or "-")
                + "</td><td>"
                + _esc(item.get("state") or "-")
                + "</td><td>"
                + _esc(str(item.get("output") or "-")[:160])
                + "</td></tr>"
                for item in nv_rows
                if isinstance(item, Mapping)
            )
            content = _table_wrap(
                "<table><thead><tr><th>Host</th><th>Port</th><th>Script ID</th>"
                "<th>State</th><th>Output</th></tr></thead><tbody>"
                + body
                + "</tbody></table>"
            )
        else:
            info = tools_info.get("nmap_vuln") if isinstance(tools_info.get("nmap_vuln"), Mapping) else {}
            content = "<p>Status: " + _esc(info.get("status") or "no_data") + "</p>"
        cards.append(
            '<article class="card"><h3>Nmap NSE vulnerability checks (nmap --script vuln)</h3>'
            + content
            + "</article>"
        )

    out_of_scope = vuln_tools.get("out_of_scope_targets")
    if isinstance(out_of_scope, list) and out_of_scope:
        cards.append(
            '<article class="card"><h3>Excluded out-of-scope vulnerability targets</h3><ul>'
            + "".join("<li>" + _esc(item) + "</li>" for item in out_of_scope)
            + "</ul></article>"
        )
    return "".join(cards)


def _render_observation(
    observation,
    evidence_by_id: Mapping[str, Evidence],
) -> str:
    evidence_details = "; ".join(
        f"{item} ({evidence_by_id[item].source}, {evidence_by_id[item].collected_at})"
        for item in observation.evidence_ids
        if item in evidence_by_id
    ) or "none recorded"
    return (
        '<article class="card"><h3>'
        + _esc(observation.kind)
        + "</h3><p>Asset: "
        + _esc(observation.asset_id)
        + " · Source: "
        + _esc(observation.source)
        + " · Evidence: "
        + _esc(evidence_details)
        + " · Confidence: "
        + _esc(observation.confidence)
        + " · Observed: "
        + _esc(observation.observed_at)
        + "</p><p>"
        + _esc(format_observation_details(observation))
        + "</p></article>"
    )

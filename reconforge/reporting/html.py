"""Self-contained, escaped HTML assessment report."""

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


def generate_html_report(scan: ScanResult) -> str:
    """Render a responsive dark-theme report without remote dependencies."""
    hosts = []
    for host in scan.hosts:
        no_ports = '<tr><td colspan="6">No ports reported</td></tr>'
        ports = [
            f"<tr><td>{port.number if port.number is not None else ''}</td>"
            f"<td>{escape(port.protocol)}</td><td>{escape(port.state)}</td>"
            f"<td>{escape(port.service)}</td><td>{escape(port.product)}</td>"
            f"<td>{escape(port.version)}</td></tr>"
            for port in host.ports
        ]
        hosts.append(
            f"<article class=\"card\"><h3>{escape(host.address)}</h3>"
            f"<p>Host state: {escape(host.state)}"
            f"{' · ' + escape(', '.join(host.hostnames)) if host.hostnames else ''}</p>"
            "<table><thead><tr><th>Port</th><th>Protocol</th><th>State</th>"
            "<th>Service</th><th>Product</th><th>Version</th></tr></thead>"
            f"<tbody>{''.join(ports) or no_ports}</tbody></table></article>"
        )
    findings = []
    for finding in scan.findings:
        findings.append(
            f"<article class=\"finding {escape(finding.severity.value)}\">"
            f"<h3>{escape(finding.title)} <span>{escape(finding.severity.value.upper())}</span></h3>"
            f"<p>{escape(finding.description)}</p><p><strong>Asset:</strong> "
            f"{escape(finding.affected_asset)}</p><p><strong>Evidence:</strong> "
            f"{escape(finding.evidence)}</p><p><strong>Recommendation:</strong> "
            f"{escape(finding.recommendation)}</p></article>"
        )
    counts = {
        severity: sum(finding.severity.value == severity for finding in scan.findings)
        for severity in ("critical", "high", "medium", "low", "informational")
    }
    rows = "".join(
        f"<tr><th>{severity.title()}</th><td>{count}</td></tr>"
        for severity, count in counts.items()
    )
    web_observations = scan.metadata.get("http_inspections", [])
    if not web_observations and isinstance(scan.metadata.get("http"), dict):
        web_observations = [scan.metadata["http"]]
    web_cards = "".join(_render_web_item(item) for item in web_observations)
    tls = scan.metadata.get("tls")
    tls_card = ""
    if isinstance(tls, dict):
        tls_card = (
            "<article class=\"card\"><h3>TLS inspection</h3><p>Host: "
            + escape(str(tls.get("host") or "unknown"))
            + " · Version: " + escape(str(tls.get("tls_version") or "unknown"))
            + "</p><p>Certificate verified: "
            + escape(str(tls.get("certificate_verified") if tls.get("certificate_verified") is not None else "unknown"))
            + " · Certificate expired: "
            + escape(str(tls.get("expired") if tls.get("expired") is not None else "unknown"))
            + " · Hostname matches: "
            + escape(str(tls.get("hostname_matches") if tls.get("hostname_matches") is not None else "unknown"))
            + "</p><p>Subject: " + escape(str(tls.get("certificate_subject") or "unknown"))
            + "</p><p>Issuer: " + escape(str(tls.get("certificate_issuer") or "unknown"))
            + "</p><p>Subject alternative names: "
            + escape(", ".join(
                f"{item.get('type', '')}: {item.get('value', '')}"
                for item in tls.get("subject_alt_names", [])
            ) or "not available")
            + "</p><p>Validity: " + escape(str(tls.get("not_before") or "unknown"))
            + " – " + escape(str(tls.get("not_after") or "unknown"))
            + "</p><p>Certificate chain validated: "
            + escape(str(tls.get("chain_validated") if tls.get("chain_validated") is not None else "unknown"))
            + " · Certificates observed: "
            + escape(str(tls.get("chain_certificate_count") if tls.get("chain_certificate_count") is not None else "unknown"))
            + "</p><p>Error: " + escape(str(tls.get("error") or "none")) + "</p></article>"
        )
    dns = scan.metadata.get("dns")
    dns_card = ""
    if isinstance(dns, dict):
        dns_card = (
            "<article class=\"card\"><h3>DNS intelligence</h3><p>"
            + escape(str(dns.get("hostname") or "")) + "</p><ul>"
            + "".join(
                "<li><strong>" + escape(str(item.get("type", "")))
                + "</strong> " + escape(str(item.get("value", "")))
                + " (TTL: " + escape(str(item.get("ttl") if item.get("ttl") is not None else "unknown"))
                + ")</li>"
                for item in dns.get("records", [])
            )
            + "</ul><p>Query statuses: "
            + escape(", ".join(
                f"{kind}={status}" for kind, status in dns.get("query_status", {}).items()
            ))
            + "</p><p>Errors: "
            + escape("; ".join(str(item) for item in dns.get("errors", [])) or "none")
            + "</p></article>"
        )
    classified_errors = operational_errors(scan)
    error_cards = "".join(
        "<article class=\"finding\"><h3>Operational error</h3><p>"
        + escape(str(item.get("component") or "inspection"))
        + " · " + escape(str(item.get("target") or item.get("url") or ""))
        + "</p><p>" + escape(str(item.get("error") or "unknown error"))
        + "</p></article>"
        for item in classified_errors
    )
    module_cards = "".join(
        "<article class=\"card\"><h3>" + escape(item.module)
        + "</h3><p>Status: " + escape(item.status) + " — "
        + escape(module_status_description(item.status)) + "</p>"
        + "<p>Module duration: " + escape(format_duration_ms(item.summary.get("duration_ms")))
        + " · Observations: " + escape(str(item.summary.get("observation_count", "not recorded")))
        + "</p>"
        + (
            "<p>Operational error: "
            + escape(module_error_text(item, classified_errors))
            + "</p>"
            if module_error_text(item, classified_errors)
            else ""
        )
        + "</article>"
        for item in scan.module_results
    )
    state_limitations = "".join(
        "<li>" + escape(item.module) + ": "
        + escape(module_status_description(item.status))
        + (
            " " + escape(item.error)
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
        if item.status in {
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
        + escape(str(item.get("required_module") or "unknown"))
        + " requested by "
        + escape(str(item.get("requesting_module") or "unknown"))
        + " "
        + escape(coverage_status[str(item["status"])])
        + ": "
        + escape(str(item.get("reason") or "No reason recorded"))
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
                + escape(str(comparison.get("reason") or "no comparable assessment"))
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
                + escape(str(comparison.get("asset_absence_note", "")))
                + "</p><p>"
                + escape(str(comparison.get("service_absence_note", "")))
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
            "<p>" + str(len(scan.observations) - 1000)
            + " additional observations omitted from this report view.</p>"
        )
    graph_nodes = [
        {
            "id": asset.id,
            "label": asset.address,
            "type": asset.asset_type,
        }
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
        '<p><label>Search <input id="graph-search" type="search" placeholder="asset or relationship"></label> '
        '<label>Node type <select id="node-filter"><option value="">all</option>'
        + "".join(
            f'<option value="{escape(node_type)}">{escape(node_type)}</option>'
            for node_type in sorted({node["type"] for node in graph_nodes})
        )
        + '</select></label></p>'
        '<div id="graph-empty" class="muted">No graph data was recorded.</div>'
        '<ul id="graph-list"></ul>'
        '<script id="graph-data" type="application/json">'
        + json.dumps(
            {"nodes": graph_nodes, "relationships": graph_relationships},
            sort_keys=True,
        ).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
        + "</script>"
        """<script>
(function(){
  const data=JSON.parse(document.getElementById('graph-data').textContent);
  const search=document.getElementById('graph-search');
  const filter=document.getElementById('node-filter');
  const list=document.getElementById('graph-list');
  const empty=document.getElementById('graph-empty');
  function draw(){
    const query=(search.value||'').toLowerCase();
    const type=filter.value;
    const nodes=data.nodes.filter(n=>(!type||n.type===type)&&(!query||(n.id+' '+n.label+' '+n.type).toLowerCase().includes(query)));
    const ids=new Set(nodes.map(n=>n.id));
    const rels=data.relationships.filter(r=>ids.has(r.source)&&ids.has(r.target)&&(!query||(r.source+' '+r.target+' '+r.type).toLowerCase().includes(query)));
    list.innerHTML='';
    nodes.forEach(n=>{const li=document.createElement('li');li.textContent=n.type+': '+n.label+' ('+n.id+')';list.appendChild(li)});
    rels.forEach(r=>{const li=document.createElement('li');li.textContent=r.source+' --'+r.type+'('+r.confidence+')--> '+r.target;list.appendChild(li)});
    empty.style.display=(nodes.length||rels.length)?'none':'block';
  }
  search.addEventListener('input',draw);filter.addEventListener('change',draw);draw();
})();
</script></article>"""
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ReconForge Assessment {escape(scan.scan_id)}</title>
<style>
:root{{color-scheme:dark;--bg:#111018;--panel:#1b1825;--text:#eeeaf5;--muted:#b7afc8;--accent:#a779ff;--border:#383044}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:16px/1.55 system-ui,sans-serif}}
main{{max-width:1120px;margin:auto;padding:2rem}}h1,h2{{color:var(--accent)}}h1{{margin-bottom:.2rem}}h2{{margin-top:2rem}}
.muted{{color:var(--muted)}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:1rem}}
.card,.finding{{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:1rem;margin:1rem 0;overflow-wrap:anywhere}}
table{{border-collapse:collapse;width:100%;margin-top:.75rem}}th,td{{border-bottom:1px solid var(--border);padding:.55rem;text-align:left}}
.finding span{{float:right;color:var(--accent)}}.high span,.critical span{{color:#ff8585}}.medium span{{color:#ffd27d}}
@media(max-width:600px){{main{{padding:1rem}}table{{font-size:.85rem}}}}
</style></head><body><main>
<h1>RECONFORGE SCOPE</h1><p class="muted">Scoped reconnaissance and assessment report</p>
<section class="grid"><article class="card"><strong>Assessment</strong><p>{escape(scan.scan_id)}</p></article>
<article class="card"><strong>Type / status</strong><p>{escape(scan.scan_type)} / {escape(scan.status)}</p></article>
<article class="card"><strong>Scope</strong><p>{escape(', '.join(scan.targets) or 'Not recorded')}</p></article>
<article class="card"><strong>Assets / findings</strong><p>{len(scan.assets)} / {len(scan.findings)}</p></article>
<article class="card"><strong>Normalized observations</strong><p>{len(scan.observations)}</p></article></section>
<p class="muted">Started: {escape(scan.start_time or 'not recorded')} · Completed: {escape(scan.end_time or 'not recorded')}</p>
<h2>Executive summary</h2><p>Observed {len(scan.assets)} asset(s), {len(scan.findings)} finding(s), and {len(classified_errors)} operational error(s). Findings describe collected evidence and are not proof of exploitability.</p>
<h2>Severity breakdown</h2><table><tbody>{rows}</tbody></table>
<h2>Module execution summary</h2>{module_cards or '<p>No module execution status was recorded.</p>'}
<h2>Discovered assets and services</h2>{''.join(hosts) or '<p>No hosts were recorded.</p>'}
<h2>Web observations</h2>{web_cards or '<p>No web observations were recorded.</p>'}
{dns_card}
<h2>TLS observations</h2>{tls_card or '<p>No TLS inspection was recorded.</p>'}
<h2>Historical network comparison</h2>{comparison_card or '<p>No prior comparable assessment was available.</p>'}
<h2>Asset relationship graph</h2>{graph_card}
<h2>Normalized observations and evidence</h2>{evidence_cards or '<p>No normalized observations were recorded.</p>'}
<h2>Security findings</h2>{''.join(findings) or '<p>No findings were recorded.</p>'}
<h2>Operational errors / incomplete checks</h2>{error_cards or '<p>No operational errors were recorded.</p>'}
<h2>Limitations</h2><p>Results reflect only collected observations. Missing assets may simply have been unavailable during a later assessment; service and configuration observations do not establish exploitability.</p>{'<ul>' + state_limitations + dependency_limitations + '</ul>' if state_limitations or dependency_limitations else '<p>No additional module coverage limitations were recorded.</p>'}
<footer class="muted"><p>Generated by ReconForge Scope 3.1.0. Validate all observations before remediation decisions.</p></footer>
</main></body></html>
"""


def _render_web_item(item: dict) -> str:
    cookies = "".join(
        "<li>Cookie name: " + escape(str(cookie.get("name") or "not recorded"))
        + "; cookie value omitted; Secure="
        + escape(str(cookie.get("secure")))
        + ", HttpOnly=" + escape(str(cookie.get("httponly")))
        + ", SameSite=" + escape(str(cookie.get("samesite") or "not set"))
        + "</li>"
        for cookie in item.get("cookies", [])
    )
    redirects = "".join(
        "<li>" + escape(str(redirect.get("status"))) + " "
        + escape(str(redirect.get("from", ""))) + " → "
        + escape(str(redirect.get("to", ""))) + "</li>"
        for redirect in item.get("redirect_chain", [])
    )
    metadata = "".join(
        "<li>" + escape(name) + ": "
        + escape(str(value.get("available", value.get("status", "unknown"))))
        + (" — " + escape(str(value.get("error"))) if value.get("error") else "")
        + "</li>"
        for name, value in item.get("public_metadata", {}).items()
    )
    page_metadata = "".join(
        "<li>" + escape(str(key)) + ": " + escape(str(value)) + "</li>"
        for key, value in item.get("page_metadata", {}).items()
    )
    technologies = "".join(
        "<li>" + escape(str(value.get("name", "")))
        + " (confidence: " + escape(str(value.get("confidence", "unknown"))) + ")</li>"
        for value in item.get("technologies", [])
    )
    return (
        "<article class=\"card\"><h3>" + escape(str(item.get("url") or ""))
        + "</h3><p>Status: " + escape(str(item.get("status_code") or "unknown"))
        + " · Content type: " + escape(str(item.get("content_type") or "unknown"))
        + " · Declared bytes: "
        + escape(str(item.get("content_length") if item.get("content_length") is not None else "unknown"))
        + " · HTTPS inspected: " + escape(str(item.get("https_inspected", False)))
        + "</p><p>Server: " + escape(str(item.get("server") or "not disclosed"))
        + "</p><p>Final URL: " + escape(str(item.get("final_url") or ""))
        + "</p><ul>" + technologies + page_metadata + cookies + redirects + metadata
        + "</ul></article>"
    )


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
        "<article class=\"card\"><h3>" + escape(observation.kind)
        + "</h3><p>Asset: " + escape(observation.asset_id)
        + " · Source: " + escape(observation.source)
        + " · Evidence: " + escape(evidence_details)
        + " · Confidence: " + escape(observation.confidence)
        + " · Observed: " + escape(observation.observed_at)
        + "</p><p>" + escape(format_observation_details(observation))
        + "</p></article>"
    )

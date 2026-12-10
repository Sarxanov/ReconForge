"""Evidence-based comparison of two stored assessments."""

from __future__ import annotations

from ...core.models import ScanResult


def compare_scans(previous: ScanResult, current: ScanResult) -> dict[str, object]:
    """Compare observed assets, open services, and finding identities."""
    old_assets = {asset.address: asset for asset in previous.assets}
    new_assets = {asset.address: asset for asset in current.assets}
    old_services = _services(previous)
    new_services = _services(current)
    old_findings = {finding.id: finding for finding in previous.findings}
    new_findings = {finding.id: finding for finding in current.findings}
    common_findings = old_findings.keys() & new_findings.keys()
    return {
        "new_assets": sorted(new_assets.keys() - old_assets.keys()),
        "no_longer_observed_assets": sorted(old_assets.keys() - new_assets.keys()),
        "new_open_services": sorted(new_services.keys() - old_services.keys()),
        "no_longer_observed_open_services": sorted(old_services.keys() - new_services.keys()),
        "changed_service_metadata": [
            {"service": key, "before": old_services[key], "after": new_services[key]}
            for key in sorted(old_services.keys() & new_services.keys())
            if old_services[key] != new_services[key]
        ],
        "new_findings": sorted(new_findings.keys() - old_findings.keys()),
        "resolved_findings": sorted(old_findings.keys() - new_findings.keys()),
        "severity_changes": [
            {
                "finding_id": finding_id,
                "before": old_findings[finding_id].severity.value,
                "after": new_findings[finding_id].severity.value,
            }
            for finding_id in sorted(common_findings)
            if old_findings[finding_id].severity != new_findings[finding_id].severity
        ],
        "asset_absence_note": (
            "Assets absent from the newer assessment were not observed; this does not prove "
            "that they were removed or are no longer available."
        ),
    }


def _services(result: ScanResult) -> dict[str, dict[str, str]]:
    services: dict[str, dict[str, str]] = {}
    for host in result.hosts:
        for port in host.ports:
            if port.state.lower() != "open" or port.number is None:
                continue
            key = f"{host.address}/{port.protocol}/{port.number}"
            services[key] = {
                "service": port.service,
                "product": port.product,
                "version": port.version,
                "extra_info": port.extra_info,
            }
    return services

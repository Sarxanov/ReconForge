"""Evidence-based comparison of two stored assessments."""

from __future__ import annotations

from datetime import datetime, timezone

from ...core.models import ScanResult


def compare_scans(previous: ScanResult, current: ScanResult) -> dict[str, object]:
    """Compare asset identities and observations between comparable snapshots."""
    old_assets = {_asset_identity(asset): asset for asset in previous.assets}
    new_assets = {_asset_identity(asset): asset for asset in current.assets}
    new_asset_ids = new_assets.keys() - old_assets.keys()
    common_asset_ids = new_assets.keys() & old_assets.keys()
    current_time = current.start_time
    historically_seen_ids = {
        identity
        for identity in new_asset_ids
        if _is_before(new_assets[identity].first_seen, current_time)
    }
    first_observed = sorted(
        _asset_label(new_assets[identity])
        for identity in new_asset_ids
        if identity not in historically_seen_ids
    )
    previously_observed = sorted(
        _asset_label(new_assets[identity])
        for identity in common_asset_ids | historically_seen_ids
    )
    reobserved = sorted(
        _asset_label(new_assets[identity]) for identity in historically_seen_ids
    )
    old_services = _services(previous)
    new_services = _services(current)
    old_host_states = {host.address: host.state for host in previous.hosts}
    new_host_states = {host.address: host.state for host in current.hosts}
    old_findings = {finding.id: finding for finding in previous.findings}
    new_findings = {finding.id: finding for finding in current.findings}
    common_findings = old_findings.keys() & new_findings.keys()
    return {
        "available": True,
        "previous_scope": sorted(set(previous.targets)),
        "current_scope": sorted(set(current.targets)),
        "new_assets": sorted(_asset_label(new_assets[key]) for key in new_asset_ids),
        "newly_observed_assets": sorted(
            _asset_label(new_assets[key]) for key in new_asset_ids
        ),
        "reobserved_assets": reobserved,
        "first_observed_assets": first_observed,
        "previously_observed_assets": previously_observed,
        "no_longer_observed_assets": sorted(
            _asset_label(old_assets[key])
            for key in old_assets.keys() - new_assets.keys()
        ),
        "new_open_services": sorted(new_services.keys() - old_services.keys()),
        "no_longer_observed_open_services": sorted(old_services.keys() - new_services.keys()),
        "changed_service_metadata": [
            {"service": key, "before": old_services[key], "after": new_services[key]}
            for key in sorted(old_services.keys() & new_services.keys())
            if old_services[key] != new_services[key]
        ],
        "changed_host_states": [
            {
                "host": address,
                "before": old_host_states[address],
                "after": new_host_states[address],
            }
            for address in sorted(old_host_states.keys() & new_host_states.keys())
            if old_host_states[address] != new_host_states[address]
        ],
        "new_findings": sorted(new_findings.keys() - old_findings.keys()),
        "findings_no_longer_observed": sorted(old_findings.keys() - new_findings.keys()),
        "resolved_findings": [],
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
        "service_absence_note": (
            "Services absent from the newer assessment were not observed; this does not prove "
            "that they were removed or are no longer available."
        ),
        "finding_absence_note": (
            "Findings absent from the newer assessment were not observed; this does not prove "
            "that the underlying issue was resolved."
        ),
    }


def _asset_identity(asset) -> tuple[str, str]:
    return asset.asset_type, asset.id or asset.address


def _asset_label(asset) -> str:
    if asset.asset_type == "host" or asset.id == asset.address:
        return asset.address
    return asset.id


def _is_before(value: str, current_time: str) -> bool:
    if not value:
        return False
    if not current_time:
        return True
    try:
        observed = datetime.fromisoformat(value)
        current = datetime.fromisoformat(current_time)
    except ValueError:
        return False
    if observed.tzinfo is None:
        observed = observed.replace(tzinfo=timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return observed < current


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

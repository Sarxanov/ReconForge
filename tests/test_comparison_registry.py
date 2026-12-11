import pytest

from reconforge.core.models import (
    Asset,
    Finding,
    Host,
    Observation,
    Port,
    ScanResult,
    Severity,
)
from reconforge.core.registry import ModuleRegistry, built_in_registry
from reconforge.modules.analysis.comparison import compare_scans


def test_scan_comparison_distinguishes_open_services_and_unobserved_assets():
    old = ScanResult(
        hosts=[Host("192.0.2.1", ports=[Port(80, "tcp", "open", "http")])],
        assets=[Asset("192.0.2.1", "192.0.2.1")],
        findings=[
            Finding(
                "finding-old",
                "Observed configuration",
                "Evidence was collected",
                Severity.INFORMATIONAL,
                "test",
                "192.0.2.1",
                "fixture evidence",
                "Review configuration",
            )
        ],
    )
    new = ScanResult(
        hosts=[Host("192.0.2.2", ports=[Port(443, "tcp", "open", "https")])],
        assets=[Asset("192.0.2.2", "192.0.2.2")],
    )
    result = compare_scans(old, new)
    assert result["new_assets"] == ["192.0.2.2"]
    assert result["no_longer_observed_assets"] == ["192.0.2.1"]
    assert result["new_open_services"] == ["192.0.2.2/tcp/443"]
    assert "does not prove" in result["asset_absence_note"]
    assert result["findings_no_longer_observed"] == ["finding-old"]
    assert result["resolved_findings"] == []
    assert "does not prove" in result["finding_absence_note"]
    assert result["first_observed_assets"] == ["192.0.2.2"]
    assert result["newly_observed_assets"] == ["192.0.2.2"]
    assert result["previously_observed_assets"] == []


def test_comparison_uses_asset_identity_and_first_seen_history():
    previous = ScanResult(
        scan_id="previous",
        start_time="2026-01-01T00:00:00+00:00",
        targets=["192.0.2.0/24"],
        assets=[
            Asset("host-a", "192.0.2.10", asset_type="host"),
            Asset("host-b", "192.0.2.10", asset_type="service"),
        ],
    )
    current = ScanResult(
        scan_id="current",
        start_time="2026-01-03T00:00:00+00:00",
        targets=["192.0.2.0/24"],
        assets=[
            Asset(
                "host-a",
                "192.0.2.10",
                asset_type="host",
                first_seen="2026-01-01T00:00:00+00:00",
            ),
            Asset(
                "host-c",
                "192.0.2.11",
                asset_type="host",
                first_seen="2026-01-01T00:00:00+00:00",
            ),
        ],
    )

    comparison = compare_scans(previous, current)

    assert comparison["previously_observed_assets"] == ["192.0.2.10", "192.0.2.11"]
    assert comparison["reobserved_assets"] == ["192.0.2.11"]
    assert comparison["newly_observed_assets"] == ["192.0.2.11"]
    assert comparison["first_observed_assets"] == []
    assert comparison["no_longer_observed_assets"] == ["host-b"]
    assert comparison["available"] is True


def test_same_asset_repeated_assessment_is_not_reported_as_new():
    asset = Asset(
        "192.0.2.10",
        "192.0.2.10",
        asset_type="host",
        first_seen="2026-01-01T00:00:00+00:00",
    )
    prior = ScanResult(
        start_time="2026-01-01T00:00:00+00:00",
        targets=["192.0.2.10"],
        assets=[asset],
        observations=[
            Observation(
                "old-observation",
                asset.id,
                "network.host_state",
                {"state": "up"},
                "nmap-xml",
            )
        ],
    )
    current = ScanResult(
        start_time="2026-01-02T00:00:00+00:00",
        targets=["192.0.2.10"],
        assets=[
            Asset(
                "192.0.2.10",
                "192.0.2.10",
                asset_type="host",
                first_seen="2026-01-01T00:00:00+00:00",
            )
        ],
    )

    comparison = compare_scans(prior, current)
    assert comparison["new_assets"] == []
    assert comparison["newly_observed_assets"] == []
    assert comparison["previously_observed_assets"] == ["192.0.2.10"]


def test_registry_only_runs_registered_enabled_modules():
    registry = built_in_registry()
    assert {entry.module.name for entry in registry.entries()} == {
    "network.scan",
    "web.inspect",
    "web.dns",
    "web.tls",
    "osint.public",
    "vuln.intelligence",
    "map.graph",
    }
    with pytest.raises(KeyError):
        registry.get("untrusted.plugin")
    disabled = ModuleRegistry()

    class Example:
        name = "example"

        def run(self):
            return "ran"

    disabled.register(Example(), enabled=False)
    with pytest.raises(RuntimeError, match="disabled"):
        disabled.run("example")

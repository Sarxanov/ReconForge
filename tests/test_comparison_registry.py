import pytest

from reconforge.core.models import Asset, Finding, Host, Port, ScanResult, Severity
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


def test_registry_only_runs_registered_enabled_modules():
    registry = built_in_registry()
    assert {entry.module.name for entry in registry.entries()} == {
        "network.scan", "web.inspect", "web.dns", "web.tls"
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

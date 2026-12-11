import sqlite3
from pathlib import Path

import pytest

from reconforge.core.exceptions import ScopeError
from reconforge.core.models import Host, ModuleResult, Port, ScanResult
from reconforge.core.orchestrator import AssessmentOrchestrator
from reconforge.core.registry import ModuleRegistry
from reconforge.core.scope import ScopeManager
from reconforge.http_inspector import HttpInspectionResult
from reconforge.integrations.nmap import NmapIntegration
from reconforge.modules.network.scanner import NetworkScanner
from reconforge.storage.database import Database


class FailingWebModule:
    name = "web.inspect"
    version = "test"
    description = "raises for failure-isolation coverage"
    category = "web"

    def run(self, *_args, **_kwargs):
        raise RuntimeError("mock web failure")


class DNSModule:
    name = "web.dns"
    version = "test"
    description = "returns fixture DNS observations"
    category = "dns"

    def run(self, *_args, **_kwargs):
        return ["192.0.2.20"]


class WebResponseModule:
    name = "web.inspect"
    version = "test"
    description = "returns a mocked HTTP response"
    category = "web"

    def run(self, *_args, **_kwargs):
        return HttpInspectionResult(
            url="https://example.test/",
            final_url="https://example.test/",
            status_code=200,
            headers={"Server": "fixture"},
            server="fixture",
            technologies=[
                {
                    "name": "fixture-server",
                    "evidence": "Server response header",
                    "confidence": "medium",
                }
            ],
        )


class ChangingNetworkModule:
    name = "network.scan"
    version = "test"
    description = "returns two deterministic local inventory snapshots"
    category = "network"

    def __init__(self):
        self.calls = 0

    def run(self, *_args, **_kwargs):
        self.calls += 1
        if self.calls == 1:
            return ScanResult(
                hosts=[
                    Host(
                        "127.0.0.1",
                        state="up",
                        ports=[Port(80, "tcp", "open", "http", "Fixture", "1")],
                    )
                ]
            )
        return ScanResult(
            hosts=[
                Host(
                    "127.0.0.1",
                    state="down",
                    ports=[Port(443, "tcp", "open", "https", "Fixture", "2")],
                )
            ]
        )


def _registry(*modules):
    registry = ModuleRegistry()
    for module in modules:
        registry.register(module)
    return registry


def test_module_failure_does_not_stop_independent_module_and_persists(
    tmp_path,
):
    database = Database(tmp_path / "history.sqlite3")
    orchestrator = AssessmentOrchestrator(
        database,
        tmp_path / "reports",
        registry=_registry(FailingWebModule(), DNSModule()),
    )

    result = orchestrator.run(
        "example.test", ["web", "dns", "osint"], confirmed=True
    )

    statuses = {item.module: item.status for item in result.module_results}
    assert statuses["web"] == "failed"
    assert statuses["dns"] == "completed"
    assert statuses["osint"] == "unavailable"
    assert statuses["reporting"] == "completed"
    assert result.status == "partial"
    assert result.metadata["dns"]["addresses"] == ["192.0.2.20"]
    assert len(result.observations) == 1
    assert result.observations[0].evidence_ids
    assert database.get_scan(result.scan_id).to_dict() == result.to_dict()
    assert len(result.report_metadata) == 3


def test_web_module_normalizes_observations_and_evidence(tmp_path):
    orchestrator = AssessmentOrchestrator(
        Database(tmp_path / "history.sqlite3"),
        tmp_path / "reports",
        registry=_registry(WebResponseModule()),
    )

    result = orchestrator.run(
        "example.test", ["web"], confirmed=True
    )

    assert result.status == "completed"
    assert {item.kind for item in result.observations} == {
        "web.http_response",
        "web.technology_hint",
    }
    assert {item.source for item in result.evidence} == {"web"}
    assert all(
        set(item.evidence_ids) <= {evidence.id for evidence in result.evidence}
        for item in result.observations
    )


def test_scope_is_mandatory_and_target_must_be_authorized(tmp_path):
    orchestrator = AssessmentOrchestrator(
        Database(tmp_path / "history.sqlite3"),
        tmp_path / "reports",
        registry=_registry(DNSModule()),
    )

    with pytest.raises(ScopeError, match="confirmation"):
        orchestrator.run("example.test", ["dns"])
    with pytest.raises(ScopeError, match="cannot be confirmed"):
        orchestrator.run(
            "service.example.test",
            ["dns"],
            confirmed=True,
            scope=ScopeManager(["192.0.2.0/24"]),
        )


def test_missing_nmap_dependency_is_reported_without_crashing_other_modules(
    tmp_path,
):
    database = Database(tmp_path / "history.sqlite3")
    registry = _registry(
        NetworkScanner(NmapIntegration(executable="missing-nmap-binary")),
        DNSModule(),
    )
    orchestrator = AssessmentOrchestrator(
        database, tmp_path / "reports", registry=registry
    )

    result = orchestrator.run(
        "192.0.2.10", ["scan", "dns"], confirmed=True
    )

    statuses = {item.module: item.status for item in result.module_results}
    assert statuses["scan"] == "unavailable"
    assert "Nmap was not found" in next(
        item.error for item in result.module_results if item.module == "scan"
    )
    assert statuses["dns"] == "completed"
    assert statuses["nmap.execution"] == "unavailable"
    assert statuses["nmap.xml.parse"] == "skipped"
    assert database.get_scan(result.scan_id).status == "partial"


def test_module_result_allows_unavailable_and_rejects_unknown_status():
    assert ModuleResult("osint", "unavailable").status == "unavailable"
    with pytest.raises(ValueError, match="Unsupported"):
        ModuleResult("osint", "success")


def test_report_generation_is_automatic_and_history_is_retrievable(tmp_path):
    database = Database(tmp_path / "history.sqlite3")
    orchestrator = AssessmentOrchestrator(
        database,
        tmp_path / "reports",
        registry=_registry(DNSModule()),
    )

    result = orchestrator.run("example.test", ["dns"], confirmed=True)

    assert {report.format for report in result.report_metadata} == {
        "markdown",
        "html",
        "json",
    }
    assert all(tmp_path.joinpath(report.path).is_file() for report in result.report_metadata)
    with sqlite3.connect(database.path) as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM report_metadata WHERE scan_id = ?",
            (result.scan_id,),
        ).fetchone()[0] == 3
    assert database.list_scans()[0]["scan_id"] == result.scan_id


def test_network_history_comparison_is_persisted_and_uses_cautious_language(
    tmp_path,
):
    database = Database(tmp_path / "history.sqlite3")
    network = ChangingNetworkModule()
    orchestrator = AssessmentOrchestrator(
        database, tmp_path / "reports", registry=_registry(network)
    )

    first = orchestrator.run("127.0.0.1", ["scan"], confirmed=True)
    second = orchestrator.run("127.0.0.1", ["scan"], confirmed=True)

    comparison = second.metadata["network_comparison"]
    assert comparison["new_open_services"] == ["127.0.0.1/tcp/443"]
    assert comparison["no_longer_observed_open_services"] == [
        "127.0.0.1/tcp/80"
    ]
    assert comparison["changed_host_states"] == [
        {"host": "127.0.0.1", "before": "up", "after": "down"}
    ]
    assert "does not prove" in comparison["service_absence_note"]
    assert (
        database.get_scan(second.scan_id).metadata["network_comparison"]
        == comparison
    )
    markdown = next(
        Path(item.path).read_text(encoding="utf-8")
        for item in second.report_metadata
        if item.format == "markdown"
    )
    assert "Historical Network Comparison" in markdown
    assert first.scan_id != second.scan_id


def test_https_assessment_target_persists_without_query_values(tmp_path):
    target = "https://example.test/path?api_token=private"
    orchestrator = AssessmentOrchestrator(
        Database(tmp_path / "history.sqlite3"),
        tmp_path / "reports",
        registry=_registry(WebResponseModule()),
    )

    result = orchestrator.run(
        target,
        ["web"],
        confirmed=True,
        scope=ScopeManager([target]),
    )

    assert result.targets == ["https://example.test/path"]
    assert "private" not in result.to_json()
    assert "private" not in Path(result.report_metadata[0].path).read_text(
        encoding="utf-8"
    )


def test_module_selection_rejects_empty_or_unknown_values(tmp_path):
    orchestrator = AssessmentOrchestrator(
        Database(tmp_path / "history.sqlite3"),
        tmp_path / "reports",
        registry=_registry(DNSModule()),
    )
    with pytest.raises(ValueError, match="known"):
        orchestrator.run("example.test", [], confirmed=True)
    with pytest.raises(ValueError, match="known"):
        orchestrator.run("example.test", ["not-a-module"], confirmed=True)


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan"), 3601])
def test_orchestrator_rejects_invalid_timeouts(tmp_path, timeout):
    with pytest.raises(ValueError, match="Timeout"):
        AssessmentOrchestrator(
            Database(tmp_path / "history.sqlite3"),
            tmp_path / "reports",
            timeout=timeout,
        )

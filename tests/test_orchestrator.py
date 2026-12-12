import json
import sqlite3
from pathlib import Path

import pytest

from reconforge.core.exceptions import ScopeError
from reconforge.core.models import (
    Asset,
    Evidence,
    Host,
    ModuleResult,
    Observation,
    Port,
    ScanResult,
)
from reconforge.core.orchestrator import AssessmentOrchestrator
from reconforge.core.registry import ModuleMetadata, ModuleRegistry
from reconforge.core.scope import ScopeManager
from reconforge.http_inspector import HttpInspectionResult
from reconforge.integrations.nmap import NmapIntegration
from reconforge.modules.network.scanner import NetworkScanner
from reconforge.modules.web.tls import TLSInspectionResult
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


class EvidenceNetworkModule:
    name = "network.scan"
    version = "test"
    description = "returns validated HTTP and HTTPS service observations"
    category = "network"

    def run(self, *_args, **_kwargs):
        ports = [
            Port(8002, "tcp", "open", "http"),
            Port(9443, "tcp", "open", "https"),
            Port(22, "tcp", "open", "ssh"),
        ]
        evidence = []
        observations = []
        for port in ports:
            evidence_id = f"evidence-{port.number}"
            evidence.append(Evidence(evidence_id, "nmap-xml", f"port {port.number}"))
            observations.append(
                Observation(
                    f"observation-{port.number}",
                    "192.0.2.10",
                    "network.port",
                    {
                        "number": port.number,
                        "protocol": port.protocol,
                        "state": port.state,
                        "service": port.service,
                    },
                    "nmap-xml",
                    evidence_ids=[evidence_id],
                )
            )
        return ScanResult(
            hosts=[Host("192.0.2.10", state="up", ports=ports)],
            targets=["192.0.2.10"],
            observations=observations,
            evidence=evidence,
        )


class EndpointWebModule:
    name = "web.inspect"
    version = "test"
    description = "records exactly the selected Web endpoints"
    category = "web"

    def __init__(self):
        self.endpoints = []

    def run(self, url, *_args, **_kwargs):
        self.endpoints.append(url)
        if ":8002/" not in url:
            raise RuntimeError("fixture endpoint unavailable")
        return HttpInspectionResult(url=url, final_url=url, status_code=200)


class EndpointTLSModule:
    name = "web.tls"
    version = "test"
    description = "records exactly the selected TLS endpoints"
    category = "tls"

    def __init__(self):
        self.endpoints = []

    def run(self, url, *_args, **_kwargs):
        self.endpoints.append(url)
        from urllib.parse import urlsplit

        parsed = urlsplit(url)
        return TLSInspectionResult(
            host=parsed.hostname or "",
            port=parsed.port or 443,
            endpoint_address="192.0.2.10",
            certificate_verified=True,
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
    assert len(result.report_metadata) == 2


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
        "web.security_header",
        "web.technology_hint",
    }
    assert len(
        [item for item in result.observations if item.kind == "web.security_header"]
    ) == 6 * len(result.metadata["http_inspections"])
    assert {item.source for item in result.evidence} == {"web"}
    assert all(
        set(item.evidence_ids) <= {evidence.id for evidence in result.evidence}
        for item in result.observations
    )


def test_network_evidence_selects_nonstandard_web_and_tls_endpoints_independently(
    tmp_path,
):
    web = EndpointWebModule()
    tls = EndpointTLSModule()
    registry = ModuleRegistry()
    registry.register(EvidenceNetworkModule())
    registry.register(
        web,
        metadata=ModuleMetadata(
            web.name,
            web.version,
            web.description,
            execution_after=("network.scan",),
        ),
    )
    registry.register(
        tls,
        metadata=ModuleMetadata(
            tls.name,
            tls.version,
            tls.description,
            execution_after=("network.scan",),
        ),
    )
    orchestrator = AssessmentOrchestrator(
        Database(tmp_path / "history.sqlite3"),
        tmp_path / "reports",
        registry=registry,
    )

    result = orchestrator.run(
        "192.0.2.10",
        ["tls", "web", "scan"],
        scope=ScopeManager(["192.0.2.10"]),
    )

    assert web.endpoints == [
        "http://192.0.2.10:8002/",
        "https://192.0.2.10:9443/",
    ]
    assert tls.endpoints == ["https://192.0.2.10:9443/"]
    statuses = {item.module: item.status for item in result.module_results}
    assert statuses["scan"] == "completed"
    assert statuses["web"] == "partial"
    assert statuses["tls"] == "completed"
    assert result.metadata["http_inspections"][0]["url"] == web.endpoints[0]
    assert result.metadata["web_endpoint_results"][0]["endpoint"] == web.endpoints[0]
    assert result.metadata["web_endpoint_results"][1]["status"] == "failed"


def test_scope_is_mandatory_but_no_confirmation_gate_and_rejects_out_of_scope(tmp_path):
    orchestrator = AssessmentOrchestrator(
        Database(tmp_path / "history.sqlite3"),
        tmp_path / "reports",
        registry=_registry(DNSModule()),
    )

    result = orchestrator.run("example.test", ["dns"])
    assert result.module_results[0].status == "completed"
    with pytest.raises(ScopeError, match="cannot be confirmed"):
        orchestrator.run(
            "service.example.test",
            ["dns"],
            confirmed=True,
            scope=ScopeManager(["192.0.2.0/24"]),
        )


def test_dependency_audit_metadata_uses_sanitized_url_target(tmp_path):
    result = AssessmentOrchestrator(
        Database(tmp_path / "history.sqlite3"),
        tmp_path / "reports",
        dependency_approver=lambda _request: False,
    ).run("https://example.test/private?token=fixture-secret", ["vuln"])

    decision = result.metadata["dependency_decisions"][0]
    assert decision["target"] == "https://example.test/private"
    assert "fixture-secret" not in result.to_json()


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
    assert statuses["dns"] == "not_applicable"
    assert statuses["nmap.execution"] == "unavailable"
    assert statuses["nmap.xml.parse"] == "skipped"
    assert database.get_scan(result.scan_id).status == "partial"


def test_module_result_allows_unavailable_and_rejects_unknown_status():
    assert ModuleResult("osint", "unavailable").status == "unavailable"
    assert ModuleResult("dns", "not_applicable").status == "not_applicable"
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
        "json",
    }
    assert all(tmp_path.joinpath(report.path).is_file() for report in result.report_metadata)
    assert result.end_time
    markdown_path = next(
        Path(item.path) for item in result.report_metadata if item.format == "markdown"
    )
    assert "| reporting | COMPLETED |" in markdown_path.read_text(encoding="utf-8")
    json_path = next(
        Path(item.path) for item in result.report_metadata if item.format == "json"
    )
    serialized = json.loads(json_path.read_text(encoding="utf-8"))
    assert serialized["end_time"] == result.end_time
    assert next(
        item for item in serialized["module_results"] if item["module"] == "reporting"
    )["status"] == "completed"
    with sqlite3.connect(database.path) as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM report_metadata WHERE scan_id = ?",
            (result.scan_id,),
        ).fetchone()[0] == 2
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
    assert first.metadata["network_comparison"]["available"] is False
    assert comparison["available"] is True
    assert comparison["previously_observed_assets"] == ["127.0.0.1"]
    assert comparison["first_observed_assets"] == []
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
    assert "Historical comparison" in markdown
    assert "First observed assets: 0" in markdown
    assert "Previously observed assets: 1" in markdown
    assert first.scan_id != second.scan_id


def test_historical_comparison_requires_same_normalized_scope(tmp_path):
    class SameTargetNetworkModule:
        name = "network.scan"
        version = "test"
        description = "returns the explicitly scoped host"
        category = "network"

        def run(self, *_args, **_kwargs):
            return ScanResult(hosts=[Host("192.0.2.10", state="up")])

    database = Database(tmp_path / "history.sqlite3")
    prior = ScanResult(
        scan_id="prior-cidr-scope",
        scan_type="assessment",
        status="completed",
        targets=["192.0.2.0/24"],
        hosts=[Host("192.0.2.10", state="up")],
        assets=[Asset("192.0.2.10", "192.0.2.10", asset_type="host")],
        module_results=[ModuleResult("scan", "completed")],
    )
    database.save_scan(prior)
    orchestrator = AssessmentOrchestrator(
        database, tmp_path / "reports", registry=_registry(SameTargetNetworkModule())
    )

    result = orchestrator.run("192.0.2.10", ["scan"], confirmed=True)

    assert result.metadata["network_comparison"]["available"] is False
    assert "same normalized scope" in result.metadata["network_comparison"]["reason"]
    assert "New hosts observed: 0" not in next(
        Path(item.path).read_text(encoding="utf-8")
        for item in result.report_metadata
        if item.format == "markdown"
    )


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

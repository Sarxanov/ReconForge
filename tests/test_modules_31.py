from reconforge.core.correlation import CorrelationEngine
from reconforge.core.models import Asset, Observation, Relationship, ScanResult
from reconforge.core.scope import ScopeManager
from reconforge.modules.map.module import MAPModule
from reconforge.modules.osint.module import OSINTModule
from reconforge.modules.vuln.module import VULNModule


def test_osint_module_returns_provenance_without_active_expansion():
    result = OSINTModule().run(
        "example.test",
        ScopeManager(["example.test"]),
        confirmed=True,
        timeout=1,
    )
    assert result.status == "completed"
    assert result.providers
    assert result.providers[0].observations[0]["value"]["scope_classification"] == "in_scope"


def test_vuln_module_requires_version_and_reports_provider_state():
    result = VULNModule(provider=object()).run(
        "example.test",
        technologies=[{"name": "nginx"}],
        timeout=1,
    )
    assert result.status == "not_applicable"
    assert "version" in result.error.lower()


def test_map_module_serializes_only_existing_assets_and_relationships():
    scan = ScanResult(
        assets=[
            Asset("host:1", "192.0.2.10", asset_type="host"),
            Asset("service:1", "192.0.2.10", asset_type="service"),
        ],
        relationships=[
            Relationship(
                "relationship:1",
                "host:1",
                "service:1",
                "hosts",
                evidence_ids=["evidence:1"],
            )
        ],
    )
    result = MAPModule().run(scan)
    assert len(result.graph.nodes) == 2
    assert len(result.graph.relationships) == 1
    assert result.graph.relationships[0]["source"] == "host:1"


def test_correlation_engine_adds_only_dns_supported_relationships():
    scan = ScanResult(
        assets=[Asset("domain:example.test", "example.test", asset_type="domain")],
        observations=[
            Observation(
                "observation:dns",
                "domain:example.test",
                "dns.record.a",
                {"record_type": "A", "value": "192.0.2.10", "ttl": 300},
                "dns",
                evidence_ids=["evidence:dns"],
            )
        ],
        evidence=[],
    )
    relationships = CorrelationEngine().correlate(scan)
    assert len(relationships) == 1
    assert relationships[0].relationship_type == "resolves_to"
    assert relationships[0].evidence_ids == ["evidence:dns"]

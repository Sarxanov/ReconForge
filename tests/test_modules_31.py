import json
from unittest.mock import MagicMock, patch

from reconforge.core.correlation import CorrelationEngine
from reconforge.core.models import Asset, Observation, Relationship, ScanResult
from reconforge.core.scope import ScopeManager
from reconforge.modules.map.module import MAPModule
from reconforge.modules.osint.module import OSINTModule
from reconforge.modules.osint.provider import CrtShProvider
from reconforge.modules.vuln.module import NVDProvider, VULNModule, cpe_name


def test_osint_module_collects_crt_sh_names_without_active_probing():
    response = MagicMock()
    response.read.return_value = json.dumps([
        {"name_value": "api.example.test\n*.example.test", "issuer_name": "Test CA"},
        {"common_name": "www.example.test", "issuer_name": "Test CA"},
    ]).encode()
    response.__enter__.return_value = response
    with (
        patch("reconforge.modules.osint.provider.urlopen", return_value=response),
        patch("reconforge.integrations.tool_adapter.shutil.which", return_value=None),
    ):
        result = OSINTModule().run(
            "example.test",
            ScopeManager(["example.test"]),
            confirmed=True,
            timeout=1,
        )
    assert result.status == "partial"
    assert result.providers[0].provider == "crt_sh"
    assert {
        item["value"]["name"]
        for item in result.providers[0].observations
        if item["kind"] == "osint.certificate_name"
    } == {"api.example.test", "example.test", "www.example.test"}
    assert result.out_of_scope_names == ["api.example.test", "www.example.test"]


def test_crt_sh_provider_reports_failed_response():
    with patch(
        "reconforge.modules.osint.provider.urlopen",
        side_effect=OSError("offline"),
    ):
        result = CrtShProvider().run(
            "example.test", ScopeManager(["example.test"])
        )
    assert result.status == "failed"
    assert result.errors == ["offline"]


def test_osint_module_reports_provider_failure_as_no_data():
    with patch("reconforge.integrations.tool_adapter.shutil.which", return_value=None):
        result = OSINTModule(providers=[object()]).run(
            "example.test",
            ScopeManager(["example.test"]),
            confirmed=True,
            timeout=1,
        )
    assert result.status == "no_data"


def test_vuln_module_requires_version_and_reports_provider_state():
    result = VULNModule(provider=object()).run(
        "example.test",
        technologies=[{"name": "nginx"}],
        timeout=1,
    )
    assert result.status == "not_applicable"
    assert "version" in result.error.lower()


def test_cpe_name_is_exact_and_unknown_technology_is_not_guessed():
    assert cpe_name("nginx", "1.25.4") == (
        "cpe:2.3:a:f5:nginx:1.25.4:*:*:*:*:*:*:*"
    )
    assert cpe_name("unknown", "1.0") == ""


def test_nvd_provider_caches_cpe_results_and_enriches_kev_epss(tmp_path):
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2025-0001",
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseSeverity": "HIGH", "baseScore": 8.1}}
                        ]
                    },
                }
            }
        ]
    }
    kev = MagicMock()
    kev.lookup.return_value = {
        "CVE-2025-0001": {"dateAdded": "2025-01-01"}
    }
    epss = MagicMock()
    epss.lookup.return_value = {
        "CVE-2025-0001": {"epss": "0.42", "percentile": "0.97"}
    }
    provider = NVDProvider(
        cache_path=tmp_path / "nvd.sqlite3",
        kev_provider=kev,
        epss_provider=epss,
    )
    with patch(
        "reconforge.modules.vuln.module._read_json",
        return_value=payload,
    ) as read_json:
        first = provider.lookup("nginx", "1.25.4", 1)
        second = provider.lookup("nginx", "1.25.4", 1)
    assert read_json.call_count == 1
    assert first == second
    assert first[0].known_exploited is True
    assert first[0].kev_date == "2025-01-01"
    assert first[0].epss_score == 0.42
    assert first[0].epss_percentile == 0.97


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

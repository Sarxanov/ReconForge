import json
import sqlite3

import pytest

from reconforge.core.models import (
    Asset,
    Evidence,
    Finding,
    Host,
    ModuleResult,
    Observation,
    Port,
    Relationship,
    ReportMetadata,
    ScanResult,
    Severity,
)
from reconforge.config import Config
from reconforge.core.engine import CoreEngine
from reconforge.integrations.nmap import NmapError
from reconforge.storage.database import Database


def _result():
    return ScanResult(
        hosts=[
            Host(
                "127.0.0.1",
                state="up",
                ports=[
                    Port(443, "tcp", "open", "https"),
                    Port(None, "tcp", "unknown"),
                ],
            )
        ],
        scan_id="test-scan",
        scan_type="test",
        start_time="2026-12-10T00:00:00+00:00",
        end_time="2026-12-10T00:01:00+00:00",
        targets=["127.0.0.1"],
        assets=[Asset("127.0.0.1", "127.0.0.1", asset_type="host")],
        findings=[
            Finding(
                "finding-1", "Header missing", "Observed missing header",
                Severity.INFORMATIONAL, "web", "https://127.0.0.1",
                "No CSP header", "Review policy",
                evidence_ids=["fixture-evidence"],
            )
        ],
        evidence=[
            Evidence("fixture-evidence", "fixture", "successful response without CSP")
        ],
    )


def test_model_json_round_trip_and_null_values():
    result = _result()
    parsed = ScanResult.from_dict(result.to_dict())
    assert parsed.hosts[0].ports[0].service == "https"
    assert parsed.findings[0].severity == Severity.INFORMATIONAL
    assert '"confidence": "observed"' in result.to_json()
    assert '"number": null' in result.to_json()
    assert result.to_dict()["schema_version"] == 2


def test_database_saves_history_assets_findings_and_retrieves(tmp_path):
    db_path = tmp_path / "private" / "history.sqlite3"
    database = Database(db_path)
    result = _result()
    database.save_scan(result)
    assert database.get_scan("test-scan").to_dict() == result.to_dict()
    assert database.list_scans()[0]["scan_id"] == "test-scan"
    assert database.list_assets() == [{"address": "127.0.0.1", "hostname": ""}]
    assert db_path.stat().st_mode & 0o077 == 0
    database.add_report("test-scan", "reports/test.html")
    saved = database.get_scan("test-scan")
    assert saved.report_metadata[0].format == "html"
    assert saved.report_metadata[0].path == "reports/test.html"


def test_import_completion_does_not_misreport_elapsed_scan_duration(tmp_path):
    from reconforge.nmap_parser import parse_nmap_xml

    result = parse_nmap_xml("tests/fixtures/sample_scan.xml")
    result.scan_type = "nmap-import"
    CoreEngine._complete_result(result)

    assert result.start_time.startswith("2023-")
    assert result.end_time
    assert result.metadata["duration_ms"] is None
    assert all(asset.first_seen and asset.last_seen for asset in result.assets)


def test_database_round_trips_normalized_evidence_and_module_results(tmp_path):
    database = Database(tmp_path / "history.sqlite3")
    result = _result()
    result.assets.append(
        Asset("service/https", "127.0.0.1", asset_type="service")
    )
    result.evidence = [Evidence("evidence-1", "fixture", "observed port 443")]
    result.observations = [
        Observation(
            "observation-1",
            "127.0.0.1",
            "network.port",
            {"number": 443, "state": "open"},
            "fixture",
            evidence_ids=["evidence-1"],
        )
    ]
    result.relationships = [
        Relationship(
            "relationship-1",
            "127.0.0.1",
            "service/https",
            "exposes",
            evidence_ids=["evidence-1"],
        )
    ]
    result.findings[0].evidence_ids = ["evidence-1"]
    result.module_results = [
        ModuleResult("network.inventory", "completed", summary={"hosts": 1})
    ]
    result.report_metadata = [
        ReportMetadata("json", "reports/test-scan.json")
    ]

    database.save_scan(result)

    assert database.get_scan(result.scan_id).to_dict() == result.to_dict()
    with sqlite3.connect(database.path) as connection:
        counts = {
            table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in (
                "observations",
                "evidence",
                "observation_evidence",
                "finding_evidence",
                "relationships",
                "relationship_evidence",
                "module_results",
                "report_metadata",
            )
        }
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 2
    assert counts == {
        "observations": 1,
        "evidence": 1,
        "observation_evidence": 1,
        "finding_evidence": 1,
        "relationships": 1,
        "relationship_evidence": 1,
        "module_results": 1,
        "report_metadata": 1,
    }


def test_resaving_assessment_preserves_report_references(tmp_path):
    database = Database(tmp_path / "history.sqlite3")
    result = _result()
    database.save_scan(result)
    database.add_report(result.scan_id, "reports/test-scan.html")

    result.metadata["updated"] = True
    database.save_scan(result)

    saved = database.get_scan(result.scan_id)
    assert saved.metadata["updated"] is True
    assert [(item.format, item.path) for item in saved.report_metadata] == [
        ("html", "reports/test-scan.html")
    ]
    with sqlite3.connect(database.path) as connection:
        paths = json.loads(
            connection.execute(
                "SELECT reports_json FROM scans WHERE scan_id = ?",
                (result.scan_id,),
            ).fetchone()[0]
        )
    assert paths == ["reports/test-scan.html"]


def test_schema_v1_migration_preserves_existing_assessments_and_report_paths(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    result = _result()
    result.evidence = []
    result.findings[0].evidence_ids = []
    legacy_payload = result.to_dict()
    legacy_payload["schema_version"] = 1
    for key in (
        "observations",
        "evidence",
        "relationships",
        "module_results",
        "report_metadata",
    ):
        legacy_payload.pop(key)
    with sqlite3.connect(path) as connection:
        connection.executescript(
            """
            CREATE TABLE scans (
                scan_id TEXT PRIMARY KEY, start_time TEXT NOT NULL, end_time TEXT NOT NULL,
                scan_type TEXT NOT NULL, targets_json TEXT NOT NULL, status TEXT NOT NULL,
                result_json TEXT NOT NULL, reports_json TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE assets (
                scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                asset_id TEXT NOT NULL, address TEXT NOT NULL, hostname TEXT NOT NULL,
                metadata_json TEXT NOT NULL, PRIMARY KEY (scan_id, asset_id)
            );
            CREATE TABLE findings (
                scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                finding_id TEXT NOT NULL, severity TEXT NOT NULL, finding_json TEXT NOT NULL,
                PRIMARY KEY (scan_id, finding_id)
            );
            PRAGMA user_version = 1;
            """
        )
        connection.execute(
            """INSERT INTO scans VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                result.scan_id, result.start_time, result.end_time, result.scan_type,
                json.dumps(result.targets), result.status,
                json.dumps(legacy_payload, sort_keys=True),
                json.dumps(["reports/legacy.html"]),
            ),
        )
        connection.execute(
            "INSERT INTO assets VALUES (?, ?, ?, ?, ?)",
            (
                result.scan_id,
                result.assets[0].id,
                result.assets[0].address,
                result.assets[0].hostname,
                json.dumps(result.assets[0].metadata),
            ),
        )
        connection.execute(
            "INSERT INTO findings VALUES (?, ?, ?, ?)",
            (
                result.scan_id,
                result.findings[0].id,
                result.findings[0].severity.value,
                json.dumps(legacy_payload["findings"][0], sort_keys=True),
            ),
        )

    database = Database(path)
    assert database.get_scan(result.scan_id).to_dict() == result.to_dict()
    with sqlite3.connect(path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 2
        assert connection.execute(
            "SELECT reports_json FROM scans WHERE scan_id = ?", (result.scan_id,)
        ).fetchone()[0] == '["reports/legacy.html"]'
        assert connection.execute(
            "SELECT COUNT(*) FROM assets WHERE scan_id = ?", (result.scan_id,)
        ).fetchone()[0] == 1
        assert connection.execute(
            "SELECT COUNT(*) FROM findings WHERE scan_id = ?", (result.scan_id,)
        ).fetchone()[0] == 1
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert {"scans", "assets", "findings", "observations", "evidence"} <= tables


def test_database_rejects_references_to_missing_evidence(tmp_path):
    database = Database(tmp_path / "history.sqlite3")
    result = _result()
    result.observations = [
        Observation(
            "observation-1",
            "127.0.0.1",
            "network.port",
            {"number": 443},
            "fixture",
            evidence_ids=["missing-evidence"],
        )
    ]
    with pytest.raises(ValueError, match="missing evidence"):
        database.save_scan(result)


def test_database_rejects_duplicate_evidence_ids_and_findings_without_evidence(tmp_path):
    database = Database(tmp_path / "history.sqlite3")
    duplicate = _result()
    duplicate.evidence.append(
        Evidence("fixture-evidence", "fixture", "different immutable content")
    )
    with pytest.raises(ValueError, match="duplicate evidence IDs"):
        database.save_scan(duplicate)

    unlinked = _result()
    unlinked.findings[0].evidence_ids = []
    with pytest.raises(ValueError, match="Every finding"):
        database.save_scan(unlinked)


def test_evidence_records_are_immutable():
    from dataclasses import FrozenInstanceError

    evidence = Evidence("immutable-evidence", "fixture", "captured value")
    with pytest.raises(FrozenInstanceError):
        evidence.value = "changed"


def test_database_rejects_observations_and_relationships_without_assets(tmp_path):
    database = Database(tmp_path / "history.sqlite3")
    result = _result()
    result.observations = [
        Observation("orphan", "missing-asset", "test.fact", {}, "fixture")
    ]
    with pytest.raises(ValueError, match="missing asset"):
        database.save_scan(result)

    result.observations = []
    result.relationships = [
        Relationship("orphan-relation", "127.0.0.1", "missing-asset", "links_to")
    ]
    with pytest.raises(ValueError, match="missing assets"):
        database.save_scan(result)


def test_engine_persists_failed_nmap_attempts(tmp_path, monkeypatch):
    database = Database(tmp_path / "history.sqlite3")
    config = Config(
        path=tmp_path / "config.ini",
        targets=("127.0.0.1",),
        database_path=database.path,
    )
    engine = CoreEngine(config, database)
    monkeypatch.setattr(
        engine.registry,
        "run",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(NmapError("tool unavailable")),
    )
    import pytest

    with pytest.raises(NmapError, match="tool unavailable"):
        engine.scan_network(["127.0.0.1"], confirmed=True)
    scans = database.list_scans()
    assert len(scans) == 1
    assert scans[0]["status"] == "failed"
    assert database.get_scan(scans[0]["scan_id"]).metadata["error"] == "tool unavailable"

from reconforge.core.models import Asset, Finding, Host, Port, ScanResult, Severity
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
            )
        ],
    )


def test_model_json_round_trip_and_null_values():
    result = _result()
    parsed = ScanResult.from_dict(result.to_dict())
    assert parsed.hosts[0].ports[0].service == "https"
    assert parsed.findings[0].severity == Severity.INFORMATIONAL
    assert '"confidence": "observed"' in result.to_json()
    assert '"number": null' in result.to_json()
    assert result.to_dict()["schema_version"] == 1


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

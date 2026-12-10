from types import SimpleNamespace
from unittest.mock import patch

from reconforge.cli import main
from reconforge.core.models import ScanResult
from reconforge.http_inspector import HttpInspectionResult
from reconforge.modules.web.tls import TLSInspectionResult


def test_version_and_python_module_help(capsys):
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert "2.1.1" in capsys.readouterr().out
    assert main([]) == 0
    assert "reconforge" in capsys.readouterr().out


def test_configuration_cli_workflow(tmp_path, capsys):
    path = tmp_path / "config.ini"
    assert main(["--config", str(path), "config", "init"]) == 0
    assert path.exists()
    assert main(["--config", str(path), "config", "validate"]) == 0
    assert "valid" in capsys.readouterr().out


def test_xml_import_report_and_history_workflow(tmp_path, capsys):
    config = tmp_path / "config.ini"
    config.write_text(
        "[general]\n"
        f"output_directory = {tmp_path / 'reports'}\n"
        f"database_path = {tmp_path / 'history.sqlite3'}\n\n"
        "[scope]\ntargets = 127.0.0.1\nrequire_confirmation = true\n\n"
        "[network]\nenabled = true\n\n[web]\nenabled = true\n"
    )
    fixture = "tests/fixtures/sample_scan.xml"
    assert main(["--config", str(config), "analyze", "--input", fixture, "--format", "json"]) == 0
    assert list((tmp_path / "reports").glob("reconforge-*.json"))
    output = capsys.readouterr().out
    assert "Report written" in output
    assert main(["--config", str(config), "history"]) == 0
    assert "nmap-import" in capsys.readouterr().out


def test_quiet_mode_suppresses_nonessential_history_output(tmp_path, capsys):
    config = tmp_path / "config.ini"
    config.write_text(
        "[general]\n"
        f"database_path = {tmp_path / 'history.sqlite3'}\n"
        "[scope]\ntargets = 127.0.0.1\n"
    )
    assert main(["--config", str(config), "--quiet", "history"]) == 0
    assert capsys.readouterr().out == ""


def test_analyze_returns_nonzero_and_saves_partial_on_http_error(tmp_path):
    config = tmp_path / "config.ini"
    config.write_text(
        "[general]\n"
        f"output_directory = {tmp_path / 'reports'}\n"
        f"database_path = {tmp_path / 'history.sqlite3'}\n"
        "[scope]\ntargets = example.test\n"
    )
    inspection = HttpInspectionResult(
        url="https://example.test/", error="connection timed out"
    )
    with patch("reconforge.cli.inspect_http_url", return_value=inspection):
        exit_code = main(
            [
                "--config", str(config), "analyze", "--input",
                "tests/fixtures/sample_scan.xml", "--http", "--yes",
                "--url", "https://example.test/",
            ]
        )
    assert exit_code == 1
    from reconforge.storage.database import Database

    scan = Database(tmp_path / "history.sqlite3").get_scan(
        Database(tmp_path / "history.sqlite3").list_scans()[0]["scan_id"]
    )
    assert scan.status == "partial"
    assert scan.metadata["operational_errors"][0]["error"] == "connection timed out"


def test_web_returns_nonzero_for_tls_operational_error(tmp_path, capsys):
    config = tmp_path / "config.ini"
    config.write_text(
        "[general]\n"
        f"database_path = {tmp_path / 'history.sqlite3'}\n"
        "[scope]\ntargets = example.test\n"
    )
    inspection = HttpInspectionResult(
        url="https://example.test/",
        final_url="https://example.test/",
        status_code=200,
    )
    tls = TLSInspectionResult(
        host="example.test", port=443, error="TLS handshake failed"
    )
    with (
        patch("reconforge.cli.inspect_http_url", return_value=inspection),
        patch("reconforge.cli.inspect_tls", return_value=tls),
    ):
        exit_code = main(
            [
                "--config", str(config), "web", "--url",
                "https://example.test/", "--tls", "--yes",
            ]
        )
    assert exit_code == 1
    assert "TLS inspection warning" in capsys.readouterr().err


def test_keyboard_interrupt_has_consistent_exit_code(monkeypatch, capsys):
    monkeypatch.setattr("reconforge.cli._run", lambda _args: (_ for _ in ()).throw(KeyboardInterrupt))
    assert main(["history"]) == 130
    assert "interrupted" in capsys.readouterr().err


def test_cli_core_engine_nmap_share_persistent_scope(tmp_path, capsys):
    config = tmp_path / "config.ini"
    config.write_text(
        "[general]\n"
        f"database_path = {tmp_path / 'history.sqlite3'}\n"
        "[scope]\ntargets = 127.0.0.1\n"
    )
    nmap_xml = (
        '<nmaprun scanner="nmap"><host><status state="up"/>'
        '<address addr="127.0.0.1" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="80"><state state="open"/>'
        '<service name="http"/></port></ports></host></nmaprun>'
    )
    calls = [
        SimpleNamespace(stdout="Nmap version 7.95", stderr=""),
        SimpleNamespace(stdout=nmap_xml, stderr=""),
    ]
    with (
        patch("reconforge.integrations.nmap.shutil.which", return_value="/usr/bin/nmap"),
        patch("reconforge.integrations.nmap.subprocess.run", side_effect=calls) as run,
    ):
        exit_code = main(
            [
                "--config", str(config), "scan", "--target", "127.0.0.1",
                "--yes",
            ]
        )

    assert exit_code == 0
    assert "completed" in capsys.readouterr().out
    assert run.call_count == 2
    assert run.call_args.args[0][-1] == "127.0.0.1"

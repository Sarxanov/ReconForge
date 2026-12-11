from types import SimpleNamespace
from unittest.mock import patch

import pytest

from reconforge.cli import main
from reconforge.core.models import ScanResult
from reconforge.http_inspector import HttpInspectionResult
from reconforge.modules.web.tls import TLSInspectionResult


def test_version_and_python_module_help(capsys):
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert "3.0.0" in capsys.readouterr().out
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
    monkeypatch.setattr(
        "reconforge.cli._run_assessment",
        lambda _args: (_ for _ in ()).throw(KeyboardInterrupt),
    )
    assert main(["-dns", "example.test", "--yes"]) == 130
    assert "interrupted" in capsys.readouterr().err


def test_cli_orchestrator_nmap_flow_needs_no_target_config(tmp_path, capsys):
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
                "-scan",
                "127.0.0.1",
                "--yes",
                "--database",
                str(tmp_path / "history.sqlite3"),
                "--output-dir",
                str(tmp_path / "reports"),
            ]
        )

    assert exit_code == 0
    assert "completed" in capsys.readouterr().out
    assert run.call_count == 2
    assert run.call_args.args[0][-1] == "127.0.0.1"
    assert len(list((tmp_path / "reports").glob("reconforge-*.md"))) == 1
    assert len(list((tmp_path / "reports").glob("reconforge-*.html"))) == 1
    assert len(list((tmp_path / "reports").glob("reconforge-*.json"))) == 1


def test_cli_parser_accepts_all_flags_and_combined_positional_target():
    from reconforge.cli import build_parser

    parser = build_parser()
    parsed = parser.parse_args(["-scan", "-web", "lab.example.test"])
    assert parsed.target == "lab.example.test"
    assert parsed.scan and parsed.web
    assert not parsed.A

    for module in ("scan", "web", "dns", "tls", "osint", "vuln", "map"):
        parsed = parser.parse_args([f"-{module}", "192.0.2.10"])
        assert parsed.target == "192.0.2.10"
        assert getattr(parsed, module)


def test_full_assessment_takes_precedence_over_individual_flags():
    from reconforge.cli import _select_modules, build_parser
    from reconforge.core.orchestrator import MODULES

    parsed = build_parser().parse_args(["-A", "-web", "-dns", "example.test"])
    assert _select_modules(parsed) == list(MODULES)


def test_combined_cli_flags_are_forwarded_to_orchestrator(
    tmp_path, monkeypatch, capsys
):
    from reconforge.core.models import ModuleResult, ReportMetadata, ScanResult

    calls = {}

    class CapturingOrchestrator:
        def __init__(self, *_args, **_kwargs):
            pass

        def run(self, target, modules, **kwargs):
            calls["target"] = target
            calls["modules"] = modules
            calls["confirmed"] = kwargs["confirmed"]
            return ScanResult(
                targets=[target],
                status="completed",
                module_results=[
                    ModuleResult("dns", "completed"),
                    ModuleResult("web", "completed"),
                ],
                report_metadata=[
                    ReportMetadata("json", str(tmp_path / "report.json"))
                ],
            )

    monkeypatch.setattr(
        "reconforge.cli.AssessmentOrchestrator", CapturingOrchestrator
    )
    assert main(
        [
            "-dns",
            "-web",
            "lab.example.test",
            "--yes",
            "--database",
            str(tmp_path / "history.sqlite3"),
        ]
    ) == 0
    assert calls == {
        "target": "lab.example.test",
        "modules": ["web", "dns"],
        "confirmed": True,
    }
    assert "Assessment" in capsys.readouterr().out


def test_web_url_targets_are_supported_without_printing_query_values(
    tmp_path, monkeypatch, capsys
):
    calls = {}

    class CapturingOrchestrator:
        def __init__(self, *_args, **_kwargs):
            pass

        def run(self, target, modules, **_kwargs):
            calls["target"] = target
            calls["modules"] = modules
            return ScanResult(
                targets=[target.split("?", 1)[0]],
                status="completed",
                module_results=[],
            )

    monkeypatch.setattr(
        "reconforge.cli.AssessmentOrchestrator", CapturingOrchestrator
    )
    target = "http://127.0.0.1/path?api_token=private"
    assert main(
        [
            "-web",
            target,
            "--yes",
            "--database",
            str(tmp_path / "history.sqlite3"),
        ]
    ) == 0
    output = capsys.readouterr().out
    assert calls == {"target": target, "modules": ["web"]}
    assert "private" not in output
    assert "http://127.0.0.1/path" in output
    assert (
        main(
            [
                "-scan",
                target,
                "--yes",
                "--database",
                str(tmp_path / "history.sqlite3"),
            ]
        )
        == 2
    )
    assert "only be used with the web and TLS modules" in capsys.readouterr().err


def test_cli_requires_target_and_rejects_malformed_target(tmp_path, capsys):
    assert main(["-dns", "--database", str(tmp_path / "history.sqlite3")]) == 2
    assert "positional target is required" in capsys.readouterr().err
    assert (
        main(
            [
                "-dns",
                "not a valid target ???",
                "--yes",
                "--database",
                str(tmp_path / "history.sqlite3"),
            ]
        )
        == 2
    )
    assert "Invalid hostname" in capsys.readouterr().err
    assert (
        main(
            [
                "-scan",
                "192.0.2.0/24",
                "--yes",
                "--database",
                str(tmp_path / "history.sqlite3"),
            ]
        )
        == 2
    )
    assert "not a CIDR" in capsys.readouterr().err


def test_no_module_selection_prints_concise_usage(capsys):
    assert main(["example.test"]) == 0
    output = capsys.readouterr().out
    assert "Choose one or more module flags" in output


def test_legacy_nmap_target_option_is_removed():
    from reconforge.cli import build_maintenance_parser

    with pytest.raises(SystemExit) as exc:
        build_maintenance_parser().parse_args(["scan", "--target", "127.0.0.1"])
    assert exc.value.code == 2


def test_new_cli_uses_only_general_optional_configuration(tmp_path, capsys):
    from reconforge.cli import _assessment_paths, build_parser

    preferences = tmp_path / "preferences.ini"
    preferences.write_text(
        "[general]\n"
        f"output_directory = {tmp_path / 'configured-reports'}\n"
        f"database_path = {tmp_path / 'configured-history.sqlite3'}\n"
        "[scope]\ntargets = invalid legacy target ???\n"
    )
    args = build_parser().parse_args(
        ["-osint", "example.test", "--yes", "--config", str(preferences)]
    )
    assert _assessment_paths(args) == (
        str(tmp_path / "configured-reports"),
        str(tmp_path / "configured-history.sqlite3"),
    )
    assert main(
        [
            "-osint",
            "example.test",
            "--yes",
            "--config",
            str(preferences),
        ]
    ) == 1
    output = capsys.readouterr().out
    assert "osint: unavailable" in output
    assert (tmp_path / "configured-reports").is_dir()
    assert (tmp_path / "configured-history.sqlite3").is_file()

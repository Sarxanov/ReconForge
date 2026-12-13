import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from reconforge.cli import main
from reconforge.config import Config, FfufSettings, KatanaSettings
from reconforge.core.models import Asset, Host, Port, ScanResult
from reconforge.core.observation_details import format_observation_details
from reconforge.core.orchestrator import AssessmentOrchestrator, WebModuleBatch
from reconforge.core.scope import ScopeManager
from reconforge.http_inspector import HttpInspectionResult
from reconforge.integrations.tool_adapter import HttpxToolAdapter, ToolBinaryMismatchError
from reconforge.modules.web.tools import (
    FfufAdapter,
    HttpxAdapter,
    KatanaAdapter,
    parse_ffuf_json,
    parse_httpx_jsonl,
    parse_katana_jsonl,
    run_web_tools,
)
from reconforge.reporter import generate_report
from reconforge.reporting.html import generate_html_report
from reconforge.reporting.json_report import generate_json_report
from reconforge.storage.database import Database

FIXTURES = Path(__file__).parent / "fixtures"


def fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _resolved(value):
    return SimpleNamespace(
        requested=value,
        addresses=("127.0.0.1",),
        hostname="example.test",
    )


def test_httpx_parser_extracts_fields_redacts_secrets_and_handles_malformed():
    parsed = parse_httpx_jsonl(fixture("web_httpx.jsonl"))

    assert parsed.status == "completed"
    assert len(parsed.records) == 3
    first = parsed.records[0]
    assert first["url"] == "https://example.test/"
    assert first["status_code"] == 200
    assert first["title"] == "Example Portal"
    assert first["server"] == "nginx/1.25.4"
    assert first["technologies"] == ["Nginx:1.25.4", "Bootstrap"]

    second = parsed.records[1]
    assert second["status_code"] == 302
    assert second["server"] == "caddy"
    assert second["technologies"] == ["Caddy:2.7.6"]
    assert "fixture-secret" not in second["url"]
    assert "redacted" in second["url"].lower()

    malformed = parse_httpx_jsonl(fixture("web_httpx_malformed.jsonl"))
    assert malformed.status == "no_data"
    assert len(malformed.errors) == 3
    assert parse_httpx_jsonl("").status == "no_data"


def test_katana_parser_extracts_crawled_urls_and_handles_malformed():
    parsed = parse_katana_jsonl(fixture("web_katana.jsonl"))

    assert parsed.status == "completed"
    assert len(parsed.records) == 3
    assert parsed.records[0]["method"] == "GET"
    assert "fixture-secret" not in parsed.records[0]["url"]
    assert parsed.records[0]["source_url"] == "https://example.test/"
    assert parsed.records[1]["method"] == "POST"
    assert parsed.records[1]["content_type"] == "application/json"

    malformed = parse_katana_jsonl(fixture("web_httpx_malformed.jsonl"))
    assert malformed.status == "no_data"
    assert len(malformed.errors) == 3
    assert parse_katana_jsonl("").status == "no_data"


def test_ffuf_parser_extracts_content_discovery_and_rejects_bad_json():
    parsed = parse_ffuf_json(fixture("web_ffuf.json"))

    assert parsed.status == "completed"
    assert len(parsed.records) == 3
    assert parsed.records[0]["input"] == "admin"
    assert parsed.records[0]["status_code"] == 302
    assert parsed.records[0]["length"] == 180
    assert "fixture-secret" not in parsed.records[0]["redirect_location"]
    assert parsed.records[1]["url"] == "https://example.test/robots.txt"

    assert parse_ffuf_json("").status == "no_data"
    assert parse_ffuf_json("{bad").status == "failed"
    assert parse_ffuf_json("[]").status == "failed"


def test_httpx_binary_detection_rejects_python_httpx_cli_without_probing():
    scope = ScopeManager(["example.test"])
    adapter = HttpxToolAdapter(
        scope=scope,
        active=True,
        authorized=True,
    )
    python_version = SimpleNamespace(
        returncode=0,
        stdout="httpx, version 0.27.2\n",
        stderr="",
    )
    with (
        patch.object(ScopeManager, "resolve_url", side_effect=lambda u: _resolved(u)),
        patch.object(ScopeManager, "validate_resolved", return_value=None),
        patch(
            "reconforge.integrations.tool_adapter.shutil.which",
            return_value="/usr/local/bin/httpx",
        ),
        patch(
            "reconforge.integrations.tool_adapter._path_executables",
            return_value=["/usr/local/bin/httpx"],
        ),
        patch(
            "reconforge.integrations.tool_adapter.subprocess.run",
            return_value=python_version,
        ) as run,
    ):
        status = adapter.status()
        assert status.installed is False
        assert "wrong binary" in status.version

        command = adapter.build_command(
            ["https://example.test/"], ["-silent", "-json"], stdin_targets=True
        )
        execution = adapter.run(command, 10.0, input_text="https://example.test/\n")

    assert execution.status == "skipped"
    assert execution.evidence is not None
    assert execution.evidence.evidence_type == "tool_audit"
    assert "ProjectDiscovery" in execution.error
    # Only version checks ran; httpx -json never executed
    assert all("-version" in call.args[0] for call in run.call_args_list)


def test_httpx_binary_detection_selects_projectdiscovery_candidate_on_path():
    scope = ScopeManager(["example.test"])
    adapter = HttpxToolAdapter(
        scope=scope,
        active=True,
        authorized=True,
    )
    responses = [
        SimpleNamespace(returncode=2, stdout="", stderr="No such option: -version"),
        SimpleNamespace(
            returncode=0, stdout="", stderr="[INF] Current Version: v1.6.8\n"
        ),
    ]
    with (
        patch(
            "reconforge.integrations.tool_adapter.shutil.which",
            return_value="/usr/local/bin/httpx",
        ),
        patch(
            "reconforge.integrations.tool_adapter._path_executables",
            return_value=["/usr/local/bin/httpx", "/opt/pd/bin/httpx"],
        ),
        patch(
            "reconforge.integrations.tool_adapter.subprocess.run",
            side_effect=responses,
        ),
    ):
        version = adapter.get_version()

    assert "v1.6.8" in version
    assert adapter.executable == "/opt/pd/bin/httpx"


def test_web_tool_config_defaults_and_bounds(tmp_path):
    missing = tmp_path / "missing.ini"
    assert Config.load_katana_settings(missing) == KatanaSettings()
    assert Config.load_ffuf_settings(missing) == FfufSettings()

    cfg = tmp_path / "tools.ini"
    cfg.write_text(
        "[tool.httpx]\ntimeout = 25\nthreads = 4\nrate_limit = 8\n\n"
        "[tool.katana]\ntimeout = 40\nthreads = 3\nrate_limit = 6\ndepth = 3\ntime_limit = 20\n\n"
        "[tool.ffuf]\ntimeout = 45\nthreads = 4\nrate_limit = 12\n"
        "wordlist = /tmp/words.txt\nfilter_codes = 403,404\nfilter_size = 0\n"
        "filter_words = 10\nfilter_lines = 2\nauto_calibrate = true\n"
    )
    assert Config.load_tool_settings("httpx", cfg).rate_limit == 8
    katana = Config.load_katana_settings(cfg)
    assert katana.depth == 3 and katana.time_limit == 20
    ffuf = Config.load_ffuf_settings(cfg)
    assert ffuf.wordlist == "/tmp/words.txt"
    assert ffuf.filter_codes == "403,404"
    assert ffuf.auto_calibrate is True

    bad = tmp_path / "bad.ini"
    bad.write_text("[tool.katana]\ndepth = 99\n")
    with pytest.raises(ValueError):
        Config.load_katana_settings(bad)
    bad.write_text("[tool.ffuf]\nfilter_codes = 999\n")
    with pytest.raises(ValueError):
        Config.load_ffuf_settings(bad)


def test_httpx_katana_ffuf_adapters_enforce_scope_authorization_and_audit_evidence(tmp_path):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("admin\nrobots.txt\n", encoding="utf-8")
    cfg = tmp_path / "config.ini"
    cfg.write_text(
        "[tool.httpx]\ntimeout = 15\nthreads = 2\nrate_limit = 5\n"
        "[tool.katana]\ntimeout = 25\nthreads = 2\nrate_limit = 4\ndepth = 2\ntime_limit = 12\n"
        "[tool.ffuf]\ntimeout = 20\nthreads = 2\nrate_limit = 6\n"
        f"wordlist = {wordlist}\nfilter_codes = 404,429\nauto_calibrate = true\n"
    )
    scope = ScopeManager(["example.test", "app.example.test"])

    # Unauthorized calls must skip without invoking subprocess
    with patch("reconforge.integrations.tool_adapter.subprocess.run") as run:
        unauth = run_web_tools(
            ["https://example.test/"],
            scope,
            steps=("httpx", "katana", "ffuf"),
            authorized=False,
            config_path=cfg,
        )
    run.assert_not_called()
    assert [item.status for item in unauth] == ["skipped", "skipped", "skipped"]
    assert all(item.evidence[0].evidence_type == "tool_audit" for item in unauth)

    def fake_run(command, **kwargs):
        exe = Path(command[0]).name
        if exe == "httpx":
            if "-version" in command:
                return SimpleNamespace(returncode=0, stdout="[INF] Current Version: v1.6.8", stderr="")
            return SimpleNamespace(returncode=0, stdout=fixture("web_httpx.jsonl"), stderr="")
        if exe == "katana":
            if "-version" in command:
                return SimpleNamespace(returncode=0, stdout="katana version v1.1.0", stderr="")
            return SimpleNamespace(returncode=0, stdout=fixture("web_katana.jsonl"), stderr="")
        if exe == "ffuf":
            if "-V" in command:
                return SimpleNamespace(returncode=0, stdout="ffuf version 2.1.0", stderr="")
            out_path = Path(command[command.index("-o") + 1])
            out_path.write_text(fixture("web_ffuf.json"), encoding="utf-8")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError(f"Unexpected tool: {command}")

    with (
        patch.object(ScopeManager, "resolve_url", side_effect=lambda u: _resolved(u)),
        patch.object(ScopeManager, "validate_resolved", return_value=None),
        patch(
            "reconforge.integrations.tool_adapter.shutil.which",
            side_effect=lambda name: f"/tools/{name}",
        ),
        patch(
            "reconforge.integrations.tool_adapter._path_executables",
            side_effect=lambda name: [f"/tools/{name}"],
        ),
        patch(
            "reconforge.integrations.tool_adapter.subprocess.run",
            side_effect=fake_run,
        ) as run,
    ):
        results = run_web_tools(
            ["https://example.test/"],
            scope,
            steps=("httpx", "katana", "ffuf"),
            authorized=True,
            config_path=cfg,
        )

    assert [item.status for item in results] == ["completed", "completed", "completed"]
    httpx_res, katana_res, ffuf_res = results
    # Out-of-scope URLs discovered inside tool output are excluded
    assert httpx_res.out_of_scope_urls == ["https://outside.example.invalid/"]
    assert katana_res.out_of_scope_urls == ["https://outside.example.invalid/tracker.js"]
    assert ffuf_res.out_of_scope_urls == ["https://outside.example.invalid/external"]
    assert all("outside.example.invalid" not in r["url"] for r in httpx_res.records)
    assert all("outside.example.invalid" not in r["url"] for r in katana_res.records)
    assert all("outside.example.invalid" not in r["url"] for r in ffuf_res.records)

    # ffuf records both tool_audit and tool_output evidence
    assert {ev.evidence_type for ev in ffuf_res.evidence} == {"tool_audit", "tool_output"}
    # Verify conservative CLI flags forwarded
    commands = [call.args[0] for call in run.call_args_list if "-version" not in call.args[0] and "-V" not in call.args[0]]
    katana_cmd = next(cmd for cmd in commands if Path(cmd[0]).name == "katana")
    assert "-jsonl" in katana_cmd and "-d" in katana_cmd and "2" in katana_cmd
    assert "-ct" in katana_cmd and "12s" in katana_cmd
    ffuf_cmd = next(cmd for cmd in commands if Path(cmd[0]).name == "ffuf")
    assert "-of" in ffuf_cmd and "json" in ffuf_cmd
    assert "-rate" in ffuf_cmd and "6" in ffuf_cmd
    assert "-fc" in ffuf_cmd and "404,429" in ffuf_cmd
    assert "-ac" in ffuf_cmd
    assert ffuf_cmd[-2:] == ["-u", "https://example.test/FUZZ"]


def test_ffuf_requires_configured_wordlist(tmp_path):
    empty_cfg = tmp_path / "empty.ini"
    empty_cfg.write_text("[tool.ffuf]\nrate_limit = 5\n")
    res = FfufAdapter(empty_cfg, authorized=True).run(
        ["https://example.test/"], ScopeManager(["example.test"])
    )
    assert res.status == "skipped"
    assert "wordlist" in res.errors[0].lower()
    assert res.evidence[0].evidence_type == "tool_audit"


def test_orchestrator_step_isolation_persistence_and_reports(tmp_path):
    class NeverCalledInspect:
        name = "web.inspect"
        version = "test"
        description = "must not execute when only --httpx is requested"
        category = "web"

        def run(self, *_args, **_kwargs):
            raise AssertionError("HTTP inspector must not run unless -web was typed")

    from reconforge.core.registry import ModuleMetadata, ModuleRegistry

    registry = ModuleRegistry()
    registry.register(
        NeverCalledInspect(),
        metadata=ModuleMetadata(
            "web.inspect",
            "test",
            "must not execute unless -web was typed",
            supported_targets=("hostname", "ipv4", "ipv6", "http", "https"),
        ),
        aliases=("web",),
    )

    db = Database(tmp_path / "history.sqlite3")
    orchestrator = AssessmentOrchestrator(db, tmp_path / "reports", registry=registry)
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("admin\n", encoding="utf-8")
    cfg = tmp_path / "config.ini"
    cfg.write_text(f"[tool.ffuf]\nwordlist = {wordlist}\nfilter_codes = 404\n")

    def fake_run(command, **_kwargs):
        exe = Path(command[0]).name
        if exe == "httpx":
            if "-version" in command:
                return SimpleNamespace(returncode=0, stdout="[INF] Current Version: v1.6.8", stderr="")
            return SimpleNamespace(returncode=0, stdout=fixture("web_httpx.jsonl"), stderr="")
        if exe == "katana":
            if "-version" in command:
                return SimpleNamespace(returncode=0, stdout="katana version v1.1.0", stderr="")
            return SimpleNamespace(returncode=0, stdout=fixture("web_katana.jsonl"), stderr="")
        if exe == "ffuf":
            if "-V" in command:
                return SimpleNamespace(returncode=0, stdout="ffuf version 2.1.0", stderr="")
            out_path = Path(command[command.index("-o") + 1])
            out_path.write_text(fixture("web_ffuf.json"), encoding="utf-8")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError(f"Unexpected command: {command}")

    with (
        patch.object(ScopeManager, "resolve_url", side_effect=lambda u: _resolved(u)),
        patch.object(ScopeManager, "validate_resolved", return_value=None),
        patch(
            "reconforge.integrations.tool_adapter.shutil.which",
            side_effect=lambda name: f"/tools/{name}",
        ),
        patch(
            "reconforge.integrations.tool_adapter._path_executables",
            side_effect=lambda name: [f"/tools/{name}"],
        ),
        patch(
            "reconforge.integrations.tool_adapter.subprocess.run",
            side_effect=fake_run,
        ),
    ):
        result = orchestrator.run(
            "https://example.test/",
            ["web"],
            scope=ScopeManager(["example.test", "app.example.test"]),
            authorized=True,
            web_steps=("httpx", "katana", "ffuf"),
            config_path=cfg,
            source_assessment_id="prior-scan-1",
        )

    assert result.status == "completed"
    assert result.metadata["source_assessment_id"] == "prior-scan-1"
    assert result.metadata["web_tools"]["steps"] == ["httpx", "katana", "ffuf"]
    kinds = {obs.kind for obs in result.observations}
    assert {"web.httpx_fingerprint", "web.technology_hint", "web.crawled_url", "web.discovered_content"} <= kinds
    assert all(obs.evidence_ids for obs in result.observations)

    saved = db.get_scan(result.scan_id)
    assert saved.to_dict() == result.to_dict()

    # Observation detail formatting
    for obs in result.observations:
        details = format_observation_details(obs)
        assert details and details != "No structured details recorded."

    markdown = generate_report(result)
    html = generate_html_report(result)
    json_payload = json.loads(generate_json_report(result))
    assert "### Web Fingerprinting (httpx)" in markdown
    assert "### Web Crawling (katana)" in markdown
    assert "### Content Discovery (ffuf)" in markdown
    assert "outside.example.invalid" in markdown
    assert "Web fingerprinting (httpx)" in html
    assert "Web crawling (katana)" in html
    assert "Content discovery (ffuf)" in html
    assert json_payload["metadata"]["web_tools"]["steps"] == ["httpx", "katana", "ffuf"]


def test_html_report_escapes_untrusted_web_tool_output():
    scan = ScanResult(
        scan_id="xss-check",
        targets=["example.test"],
        metadata={
            "web_tools": {
                "steps": ["httpx", "katana", "ffuf"],
                "tools": {"httpx": {"status": "completed"}},
                "httpx": [
                    {
                        "url": "https://example.test/",
                        "status_code": 200,
                        "title": "<script>alert(1)</script>",
                        "server": "<img src=x onerror=alert(2)>",
                        "technologies": ["<b>Tech</b>"],
                    }
                ],
                "katana": [
                    {
                        "method": "GET",
                        "url": "https://example.test/?q=<svg/onload=alert(3)>",
                        "status_code": 200,
                        "source_url": "https://example.test/",
                    }
                ],
                "ffuf": [
                    {
                        "url": "https://example.test/test",
                        "input": "<script>ffuf</script>",
                        "status_code": 200,
                        "length": 10,
                        "redirect_location": "",
                    }
                ],
                "out_of_scope_urls": ["https://<script>bad</script>.test/"],
            }
        },
    )
    html = generate_html_report(scan)
    assert "<script>alert(1)</script>" not in html
    assert "<img src=x onerror=alert(2)>" not in html
    assert "<svg/onload=alert(3)>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_cli_dry_run_step_isolation_and_from_assessment_reuse(tmp_path, capsys):
    db_path = tmp_path / "history.sqlite3"
    db = Database(db_path)
    prior = ScanResult(
        scan_id="saved-prior-001",
        scan_type="assessment",
        status="completed",
        targets=["example.test"],
        hosts=[
            Host(
                "127.0.0.1",
                state="up",
                hostnames=["example.test", "outofscope.invalid"],
                ports=[
                    Port(8443, "tcp", "open", "https"),
                    Port(8080, "tcp", "open", "http"),
                    Port(22, "tcp", "open", "ssh"),
                ],
            )
        ],
        assets=[Asset("127.0.0.1", "127.0.0.1", hostname="example.test", asset_type="host")],
    )
    db.save_scan(prior)

    cfg = tmp_path / "config.ini"
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("admin\n", encoding="utf-8")
    cfg.write_text(
        "[general]\n"
        f"database_path = {db_path}\n"
        f"output_directory = {tmp_path / 'reports'}\n"
        "[tool.katana]\ndepth = 3\ntime_limit = 25\n"
        f"[tool.ffuf]\nwordlist = {wordlist}\nrate_limit = 7\nfilter_codes = 404\n"
    )

    # Active web tool dry-run requires --authorized
    assert main(["--config", str(cfg), "--httpx", "--dry-run", "--from-assessment", "saved-prior-001"]) == 2
    assert "--authorized" in capsys.readouterr().err

    with (
        patch(
            "reconforge.integrations.tool_adapter.shutil.which",
            side_effect=lambda name: f"/tools/{name}",
        ),
        patch(
            "reconforge.integrations.tool_adapter._path_executables",
            side_effect=lambda name: [f"/tools/{name}"],
        ),
        patch("reconforge.integrations.tool_adapter.subprocess.run") as run,
    ):
        exit_code = main(
            [
                "--config",
                str(cfg),
                "--katana",
                "--ffuf",
                "--from-assessment",
                "saved-prior-001",
                "--authorized",
                "--dry-run",
            ]
        )

    assert exit_code == 0
    run.assert_not_called()
    output = capsys.readouterr().out
    assert "/tools/katana" in output
    assert "/tools/ffuf" in output
    assert "httpx" not in output  # Step isolation: only typed flags run
    assert "in-process HTTP inspection" not in output
    assert "https://example.test:8443/FUZZ" in output
    assert "http://example.test:8080/FUZZ" in output
    assert "outofscope.invalid" not in output

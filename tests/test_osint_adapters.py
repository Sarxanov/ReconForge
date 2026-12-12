import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from reconforge.config import Config, ToolSettings
from reconforge.core.exceptions import ScopeError
from reconforge.core.orchestrator import AssessmentOrchestrator
from reconforge.core.scope import ScopeManager
from reconforge.modules.osint.module import OSINTModule
from reconforge.modules.osint.provider import (
    CrtShProvider,
    DnsxProvider,
    OSINTProviderResult,
    SubfinderProvider,
    TheHarvesterProvider,
    parse_crtsh_json,
    parse_dnsx_jsonl,
    parse_subfinder_jsonl,
    parse_theharvester_json,
)
from reconforge.reporter import generate_report
from reconforge.storage.database import Database

FIXTURES = Path(__file__).parent / "fixtures"


def fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


def test_subfinder_parser_deduplicates_names_and_handles_malformed_rows():
    parsed = parse_subfinder_jsonl(fixture("osint_subfinder.jsonl"), "example.test")

    assert parsed.status == "completed"
    assert [
        item["value"]["name"] for item in parsed.observations
    ] == ["api.example.test", "www.example.test"]
    malformed = parse_subfinder_jsonl(
        fixture("osint_malformed.jsonl"), "example.test"
    )
    assert malformed.status == "no_data"
    assert len(malformed.errors) == 2
    assert parse_subfinder_jsonl("", "example.test").status == "no_data"


def test_crtsh_parser_handles_json_empty_and_malformed_output():
    parsed = parse_crtsh_json(fixture("osint_crtsh.json"), "example.test")

    assert parsed.status == "completed"
    names = {
        item["value"]["name"]
        for item in parsed.observations
        if item["kind"] == "osint.certificate_name"
    }
    assert names == {
        "example.test",
        "mail.example.test",
        "outside.example.invalid",
        "www.example.test",
    }
    assert parse_crtsh_json("[]", "example.test").status == "no_data"
    assert parse_crtsh_json("{", "example.test").status == "failed"


def test_theharvester_parser_extracts_deduplicated_hosts_and_emails():
    parsed = parse_theharvester_json(
        fixture("osint_theharvester.json"), "example.test"
    )

    assert parsed.status == "completed"
    assert {
        item["value"]["email"]
        for item in parsed.observations
        if item["kind"] == "osint.email"
    } == {"security@example.test"}
    assert {
        item["value"]["name"]
        for item in parsed.observations
        if item["kind"] == "osint.discovered_name"
    } == {"api.example.test", "www.example.test"}
    assert parse_theharvester_json("", "example.test").status == "no_data"
    assert parse_theharvester_json("not-json", "example.test").errors


def test_dnsx_parser_extracts_and_deduplicates_records():
    parsed = parse_dnsx_jsonl(fixture("osint_dnsx.jsonl"))

    assert parsed.status == "completed"
    assert len(parsed.observations) == 3
    assert parse_dnsx_jsonl("").status == "no_data"
    malformed = parse_dnsx_jsonl(fixture("osint_malformed.jsonl"))
    assert malformed.status == "no_data"
    assert malformed.errors


def test_crtsh_provider_uses_configured_timeout_and_scoped_query(tmp_path):
    config_path = tmp_path / "config.ini"
    config_path.write_text("[tool.crtsh]\ntimeout = 7\n")
    response = MagicMock()
    response.read.return_value = fixture("osint_crtsh.json").encode()
    response.__enter__.return_value = response
    scope = ScopeManager(["example.test"])
    with patch(
        "reconforge.modules.osint.provider.urlopen", return_value=response
    ) as open_url:
        result = CrtShProvider(config_path).run("example.test", scope)

    assert result.status == "completed"
    assert result.evidence[0].provenance["scope_decision"] == "in_scope"
    assert open_url.call_args.kwargs["timeout"] == 7
    assert "output=json" in open_url.call_args.args[0].full_url


def test_crtsh_records_failed_request_as_audit_evidence():
    with patch(
        "reconforge.modules.osint.provider.urlopen",
        side_effect=TimeoutError("request timed out"),
    ):
        result = CrtShProvider().run(
            "example.test", ScopeManager(["example.test"])
        )

    assert result.status == "failed"
    assert result.evidence[0].provenance["status"] == "failed"
    assert result.evidence[0].provenance["scope_decision"] == "in_scope"
    assert "request timed out" in result.evidence[0].value


def test_subfinder_uses_documented_passive_json_flags_and_tool_settings(tmp_path):
    config_path = tmp_path / "config.ini"
    config_path.write_text(
        "[tool.subfinder]\ntimeout = 15\nthreads = 3\nrate_limit = 4\n"
    )
    responses = [
        SimpleNamespace(returncode=0, stdout="subfinder version 2.6.0", stderr=""),
        SimpleNamespace(
            returncode=0, stdout=fixture("osint_subfinder.jsonl"), stderr=""
        ),
    ]
    with (
        patch(
            "reconforge.integrations.tool_adapter.shutil.which",
            return_value="/tools/subfinder",
        ),
        patch(
            "reconforge.integrations.tool_adapter.subprocess.run",
            side_effect=responses,
        ) as run,
    ):
        result = SubfinderProvider(config_path).run(
            "example.test", ScopeManager(["example.test"])
        )

    command = run.call_args.args[0]
    assert command == [
        "/tools/subfinder",
        "-silent",
        "-json",
        "-rl",
        "4",
        "-timeout",
        "15",
        "-d",
        "example.test",
    ]
    assert run.call_args.kwargs["shell"] is False
    assert result.status == "completed"
    assert result.evidence


def test_theharvester_reads_json_file_output_without_network_in_test(tmp_path):
    config_path = tmp_path / "config.ini"
    config_path.write_text("[tool.theharvester]\ntimeout = 20\nthreads = 2\n")
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        if "-h" in command:
            return SimpleNamespace(
                returncode=0, stdout="theHarvester fixture version", stderr=""
            )
        prefix = Path(command[command.index("-f") + 1])
        Path(str(prefix) + ".json").write_text(
            fixture("osint_theharvester.json"), encoding="utf-8"
        )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with (
        patch(
            "reconforge.integrations.tool_adapter.shutil.which",
            return_value="/tools/theHarvester",
        ),
        patch(
            "reconforge.integrations.tool_adapter.subprocess.run",
            side_effect=fake_run,
        ),
    ):
        result = TheHarvesterProvider(config_path).run(
            "example.test", ScopeManager(["example.test"])
        )

    assert result.status == "completed"
    assert len(result.evidence) == 2
    assert "--source-workers" in calls[-1][0]
    assert calls[-1][1]["shell"] is False
    assert {
        item["value"]["email"]
        for item in result.observations
        if item["kind"] == "osint.email"
    } == {"security@example.test"}


def test_dnsx_uses_only_scope_checked_stdin_names_and_configured_limits(tmp_path):
    config_path = tmp_path / "config.ini"
    config_path.write_text(
        "[tool.dnsx]\ntimeout = 8\nthreads = 2\nrate_limit = 6\n"
    )
    responses = [
        SimpleNamespace(returncode=0, stdout="dnsx version 1.2.0", stderr=""),
        SimpleNamespace(returncode=0, stdout=fixture("osint_dnsx.jsonl"), stderr=""),
    ]
    with (
        patch(
            "reconforge.integrations.tool_adapter.shutil.which",
            return_value="/tools/dnsx",
        ),
        patch(
            "reconforge.integrations.tool_adapter.subprocess.run",
            side_effect=responses,
        ) as run,
    ):
        result = DnsxProvider(config_path).run(
            ["example.test", "api.example.test"],
            ScopeManager(["example.test", "api.example.test"]),
        )

    command = run.call_args.args[0]
    assert command[:7] == [
        "/tools/dnsx",
        "-silent",
        "-json",
        "-a",
        "-aaaa",
        "-cname",
        "-t",
    ]
    assert "-rl" in command and "6" in command
    assert "-timeout" in command and "8s" in command
    assert run.call_args.kwargs["input"] == "example.test\napi.example.test\n"
    assert result.status == "completed"


def test_osint_scope_filters_names_before_dnsx_and_reports_rejections(tmp_path):
    class Discovery:
        name = "fixture-discovery"

        def run(self, _target, _scope, *, timeout):
            return OSINTProviderResult(
                self.name,
                "completed",
                observations=[
                    {
                        "kind": "osint.discovered_name",
                        "value": {"name": "api.example.test", "source": self.name},
                    },
                    {
                        "kind": "osint.discovered_name",
                        "value": {"name": "outside.example.invalid", "source": self.name},
                    },
                ],
            )

    class DNSFixture:
        def __init__(self):
            self.targets = []

        def run(self, targets, _scope, *, timeout):
            self.targets = targets
            return parse_dnsx_jsonl(fixture("osint_dnsx.jsonl"))

    resolver = DNSFixture()
    scope = ScopeManager(["example.test", "api.example.test"])
    result = OSINTModule([Discovery()], dnsx_provider=resolver).run(
        "example.test", scope, confirmed=True
    )

    assert resolver.targets == ["api.example.test", "example.test"]
    assert result.out_of_scope_names == ["outside.example.invalid"]
    assert result.out_of_scope_addresses == ["192.0.2.10", "2001:db8::10"]
    assert {asset.address for asset in result.assets} == {
        "api.example.test",
        "example.test",
    }
    rejected = [
        item
        for item in result.providers[0].observations
        if item["value"]["name"] == "outside.example.invalid"
    ]
    assert rejected[0]["value"]["scope_decision"] == "out_of_scope"

    orchestrator = AssessmentOrchestrator(Database(tmp_path / "history.sqlite3"))
    normalized = orchestrator._normalize_payload_legacy(
        "osint", result, result.target, "fixture-assessment"
    )
    assert {
        asset.address for asset in normalized.assets if asset.asset_type == "domain"
    } == {"api.example.test", "example.test"}
    assert normalized.metadata["osint"]["out_of_scope_names"] == [
        "outside.example.invalid"
    ]
    report = generate_report(normalized)
    assert "## Passive OSINT Collection" in report
    assert "fixture-discovery" in report
    assert "outside.example.invalid" in report


def test_osint_requires_a_scoped_domain_name():
    with pytest.raises(ScopeError, match="requires a scoped domain name"):
        OSINTModule(providers=[], dnsx_provider=object()).run(
            "192.0.2.10",
            ScopeManager(["192.0.2.10"]),
            confirmed=True,
        )


def test_osint_dry_run_prints_provider_commands_without_network_or_subprocess(
    capsys,
):
    with (
        patch("reconforge.modules.osint.provider.urlopen") as open_url,
        patch("reconforge.integrations.tool_adapter.subprocess.run") as run,
    ):
        OSINTModule(dry_run=True).run(
            "example.test", ScopeManager(["example.test"]), confirmed=True
        )

    commands = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(commands) == 4
    assert commands[0][0] == "GET"
    assert "output=json" in commands[0][1]
    assert commands[1][0].endswith("subfinder")
    open_url.assert_not_called()
    run.assert_not_called()


def test_tool_settings_defaults_and_invalid_values(tmp_path):
    assert Config.load_tool_settings("subfinder", tmp_path / "missing.ini") == ToolSettings()
    assert Config.load_tool_settings("crtsh", tmp_path / "missing.ini").timeout == 10
    assert Config.load_tool_settings(
        "theHarvester", tmp_path / "missing.ini"
    ).threads == 2
    invalid = tmp_path / "invalid.ini"
    invalid.write_text("[tool.dnsx]\nrate_limit = 0\n")
    with pytest.raises(ValueError):
        Config.load_tool_settings("dnsx", invalid)

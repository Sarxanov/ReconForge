import json
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from reconforge.config import Config, ToolSettings
from reconforge.core.exceptions import ConfigurationError
from reconforge.core.scope import ScopeManager
from reconforge.integrations.tool_adapter import (
    ToolAdapter,
    ToolAdapterError,
    ToolScopeError,
)


@pytest.fixture
def scope():
    return ScopeManager(["127.0.0.1"])


def adapter(scope, **kwargs):
    return ToolAdapter(
        "fixture-tool",
        install_hint="Install fixture-tool from the test fixture.",
        scope=scope,
        settings=ToolSettings(timeout=12, threads=2, rate_limit=3),
        **kwargs,
    )


def test_build_command_requires_scope_and_confirmation(scope):
    tool = adapter(scope, active=True, authorized=True)

    assert tool.build_command("127.0.0.1", ["--threads", "2"]) == [
        "fixture-tool",
        "--threads",
        "2",
        "127.0.0.1",
    ]

    active = adapter(scope, active=True)
    with pytest.raises(ToolScopeError, match="--authorized"):
        active.build_command("127.0.0.1")
    assert json.loads(active.audit_evidence[0].value)["scope_decision"].startswith(
        "in_scope"
    )


def test_run_rejects_commands_not_built_by_this_adapter(scope):
    tool = adapter(scope)

    with pytest.raises(ToolAdapterError, match="not built"):
        tool.run(["fixture-tool", "127.0.0.1"])


@pytest.mark.parametrize(
    "target",
    [
        "",
        "-flag",
        "127.0.0.1 ",
        "127.0.0.1;id",
        "127.0.0.1*",
        "bad\nhost",
        "198.51.100.1",
    ],
)
def test_invalid_or_out_of_scope_target_never_builds_command(scope, target):
    tool = adapter(scope, authorized=True)

    with pytest.raises(ToolScopeError):
        tool.build_command(target)
    assert not tool._built_commands
    assert tool.audit_evidence[-1].provenance["status"] == "skipped"


def test_run_uses_argv_shell_false_and_records_audit(scope):
    tool = adapter(scope, authorized=True)
    command = tool.build_command("127.0.0.1", ["--quiet"])
    calls = [
        SimpleNamespace(returncode=0, stdout="fixture-tool 1.2", stderr=""),
        SimpleNamespace(returncode=0, stdout="result", stderr=""),
    ]
    with (
        patch(
            "reconforge.integrations.tool_adapter.shutil.which",
            return_value="/tools/fixture-tool",
        ),
        patch(
            "reconforge.integrations.tool_adapter.subprocess.run", side_effect=calls
        ) as run,
    ):
        result = tool.run(command)

    assert result.status == "completed"
    assert result.stdout == "result"
    assert run.call_args.kwargs["shell"] is False
    assert run.call_args.kwargs["timeout"] == 12
    audit = json.loads(result.evidence.value)
    assert audit["tool"] == "fixture-tool"
    assert audit["version"] == "fixture-tool 1.2"
    assert audit["arguments"] == command
    assert audit["scope_decision"].find("authorized") >= 0
    assert audit["timestamp"]
    assert audit["output_sha256"]


def test_missing_tool_is_skipped_without_subprocess(scope):
    tool = adapter(scope)
    command = tool.build_command("127.0.0.1")
    with (
        patch("reconforge.integrations.tool_adapter.shutil.which", return_value=None),
        patch("reconforge.integrations.tool_adapter.subprocess.run") as run,
    ):
        result = tool.run(command)

    assert result.status == "skipped"
    assert result.error == "tool not installed: fixture-tool"
    run.assert_not_called()


def test_timeout_and_nonzero_exit_are_reported_without_raising(scope):
    timeout_tool = adapter(scope)
    timeout_command = timeout_tool.build_command("127.0.0.1")
    with (
        patch(
            "reconforge.integrations.tool_adapter.shutil.which",
            return_value="/tools/fixture-tool",
        ),
        patch(
            "reconforge.integrations.tool_adapter.subprocess.run",
            side_effect=[
                SimpleNamespace(returncode=0, stdout="v1", stderr=""),
                subprocess.TimeoutExpired(timeout_command, 12, stderr=b"timed out"),
            ],
        ),
    ):
        timed_out = timeout_tool.run(timeout_command)
    assert timed_out.status == "failed"
    assert "exceeded 12s timeout" in timed_out.error

    failed_tool = adapter(scope)
    failed_command = failed_tool.build_command("127.0.0.1")
    with (
        patch(
            "reconforge.integrations.tool_adapter.shutil.which",
            return_value="/tools/fixture-tool",
        ),
        patch(
            "reconforge.integrations.tool_adapter.subprocess.run",
            side_effect=[
                SimpleNamespace(returncode=0, stdout="v1", stderr=""),
                SimpleNamespace(returncode=2, stdout="", stderr="bad fixture output"),
            ],
        ),
    ):
        failed = failed_tool.run(failed_command)
    assert failed.status == "failed"
    assert "exited with code 2: bad fixture output" in failed.error


def test_dry_run_prints_exact_argv_and_does_not_execute(scope, capsys):
    tool = adapter(scope, authorized=True, dry_run=True)
    command = tool.build_command("127.0.0.1", ["--threads", "2"])
    tool.dry_run = False
    with (
        patch(
            "reconforge.integrations.tool_adapter.shutil.which",
            return_value="/tools/fixture-tool",
        ),
        patch("reconforge.integrations.tool_adapter.subprocess.run") as run,
    ):
        result = tool.run(command)

    assert result.dry_run
    assert json.loads(capsys.readouterr().out) == command
    run.assert_not_called()


def test_active_dry_run_checks_scope_without_resolving_hostname(capsys):
    scope = ScopeManager(["scanme.nmap.org"])
    tool = adapter(scope, active=True, authorized=True, dry_run=True)
    with patch.object(
        scope, "resolve_target", side_effect=AssertionError("unexpected DNS lookup")
    ):
        command = tool.build_command("scanme.nmap.org", ["-sV"])

    tool.run(command)
    assert json.loads(capsys.readouterr().out) == command


def test_configured_tool_settings_are_loaded_and_bounded(tmp_path):
    config_path = tmp_path / "config.ini"
    config_path.write_text(
        "[tool.fixture-tool]\ntimeout = 120\nthreads = 3\nrate_limit = 7\n"
    )

    settings = Config.load_tool_settings("fixture-tool", config_path)
    assert settings == ToolSettings(timeout=120, threads=3, rate_limit=7)

    config_path.write_text("[tool.fixture-tool]\nthreads = 0\n")
    with pytest.raises(ConfigurationError, match="threads"):
        Config.load_tool_settings("fixture-tool", config_path)


def test_parser_and_status_table_handle_empty_output_and_missing_binary(scope):
    tool = adapter(scope)
    assert tool.parse("") == ""
    assert tool.parse("malformed fixture output") == "malformed fixture output"
    with patch("reconforge.integrations.tool_adapter.shutil.which", return_value=None):
        status = tool.status()

    assert not status.installed
    assert status.mode == "passive"
    assert "fixture-tool" in status.install_hint

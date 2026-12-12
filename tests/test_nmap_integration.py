import shutil
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from reconforge.core.exceptions import ScopeError
from reconforge.core.scope import ScopeManager
from reconforge.integrations.nmap import NmapError, NmapIntegration

XML = """<nmaprun scanner="nmap"><host><status state="up"/>
<address addr="127.0.0.1" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="80"><state state="open"/>
<service name="http" product="test" version="1"/></port>
</ports></host></nmaprun>"""


def test_nmap_invocation_uses_fixed_args_and_scoped_target():
    integration = NmapIntegration()
    integration.executable = "/usr/bin/nmap"
    calls = [
        SimpleNamespace(stdout="Nmap version 7.95", stderr=""),
        SimpleNamespace(stdout=XML, stderr=""),
    ]
    with patch("reconforge.integrations.nmap.subprocess.run", side_effect=calls) as run:
        result = integration.scan(
            ["127.0.0.1"], ScopeManager(["127.0.0.1"]), confirmed=True
        )
    args = run.call_args.args[0]
    assert args[:2] == ["/usr/bin/nmap", "-sV"]
    assert "--version-light" in args
    assert "-oX" in args and "127.0.0.1" in args
    assert args.index("--") < args.index("127.0.0.1")
    assert result.hosts[0].ports[0].state == "open"
    assert result.metadata["profile"] == "service-light"
    assert result.status == "completed"
    assert {item.module: item.status for item in result.module_results} == {
        "nmap.execution": "completed",
        "nmap.xml.parse": "completed",
    }
    assert result.metadata["raw_xml_evidence"]
    assert any(item.value == XML for item in result.evidence)
    parse_result = next(
        item for item in result.module_results if item.module == "nmap.xml.parse"
    )
    assert parse_result.summary["observation_count"] == len(result.observations)
    assert run.call_args.kwargs["timeout"] == pytest.approx(600.0)


def test_nonzero_nmap_exit_preserves_valid_xml_and_separates_statuses():
    integration = NmapIntegration()
    integration.executable = "/usr/bin/nmap"
    calls = [
        SimpleNamespace(stdout="Nmap version 7.95", stderr="", returncode=0),
        SimpleNamespace(stdout=XML, stderr="partial scan warning", returncode=1),
    ]
    with patch("reconforge.integrations.nmap.subprocess.run", side_effect=calls):
        result = integration.scan(
            ["127.0.0.1"], ScopeManager(["127.0.0.1"]), confirmed=True
        )

    statuses = {item.module: item.status for item in result.module_results}
    assert result.hosts
    assert result.status == "partial"
    assert statuses["nmap.execution"] == "partial"
    assert statuses["nmap.xml.parse"] == "completed"
    assert "partial scan warning" in result.metadata["operational_errors"][0]["error"]


def test_malformed_nmap_xml_reports_parser_failure_separately():
    integration = NmapIntegration()
    integration.executable = "/usr/bin/nmap"
    calls = [
        SimpleNamespace(stdout="Nmap version 7.95", stderr="", returncode=0),
        SimpleNamespace(stdout="<invalid", stderr="", returncode=0),
    ]
    with patch("reconforge.integrations.nmap.subprocess.run", side_effect=calls):
        result = integration.scan(
            ["127.0.0.1"], ScopeManager(["127.0.0.1"]), confirmed=True
        )

    statuses = {item.module: item.status for item in result.module_results}
    assert result.status == "failed"
    assert statuses["nmap.execution"] == "completed"
    assert statuses["nmap.xml.parse"] == "failed"
    assert "parse Nmap XML" in result.metadata["operational_errors"][0]["error"]


def test_nmap_scan_rejects_out_of_scope_before_process_execution():
    integration = NmapIntegration()
    integration.executable = "/usr/bin/nmap"
    with patch("reconforge.integrations.nmap.subprocess.run") as run:
        with pytest.raises(ScopeError, match="outside configured scope"):
            integration.scan(
                ["198.51.100.10"], ScopeManager(["127.0.0.1"]), confirmed=True
            )
    run.assert_not_called()


def test_nmap_scan_requires_confirmation_before_detecting_tool():
    integration = NmapIntegration()
    integration.executable = "/usr/bin/nmap"
    with patch("reconforge.integrations.nmap.subprocess.run") as run:
        with pytest.raises(NmapError, match="confirmation"):
            integration.scan(["127.0.0.1"], ScopeManager(["127.0.0.1"]))
    run.assert_not_called()


def test_nmap_scan_caps_total_targets_before_execution():
    integration = NmapIntegration()
    integration.executable = "/usr/bin/nmap"
    targets = [f"192.0.2.{item}" for item in range(1, 258)]
    with patch("reconforge.integrations.nmap.subprocess.run") as run:
        with pytest.raises(NmapError, match="256 explicit"):
            integration.scan(
                targets, ScopeManager(["192.0.2.0/24"]), confirmed=True
            )
    run.assert_not_called()


def test_nmap_timeout_is_reported():
    integration = NmapIntegration()
    integration.executable = "/usr/bin/nmap"
    with patch("reconforge.integrations.nmap.subprocess.run", side_effect=TimeoutError):
        with pytest.raises(NmapError):
            integration.detect()


def test_nmap_scan_interrupt_propagates_for_cli_exit_handling():
    integration = NmapIntegration()
    integration.executable = "/usr/bin/nmap"
    calls = [
        SimpleNamespace(stdout="Nmap version 7.95", stderr=""),
        KeyboardInterrupt,
    ]
    with patch("reconforge.integrations.nmap.subprocess.run", side_effect=calls):
        with pytest.raises(KeyboardInterrupt):
            integration.scan(
                ["127.0.0.1"], ScopeManager(["127.0.0.1"]), confirmed=True
            )


def test_nmap_rejects_nonfinite_timeout_before_execution():
    integration = NmapIntegration()
    integration.executable = "/usr/bin/nmap"
    with patch("reconforge.integrations.nmap.subprocess.run") as run:
        with pytest.raises(NmapError, match="timeout"):
            integration.scan(
                ["127.0.0.1"],
                ScopeManager(["127.0.0.1"]),
                confirmed=True,
                timeout=float("nan"),
            )
    run.assert_not_called()


def test_nmap_supports_ipv6_with_fixed_flag():
    integration = NmapIntegration()
    integration.executable = "/usr/bin/nmap"
    calls = [
        SimpleNamespace(stdout="Nmap version 7.95", stderr=""),
        SimpleNamespace(stdout=XML.replace("127.0.0.1", "2001:db8::1"), stderr=""),
    ]
    with patch("reconforge.integrations.nmap.subprocess.run", side_effect=calls) as run:
        integration.scan(
            ["2001:db8::1"], ScopeManager(["2001:db8::1"]), confirmed=True
        )
    assert "-6" in run.call_args.args[0]


def test_mixed_ip_families_use_separate_fixed_profile_runs():
    integration = NmapIntegration()
    integration.executable = "/usr/bin/nmap"
    calls = [
        SimpleNamespace(stdout="Nmap version 7.95", stderr=""),
        SimpleNamespace(stdout=XML, stderr=""),
        SimpleNamespace(
            stdout=XML.replace("127.0.0.1", "2001:db8::1"),
            stderr="",
        ),
    ]
    with patch("reconforge.integrations.nmap.subprocess.run", side_effect=calls) as run:
        result = integration.scan(
            ["127.0.0.1", "2001:db8::1"],
            ScopeManager(["127.0.0.1", "2001:db8::1"]),
            confirmed=True,
        )
    scan_commands = [call.args[0] for call in run.call_args_list[1:]]
    assert len(scan_commands) == 2
    assert "-6" not in scan_commands[0]
    assert "-6" in scan_commands[1]
    assert len(result.hosts) == 2


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("nmap") is None, reason="Nmap is not installed")
def test_real_nmap_localhost_only():
    result = NmapIntegration().scan(
        ["127.0.0.1"],
        ScopeManager(["127.0.0.1"]),
        confirmed=True,
        timeout=120,
    )
    assert result.targets == ["127.0.0.1"]
    assert result.metadata["nmap_version"].startswith("Nmap version")

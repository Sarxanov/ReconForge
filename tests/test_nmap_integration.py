from pathlib import Path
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
    assert result.hosts[0].ports[0].state == "open"
    assert result.metadata["profile"] == "service-light"
    assert run.call_args.kwargs["timeout"] == 600.0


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

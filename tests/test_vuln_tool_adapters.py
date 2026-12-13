from __future__ import annotations

import json
import shlex
import socket
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from reconforge.cli import main as cli_main
from reconforge.config import Config
from reconforge.core.exceptions import ConfigurationError
from reconforge.core.models import (
    Asset,
    Evidence,
    Host,
    Observation,
    Port,
    ScanResult,
    Severity,
)
from reconforge.core.orchestrator import AssessmentOrchestrator
from reconforge.core.scope import ScopeManager
from reconforge.integrations.nmap import NmapError, NmapIntegration
from reconforge.modules.vuln.tools import (
    NmapVulnAdapter,
    NucleiAdapter,
    SearchsploitAdapter,
    extract_product_versions,
    extract_recorded_ports,
    parse_nuclei_jsonl,
    parse_searchsploit_json,
)
from reconforge.nmap_parser import parse_nmap_xml
from reconforge.reporter import generate_report
from reconforge.reporting.html import generate_html_report
from reconforge.reporting.json_report import generate_json_report
from reconforge.storage.database import Database

FIXTURES = Path(__file__).parent / "fixtures"


def _seed_prior_assessment(db_path: Path) -> str:
    db = Database(db_path)
    scan = ScanResult(
        scan_id="prior-assess-001",
        scan_type="assessment",
        targets=["app.example.test", "192.0.2.10"],
        status="completed",
        hosts=[
            Host(
                address="192.0.2.10",
                hostnames=["app.example.test"],
                state="up",
                ports=[
                    Port(
                        number=80,
                        protocol="tcp",
                        state="open",
                        service="http",
                        product="Apache httpd",
                        version="2.4.49",
                        confidence=10,
                    ),
                    Port(
                        number=443,
                        protocol="tcp",
                        state="open",
                        service="https",
                        product="nginx",
                        version="1.24.0",
                        confidence=10,
                    ),
                    Port(
                        number=8080,
                        protocol="tcp",
                        state="closed",
                        service="http-proxy",
                    ),
                ],
            )
        ],
        assets=[
            Asset(
                id="192.0.2.10",
                address="192.0.2.10",
                hostname="app.example.test",
                asset_type="host",
            ),
            Asset(
                id="web:app.example.test:443",
                address="app.example.test",
                hostname="app.example.test",
                asset_type="web",
                metadata={"url": "https://app.example.test/"},
            ),
        ],
        evidence=[
            Evidence(
                id="ev-prior-1",
                source="scan",
                value="{}",
            )
        ],
        observations=[
            Observation(
                id="obs-prior-port-80",
                asset_id="192.0.2.10",
                kind="network.port",
                value={
                    "number": 80,
                    "protocol": "tcp",
                    "state": "open",
                    "service": "http",
                    "product": "Apache httpd",
                    "version": "2.4.49",
                },
                source="scan",
                evidence_ids=["ev-prior-1"],
            ),
            Observation(
                id="obs-prior-tech-1",
                asset_id="web:app.example.test:443",
                kind="web.technology_hint",
                value={
                    "name": "nginx",
                    "version": "1.24.0",
                    "endpoint": "https://app.example.test/",
                },
                source="httpx",
                evidence_ids=["ev-prior-1"],
            ),
        ],
    )
    db.save_scan(scan)
    return scan.scan_id


def test_nuclei_config_enforces_safe_defaults_and_rejects_update_enable(tmp_path):
    default_settings = Config.load_nuclei_settings(tmp_path / "missing.ini")
    assert default_settings.severity == "medium,high,critical"
    assert default_settings.exclude_tags == "dos,fuzz,intrusive"
    assert default_settings.disable_update_check is True
    assert default_settings.rate_limit == 10
    assert default_settings.timeout == 120.0

    # Trying to drop dos/fuzz/intrusive keeps them enforced
    custom_ini = tmp_path / "custom.ini"
    custom_ini.write_text(
        "[tool.nuclei]\ntimeout = 45\nrate_limit = 5\nexclude_tags = slow\n",
        encoding="utf-8",
    )
    merged = Config.load_nuclei_settings(custom_ini)
    assert merged.timeout == 45.0
    assert merged.rate_limit == 5
    assert merged.exclude_tags == "dos,fuzz,intrusive,slow"

    unsafe_ini = tmp_path / "unsafe.ini"
    unsafe_ini.write_text(
        "[tool.nuclei]\ndisable_update_check = false\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="disable_update_check"):
        Config.load_nuclei_settings(unsafe_ini)


def test_parse_nuclei_jsonl_extracts_severity_template_url_references_and_redacts_secrets():
    raw = (FIXTURES / "vuln_nuclei.jsonl").read_text(encoding="utf-8")
    parsed = parse_nuclei_jsonl(raw + "\nnot-json\n")
    assert parsed.status == "completed"
    assert len(parsed.records) == 3
    assert len(parsed.errors) == 1

    first = parsed.records[0]
    assert first["template_id"] == "CVE-2021-41773"
    assert first["severity"] == "critical"
    assert first["matched_url"] == "https://app.example.test/cgi-bin/.%2e/.%2e/etc/passwd?token=%5Bredacted%5D"
    assert "supersecret" not in first["matched_url"]
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-41773" in first["references"]

    first_finding = parsed.findings[0]
    assert first_finding.severity == Severity.CRITICAL
    assert "CVE-2021-41773" in first_finding.title
    assert "CVE-2021-41773" in first_finding.evidence
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-41773" in first_finding.references


def test_nuclei_adapter_uses_safe_flags_and_filters_out_of_scope_findings(tmp_path):
    raw = (FIXTURES / "vuln_nuclei.jsonl").read_text(encoding="utf-8")
    scope = ScopeManager(["app.example.test"])
    ini_path = tmp_path / "config.ini"
    ini_path.write_text(
        "[tool.nuclei]\ntimeout = 55\nrate_limit = 7\nthreads = 3\n",
        encoding="utf-8",
    )
    calls = [
        SimpleNamespace(returncode=0, stdout="Nuclei Engine Version: v3.2.0", stderr=""),
        SimpleNamespace(returncode=0, stdout=raw, stderr=""),
    ]
    adapter = NucleiAdapter(ini_path, authorized=True)
    dns_answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0))]
    with (
        patch("reconforge.integrations.tool_adapter.shutil.which", return_value="/usr/bin/nuclei"),
        patch("reconforge.core.scope.socket.getaddrinfo", return_value=dns_answer),
        patch("reconforge.integrations.tool_adapter.subprocess.run", side_effect=calls) as run,
    ):
        result = adapter.run(["https://app.example.test/"], scope)

    assert result.status == "completed"
    assert len(result.records) == 2
    assert len(result.findings) == 2
    assert result.out_of_scope_targets == ["https://outside.other.test/.env"]
    assert all(f.evidence_ids for f in result.findings)
    assert any(ev.evidence_type == "tool_audit" for ev in result.evidence)

    scan_call = run.call_args_list[1]
    cmd = scan_call.args[0]
    assert cmd[0] == "/usr/bin/nuclei"
    assert "-jsonl" in cmd
    assert "-duc" in cmd
    assert cmd[cmd.index("-severity") + 1] == "medium,high,critical"
    assert cmd[cmd.index("-exclude-tags") + 1] == "dos,fuzz,intrusive"
    assert cmd[cmd.index("-rl") + 1] == "7"
    assert cmd[cmd.index("-c") + 1] == "3"
    assert scan_call.kwargs["timeout"] == 55.0
    assert scan_call.kwargs["shell"] is False
    assert scan_call.kwargs["input"] == "https://app.example.test/\n"


def test_nuclei_adapter_requires_authorization_and_supports_dry_run(tmp_path, capsys):
    scope = ScopeManager(["app.example.test"])
    with patch("reconforge.integrations.tool_adapter.subprocess.run") as run:
        unauth = NucleiAdapter(authorized=False).run(["https://app.example.test/"], scope)
    run.assert_not_called()
    assert unauth.status == "skipped"
    assert any("--authorized" in err for err in unauth.errors)

    with patch("reconforge.integrations.tool_adapter.subprocess.run") as run:
        dry = NucleiAdapter(authorized=True, dry_run=True).run(
            ["https://app.example.test/"], scope
        )
    run.assert_not_called()
    assert dry.status == "skipped"
    printed = json.loads(capsys.readouterr().out.strip())
    assert "-jsonl" in printed
    assert "-duc" in printed
    assert printed[printed.index("-severity") + 1] == "medium,high,critical"
    assert printed[printed.index("-exclude-tags") + 1] == "dos,fuzz,intrusive"


def test_parse_searchsploit_json_marks_potentially_relevant_exploits_only():
    raw = (FIXTURES / "vuln_searchsploit.json").read_text(encoding="utf-8")
    parsed = parse_searchsploit_json(
        raw,
        product="Apache httpd",
        version="2.4.49",
        affected_asset="192.0.2.10",
    )
    assert parsed.status == "completed"
    assert len(parsed.records) == 2
    assert "not proof of exploitability" in parsed.note.lower()
    assert parsed.records[0]["classification"] == "potentially relevant exploits"
    assert parsed.records[0]["edb_id"] == "50383"
    assert parsed.records[0]["cves"] == ["CVE-2021-41773"]

    finding = parsed.findings[0]
    assert finding.category == "potentially_relevant_exploits"
    assert finding.verification_status == "not_confirmed"
    assert finding.confidence == "potential"
    assert "potentially relevant exploit" in finding.title.lower()
    assert "not proof of exploitability" in finding.description.lower()
    assert "https://www.exploit-db.com/exploits/50383" in finding.references


def test_searchsploit_adapter_runs_local_offline_only_and_rejects_unsafe_tokens(tmp_path):
    raw = (FIXTURES / "vuln_searchsploit.json").read_text(encoding="utf-8")
    scope = ScopeManager(["app.example.test", "192.0.2.10"])
    ini_path = tmp_path / "config.ini"
    ini_path.write_text("[tool.searchsploit]\ntimeout = 18\n", encoding="utf-8")

    product_versions = [
        {"product": "Apache httpd", "version": "2.4.49", "asset": "192.0.2.10"},
        {"product": "--www", "version": "1.0", "asset": "192.0.2.10"},  # ignored flag injection
        {"product": "nginx", "version": "1.24.0", "asset": "outside.other.test"},  # out of scope
    ]
    with (
        patch("reconforge.modules.vuln.tools.shutil.which", return_value="/usr/bin/searchsploit"),
        patch(
            "reconforge.modules.vuln.tools.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout=raw, stderr=""),
        ) as run,
    ):
        result = SearchsploitAdapter(ini_path).run(product_versions, scope)

    assert run.call_count == 1
    cmd = run.call_args.args[0]
    assert cmd == ["/usr/bin/searchsploit", "--json", "Apache", "httpd", "2.4.49"]
    assert "-w" not in cmd and "--www" not in cmd
    assert run.call_args.kwargs["timeout"] == 18.0
    assert run.call_args.kwargs["shell"] is False
    assert result.status == "completed"
    assert len(result.findings) == 2
    assert all(f.evidence_ids for f in result.findings)
    assert any(ev.evidence_type == "tool_audit" for ev in result.evidence)


def test_nmap_parser_and_nse_vuln_integration_use_only_saved_open_ports(tmp_path):
    xml_scan = parse_nmap_xml(FIXTURES / "vuln_nmap_nse.xml")
    assert len(xml_scan.metadata["nse_scripts"]) == 3
    assert any(obs.kind == "vuln.nmap_nse" for obs in xml_scan.observations)
    # Only the VULNERABLE CVE-2021-41773 script produces a finding; benign http-csrf & NOT VULNERABLE do not
    assert len(xml_scan.findings) == 1
    assert "http-vuln-cve2021-41773" in xml_scan.findings[0].title
    assert "CVE-2021-41773" in " ".join(xml_scan.findings[0].references)

    scope = ScopeManager(["192.0.2.10", "app.example.test"])
    recorded_ports = {"192.0.2.10": [("tcp", 80), ("tcp", 443)]}
    raw_xml = (FIXTURES / "vuln_nmap_nse.xml").read_text(encoding="utf-8")
    ini_path = tmp_path / "nmap_vuln.ini"
    ini_path.write_text("[tool.nmap_vuln]\ntimeout = 90\n", encoding="utf-8")
    calls = [
        SimpleNamespace(returncode=0, stdout="Nmap version 7.95", stderr=""),
        SimpleNamespace(returncode=0, stdout=raw_xml, stderr=""),
    ]
    integration = NmapIntegration()
    integration.executable = "/usr/bin/nmap"
    with patch("reconforge.integrations.nmap.subprocess.run", side_effect=calls) as run:
        nse_result = NmapVulnAdapter(ini_path, authorized=True, nmap=integration).run(
            recorded_ports, scope
        )

    assert nse_result.status == "completed"
    assert len(nse_result.findings) == 1
    assert any(ev.evidence_type == "tool_audit" for ev in nse_result.evidence)
    scan_call = run.call_args_list[1]
    scan_cmd = scan_call.args[0]
    assert "--script" in scan_cmd
    assert scan_cmd[scan_cmd.index("--script") + 1] == "vuln"
    assert scan_cmd[scan_cmd.index("-p") + 1] == "80,443"
    assert scan_cmd[-1] == "192.0.2.10"
    assert 89.0 < scan_call.kwargs["timeout"] <= 90.0

    # Refuses to run without recorded open ports
    with patch("reconforge.integrations.nmap.subprocess.run") as no_run:
        empty = NmapVulnAdapter(authorized=True, nmap=integration).run({}, scope)
    no_run.assert_not_called()
    assert empty.status == "not_applicable"

    # Refuses to run without confirmation
    with pytest.raises(NmapError, match="confirmation"):
        integration.scan_vuln_ports(recorded_ports, scope, confirmed=False)


def test_orchestrator_step_isolation_persistence_and_reports(tmp_path):
    db_path = tmp_path / "history.sqlite3"
    prior_id = _seed_prior_assessment(db_path)
    db = Database(db_path)
    prior_scan = db.get_scan(prior_id)
    scope = ScopeManager(["app.example.test", "192.0.2.10"])

    nuclei_raw = (FIXTURES / "vuln_nuclei.jsonl").read_text(encoding="utf-8")
    ss_raw = (FIXTURES / "vuln_searchsploit.json").read_text(encoding="utf-8")
    nmap_raw = (FIXTURES / "vuln_nmap_nse.xml").read_text(encoding="utf-8")

    def fake_subprocess_run(cmd, **_kwargs):
        exe = Path(cmd[0]).name
        if exe == "nuclei":
            if "-version" in cmd:
                return SimpleNamespace(returncode=0, stdout="Nuclei v3.2.0", stderr="")
            return SimpleNamespace(returncode=0, stdout=nuclei_raw, stderr="")
        if exe == "searchsploit":
            if "Apache" in cmd:
                return SimpleNamespace(returncode=0, stdout=ss_raw, stderr="")
            return SimpleNamespace(returncode=0, stdout="{}", stderr="")
        if exe == "nmap":
            if "--version" in cmd:
                return SimpleNamespace(returncode=0, stdout="Nmap version 7.95", stderr="")
            return SimpleNamespace(returncode=0, stdout=nmap_raw, stderr="")
        raise AssertionError(f"Unexpected command: {cmd}")

    # Run ONLY searchsploit step -> nuclei and nmap_vuln must NOT run!
    with (
        patch("reconforge.modules.vuln.tools.shutil.which", return_value="/usr/bin/searchsploit"),
        patch("subprocess.run", side_effect=fake_subprocess_run) as sub_run,
        patch("reconforge.modules.vuln.tools.NucleiAdapter.run") as nuclei_run,
        patch("reconforge.modules.vuln.tools.NmapVulnAdapter.run") as nmap_run,
    ):
        orchestrator = AssessmentOrchestrator(db, tmp_path / "reports")
        ss_only = orchestrator.run(
            "192.0.2.10",
            ["vuln"],
            scope=scope,
            authorized=True,
            vuln_steps=("searchsploit",),
            source_assessment_id=prior_id,
            source_scan=prior_scan,
        )
    nuclei_run.assert_not_called()
    nmap_run.assert_not_called()
    assert all(Path(call.args[0][0]).name == "searchsploit" for call in sub_run.call_args_list)
    assert ss_only.metadata["vuln_tools"]["steps"] == ["searchsploit"]
    assert len(ss_only.findings) == 2

    # Run all three steps via orchestrator and inspect reports + DB round-trip
    def fake_which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in {"nuclei", "searchsploit", "nmap"} else None

    dns_answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0))]
    with (
        patch("shutil.which", side_effect=fake_which),
        patch("reconforge.core.scope.socket.getaddrinfo", return_value=dns_answer),
        patch("subprocess.run", side_effect=fake_subprocess_run),
    ):
        orchestrator = AssessmentOrchestrator(db, tmp_path / "reports")
        full = orchestrator.run(
            "192.0.2.10",
            ["vuln"],
            scope=scope,
            authorized=True,
            vuln_steps=("nuclei", "searchsploit", "nmap_vuln"),
            explicit_endpoints=("https://app.example.test/",),
            source_assessment_id=prior_id,
            source_scan=prior_scan,
        )

    assert full.status == "completed"
    # 2 nuclei + 2 searchsploit + 1 nmap_vuln
    assert len(full.findings) == 5
    rehydrated = db.get_scan(full.scan_id)
    assert len(rehydrated.findings) == 5

    markdown = generate_report(rehydrated)
    html = generate_html_report(rehydrated)
    json_payload = json.loads(generate_json_report(rehydrated))

    assert "### Nuclei Checks (nuclei)" in markdown
    assert "### Potentially Relevant Exploits (searchsploit)" in markdown
    assert "not proof of exploitability" in markdown.lower()
    assert "### Nmap NSE Vulnerability Checks (nmap --script vuln)" in markdown
    assert "CVE-2021-41773" in markdown
    assert "https://www.exploit-db.com/exploits/50383" in markdown

    assert "Potentially relevant exploits (searchsploit)" in html
    assert "not proof of exploitability" in html.lower()
    assert "Nuclei checks (nuclei)" in html
    assert "Nmap NSE vulnerability checks" in html
    assert len(json_payload["findings"]) == 5


def test_cli_dry_run_and_step_isolation_with_from_assessment(tmp_path, capsys):
    db_path = tmp_path / "history.sqlite3"
    prior_id = _seed_prior_assessment(db_path)

    # Dry-run nuclei + nmap-vuln + searchsploit with --from-assessment and --authorized
    with (
        patch("reconforge.integrations.tool_adapter.subprocess.run") as run1,
        patch("reconforge.modules.vuln.tools.subprocess.run") as run2,
        patch("reconforge.integrations.nmap.subprocess.run") as run3,
    ):
        rc = cli_main(
            [
                "--nuclei",
                "--searchsploit",
                "--nmap-vuln",
                "--from-assessment",
                prior_id,
                "--authorized",
                "--dry-run",
                "--database",
                str(db_path),
                "--output-dir",
                str(tmp_path / "reports"),
            ]
        )
    assert rc == 0
    run1.assert_not_called()
    run2.assert_not_called()
    run3.assert_not_called()
    out = capsys.readouterr().out
    commands = [
        json.loads(line)
        for line in out.splitlines()
        if line.strip().startswith("[")
    ]
    assert any(Path(cmd[0]).name == "nuclei" and "-jsonl" in cmd for cmd in commands)
    assert any(Path(cmd[0]).name == "searchsploit" and "--json" in cmd for cmd in commands)
    assert any(
        Path(cmd[0]).name == "nmap"
        and "--script" in cmd
        and "vuln" in cmd
        and "80,443" in cmd
        for cmd in commands
    )

    # Active --nuclei --dry-run without --authorized is rejected
    rc_unauth = cli_main(
        [
            "--nuclei",
            "--dry-run",
            "https://app.example.test/",
            "--database",
            str(db_path),
            "--output-dir",
            str(tmp_path / "reports"),
        ]
    )
    assert rc_unauth == 2


def test_extract_helpers_ignore_closed_ports_and_out_of_scope_hosts():
    scan = ScanResult(
        targets=["192.0.2.10"],
        hosts=[
            Host(
                address="192.0.2.10",
                ports=[
                    Port(number=22, protocol="tcp", state="open", product="OpenSSH", version="9.0"),
                    Port(number=23, protocol="tcp", state="closed", product="telnetd", version="1.0"),
                ],
            ),
            Host(
                address="198.51.100.99",
                ports=[
                    Port(number=80, protocol="tcp", state="open", product="nginx", version="1.24"),
                ],
            ),
        ],
    )
    scope = ScopeManager(["192.0.2.10"])
    ports = extract_recorded_ports(scan, scope=scope)
    assert ports == {"192.0.2.10": [("tcp", 22)]}
    pv = extract_product_versions(scan, scope=scope)
    assert pv == [
        {
            "product": "OpenSSH",
            "version": "9.0",
            "asset": "192.0.2.10",
            "source": "network.port",
        }
    ]


def test_html_report_escapes_xss_in_vuln_tool_results():
    scan = ScanResult(
        targets=["app.example.test"],
        metadata={
            "vuln_tools": {
                "tools": {"nuclei": {"status": "completed"}, "searchsploit": {"status": "completed"}},
                "nuclei": [
                    {
                        "severity": "high",
                        "template_id": "<script>alert(1)</script>",
                        "matched_url": "https://app.example.test/<img/src=x>",
                        "references": ["https://example.test/<svg>"],
                    }
                ],
                "searchsploit": [
                    {
                        "edb_id": "99999",
                        "title": "<b>Exploit</b><script>xss()</script>",
                        "product": "Apache",
                        "version": "2.4.49",
                        "affected_asset": "192.0.2.10",
                        "references": [],
                    }
                ],
                "nmap_vuln": [],
            }
        },
    )
    html = generate_html_report(scan)
    assert "<script>alert(1)</script>" not in html
    assert "<script>xss()</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html

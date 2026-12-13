from __future__ import annotations

import re
from pathlib import Path
from unittest.mock import patch

from reconforge.cli import LiveModuleTracker, _display_assessment, main, render_banner
from reconforge.core.models import (
    Asset,
    Evidence,
    Finding,
    Host,
    ModuleResult,
    Observation,
    Port,
    Relationship,
    ScanResult,
    Severity,
)
from reconforge.core.orchestrator import AssessmentOrchestrator
from reconforge.core.scope import ScopeManager
from reconforge.modules.osint.module import OSINTInspectionResult
from reconforge.modules.vuln.tools import parse_nuclei_jsonl
from reconforge.modules.web.tools import parse_httpx_jsonl
from reconforge.nmap_parser import parse_nmap_xml
from reconforge.reporter import generate_report
from reconforge.reporting.html import generate_html_report
from reconforge.storage.database import Database
from reconforge.theme import (
    BANNER_TITLE,
    SEVERITY_ORDER,
    build_html_theme_css,
    format_status_label,
    is_ascii_fallback,
    severity_color,
    severity_label,
    severity_rank,
    status_color,
    status_symbol,
)

FIXTURES = Path(__file__).parent / "fixtures"


def test_theme_status_palette_and_ascii_fallback():
    assert status_color("completed") == "green"
    assert status_color("partial") == "yellow"
    assert status_color("skipped") == "dim"
    assert status_color("no_data") == "cyan"
    assert status_color("failed") == "red"

    assert status_symbol("completed", ascii_only=False) == "✓"
    assert status_symbol("completed", ascii_only=True) == "[+]"
    assert status_symbol("partial", ascii_only=True) == "[!]"
    assert status_symbol("skipped", ascii_only=True) == "[-]"
    assert status_symbol("no_data", ascii_only=True) == "[o]"
    assert status_symbol("failed", ascii_only=True) == "[x]"

    assert format_status_label("skipped", "disabled in config", ascii_only=True) == (
        "[-] skipped (disabled in config)"
    )
    assert format_status_label("failed", "timeout expired", ascii_only=True) == (
        "[x] failed (timeout expired)"
    )

    assert is_ascii_fallback(no_color=True, is_tty=True) is True
    assert is_ascii_fallback(no_color=False, is_tty=False) is True
    assert is_ascii_fallback(no_color=False, is_tty=True) is False


def test_theme_severity_palette_and_html_css():
    assert [severity_rank(sev) for sev in SEVERITY_ORDER] == [0, 1, 2, 3, 4]
    assert severity_color("critical") == "bold red"
    assert severity_color("high") == "red"
    assert severity_color("medium") == "yellow"
    assert severity_color("low") == "cyan"
    assert severity_color("informational") == "dim"
    assert severity_label("critical") == "CRITICAL"

    css = build_html_theme_css()
    assert "--sev-critical:" in css
    assert "@media(prefers-color-scheme:light)" in css


def test_banner_respects_quiet_and_ascii_fallback():
    shown = render_banner("https://app.example.test/?token=secret", modules=("web", "tls"), is_tty=True)
    assert shown is not None
    assert BANNER_TITLE in str(shown.title)
    assert "secret" not in str(shown.renderable)

    hidden = render_banner("app.example.test", modules=("web",), quiet=True, is_tty=True)
    assert hidden is None


def test_live_module_tracker_and_orchestrator_progress_events(tmp_path):
    tracker = LiveModuleTracker(["web", "osint", "vuln"], ascii_only=True)
    tracker.update("plan", "", {"modules": ["web", "osint", "vuln"]})
    tracker.update("start", "web", {"started_at": "2026-12-12T00:00:00Z"})
    tracker.update(
        "finish",
        "web",
        {"status": "completed", "duration_ms": 120.0, "observation_count": 3, "error": ""},
    )
    tracker.update(
        "finish",
        "osint",
        {"status": "no_data", "duration_ms": 40.0, "observation_count": 0, "error": ""},
    )
    tracker.update(
        "finish",
        "vuln",
        {"status": "skipped", "duration_ms": 5.0, "observation_count": 0, "error": "missing dep"},
    )
    rendered = str(tracker.render_table())
    assert "[+] completed" in rendered
    assert "[o] no_data" in rendered
    assert "[-] skipped (missing dep)" in rendered

    events: list[tuple[str, str, dict]] = []
    db = Database(tmp_path / "history.sqlite3")
    orchestrator = AssessmentOrchestrator(db, tmp_path / "reports")
    with patch("reconforge.modules.osint.module.OSINTModule.run") as mock_osint:
        mock_osint.return_value = OSINTInspectionResult(
            target="example.test", status="no_data"
        )
        scan = orchestrator.run(
            "example.test",
            ["osint"],
            scope=ScopeManager(["example.test"]),
            progress_callback=lambda ev, mod, info: events.append((ev, mod, info)),
        )
    assert scan.status in {"partial", "completed"}
    assert any(ev == "plan" for ev, _mod, _info in events)
    assert any(ev == "start" and mod == "osint" for ev, mod, _info in events)
    assert any(ev == "finish" and mod == "osint" for ev, mod, _info in events)


def test_terminal_summary_panel_sorted_findings_and_quiet_cli(tmp_path, capsys):
    scan = ScanResult(
        scan_id="render-term-001",
        status="partial",
        metadata={"duration_ms": 1500.0},
        assets=[Asset(id="192.0.2.10", address="192.0.2.10", asset_type="host")],
        findings=[
            Finding(
                id="f-low",
                title="Low header note",
                description="Low issue",
                severity=Severity.LOW,
                category="web-headers",
                affected_asset="https://app.example.test/",
                evidence="missing X-Frame-Options",
                recommendation="Add header",
            ),
            Finding(
                id="f-crit",
                title="Critical path issue",
                description="Critical issue",
                severity=Severity.CRITICAL,
                category="nuclei",
                affected_asset="https://app.example.test/admin",
                evidence="template_id=CVE-2021-41773",
                recommendation="Patch server",
            ),
        ],
        module_results=[
            ModuleResult("web", "completed", summary={"duration_ms": 400.0, "observation_count": 2}),
            ModuleResult("osint", "no_data", summary={"duration_ms": 50.0, "observation_count": 0}),
            ModuleResult("scan", "skipped", error="disabled in config"),
            ModuleResult("tls", "failed", error="handshake refused"),
        ],
    )
    _display_assessment(scan, "app.example.test", no_color=True, quiet=False)
    out = capsys.readouterr().out
    assert BANNER_TITLE in out
    assert "Summary ([!] partial)" in out
    assert "Severity breakdown:" in out
    assert "CRITICAL: 1" in out and "LOW: 1" in out
    assert "[+] completed" in out
    assert "[o] no_data" in out
    assert "[-] skipped (disabled in config)" in out
    assert "[x] failed (handshake refused)" in out
    assert out.index("Critical path issue") < out.index("Low header note")

    _display_assessment(scan, "app.example.test", no_color=True, quiet=True)
    quiet_out = capsys.readouterr().out
    assert BANNER_TITLE not in quiet_out
    assert "Summary" in quiet_out

    rc = main(
        [
            "-osint",
            "-q",
            "example.test",
            "--no-color",
            "--database",
            str(tmp_path / "h.sqlite3"),
            "--output-dir",
            str(tmp_path / "r"),
        ]
    )
    assert rc in {0, 1}
    cli_quiet_out = capsys.readouterr().out
    assert BANNER_TITLE not in cli_quiet_out


def test_html_report_design_features_and_comprehensive_xss_escaping():
    xss_a = '<script>alert("xss1")</script>'
    xss_b = '" onmouseover="alert(2)'
    scan = ScanResult(
        scan_id=f"scan-{xss_a}",
        scan_type=f"assessment-{xss_b}",
        status="partial",
        targets=[f"app.example.test {xss_a}"],
        metadata={
            "duration_ms": 2345.0,
            "operational_errors": [
                {"component": "web", "target": xss_a, "error": xss_b}
            ],
            "web_tools": {
                "steps": ["httpx"],
                "tools": {"httpx": {"status": "completed"}},
                "httpx": [
                    {
                        "url": f"https://app.example.test/{xss_b}",
                        "status_code": 200,
                        "title": xss_a,
                        "server": xss_b,
                        "technologies": [xss_a],
                    }
                ],
                "out_of_scope_urls": [f"https://bad.test/{xss_a}"],
            },
            "vuln_tools": {
                "steps": ["nuclei", "searchsploit", "nmap_vuln"],
                "tools": {
                    "nuclei": {"status": "completed"},
                    "searchsploit": {"status": "completed"},
                    "nmap_vuln": {"status": "completed"},
                },
                "nuclei": [
                    {
                        "severity": "critical",
                        "template_id": xss_a,
                        "matched_url": f"https://app.example.test/{xss_b}",
                        "references": [f"https://ref.test/{xss_a}"],
                    }
                ],
                "searchsploit": [
                    {
                        "edb_id": "12345",
                        "title": xss_a,
                        "product": "Apache",
                        "version": "2.4.49",
                        "affected_asset": xss_b,
                        "references": [f"https://edb.test/{xss_a}"],
                    }
                ],
                "nmap_vuln": [
                    {
                        "address": "192.0.2.10",
                        "port": 443,
                        "protocol": "tcp",
                        "script_id": xss_a,
                        "state": "VULNERABLE",
                        "output": xss_b,
                    }
                ],
                "out_of_scope_targets": [f"https://evil.test/{xss_a}"],
            },
        },
        hosts=[
            Host(
                address=f"192.0.2.10 {xss_a}",
                hostnames=[xss_b],
                state="up",
                ports=[Port(443, "tcp", "open", "https", product=xss_a, version=xss_b)],
            )
        ],
        assets=[Asset(id=f"asset-{xss_a}", address="192.0.2.10", asset_type=f"host-{xss_b}")],
        relationships=[
            Relationship(
                id="rel-1",
                source_asset_id=f"asset-{xss_a}",
                target_asset_id=f"asset-{xss_a}",
                relationship_type=xss_b,
            )
        ],
        observations=[
            Observation(
                id="obs-1",
                asset_id=xss_a,
                kind="network.port",
                value={"number": 443, "protocol": "tcp", "service": xss_b},
                source=xss_a,
                evidence_ids=["ev-1"],
            )
        ],
        evidence=[Evidence(id="ev-1", source=xss_a, value="raw")],
        findings=[
            Finding(
                id="f-1",
                title=xss_a,
                description=xss_b,
                severity=Severity.HIGH,
                category="nuclei",
                affected_asset=xss_a,
                evidence=xss_b,
                recommendation=xss_a,
                references=[f"https://nvd.test/{xss_b}"],
            )
        ],
        module_results=[ModuleResult("web", "partial", error=xss_a)],
    )

    html = generate_html_report(scan)
    # Self-contained checks (no external CDN / stylesheets / script srcs)
    assert "<style>" in html
    assert "<script>" in html
    assert not re.search(r'<script[^>]+src=', html, re.IGNORECASE)
    assert not re.search(r'<link[^>]+rel=["\']stylesheet', html, re.IGNORECASE)
    for forbidden_cdn in ("cdn.", "jsdelivr", "unpkg", "fonts.googleapis"):
        assert forbidden_cdn not in html.lower()

    # Design features
    assert 'class="summary-grid"' in html
    assert '<svg class="sev-chart"' in html
    assert "<details class=\"report-section\"" in html
    assert "position:sticky" in html
    assert "@media(prefers-color-scheme:light)" in html
    assert "@media print{" in html

    # Escaping verification
    assert '<script>alert("xss1")</script>' not in html
    assert '" onmouseover="alert(2)' not in html
    assert "&lt;script&gt;alert(&quot;xss1&quot;)&lt;/script&gt;" in html
    assert "&quot; onmouseover=&quot;alert(2)" in html

    # Zero-findings SVG chart degrades gracefully
    empty_html = generate_html_report(ScanResult(scan_id="empty-001"))
    assert '<svg class="sev-chart"' in empty_html


def test_fixture_example_report_reproduces_cleanly():
    scan = parse_nmap_xml(FIXTURES / "sample_scan.xml")
    scan.scan_id = "fixture-demo-001"
    scan.end_time = "2023-11-14T22:13:22+00:00"
    scan.metadata["duration_ms"] = 2140.0
    httpx_res = parse_httpx_jsonl((FIXTURES / "web_httpx.jsonl").read_text(encoding="utf-8"))
    nuclei_res = parse_nuclei_jsonl((FIXTURES / "vuln_nuclei.jsonl").read_text(encoding="utf-8"))
    scan.findings.extend(nuclei_res.findings[:2])
    scan.metadata["web_tools"] = {
        "steps": ["httpx"],
        "tools": {"httpx": {"status": "completed"}},
        "httpx": httpx_res.records[:1],
    }
    scan.metadata["vuln_tools"] = {
        "steps": ["nuclei"],
        "tools": {"nuclei": {"status": "completed"}},
        "nuclei": nuclei_res.records[:2],
    }
    md = generate_report(scan)
    html = generate_html_report(scan)
    assert "fixture-demo-001" in md
    assert "CVE-2021-41773" in md
    assert "supersecret" not in md
    assert '<svg class="sev-chart"' in html
    assert "CVE-2021-41773" in html

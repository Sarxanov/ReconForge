import json

from reconforge.core.models import (
    Finding,
    Host,
    ModuleResult,
    Port,
    ScanResult,
    Severity,
)
from reconforge.reporter import generate_report, write_report
from reconforge.reporting.exports import generate_csv, generate_sarif
from reconforge.reporting.html import generate_html_report
from reconforge.reporting.json_report import generate_json_report


def test_all_formats_include_common_result_and_html_escapes_untrusted_data(tmp_path):
    scan = ScanResult(
        scan_id="format-test",
        scan_type="network",
        targets=["127.0.0.1"],
        hosts=[
            Host(
                "<script>alert(1)</script>",
                state="up",
                ports=[
                    Port(80, "tcp", "closed", "http"),
                    Port(443, "tcp", "open", "<img src=x onerror=alert(1)>"),
                ],
            )
        ],
        findings=[
            Finding(
                "f1", "<b>Finding</b>", "Observed evidence",
                Severity.LOW, "test", "127.0.0.1", "<script>proof</script>",
                "Review config",
            )
        ],
        module_results=[
            ModuleResult(
                "offline.import",
                "partial",
                error="<script>incomplete</script>",
            )
        ],
    )
    markdown = generate_report(scan)
    html = generate_html_report(scan)
    encoded = generate_json_report(scan)
    assert "Open services: **1**" in markdown
    assert "| offline.import | PARTIAL |" in markdown
    assert "<script>alert(1)</script>" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "&lt;script&gt;" in html
    assert "Module execution summary" in html
    assert "&lt;script&gt;incomplete&lt;/script&gt;" in html
    assert json.loads(encoded)["scan_id"] == "format-test"
    destination = write_report("body", tmp_path, "one.md")
    assert destination.read_text() == "body"
    assert destination.stat().st_mode & 0o077 == 0


def test_sarif_and_csv_exports_are_machine_readable():
    scan = ScanResult(
        scan_id="export-test",
        findings=[
            Finding(
                "finding-1",
                "Potential issue",
                "Observed condition",
                Severity.HIGH,
                "test",
                "example.test",
                "proof",
                "Remediation",
                references=["https://example.test/reference"],
            )
        ],
    )
    sarif = json.loads(generate_sarif(scan))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "finding-1"
    assert sarif["runs"][0]["results"][0]["level"] == "error"
    csv_export = generate_csv(scan)
    assert "id,title,severity" in csv_export
    assert "finding-1,Potential issue,high" in csv_export


def test_report_write_rejects_path_components_and_overwrite(tmp_path):
    try:
        write_report("first", tmp_path, "report.md")
        write_report("second", tmp_path, "report.md")
    except FileExistsError:
        pass
    else:
        raise AssertionError("existing report must not be overwritten")
    try:
        write_report("bad", tmp_path, "../report.md")
    except ValueError:
        pass
    else:
        raise AssertionError("path traversal report name must fail")


def test_force_does_not_follow_symlink_outside_report_directory(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("protected")
    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    (report_dir / "linked.md").symlink_to(outside)
    try:
        write_report("overwrite", report_dir, "linked.md", overwrite=True)
    except OSError:
        pass
    else:
        raise AssertionError("report writer must refuse a symlink destination")
    assert outside.read_text() == "protected"


def test_error_classification_and_durations_match_markdown_json_and_rich(capsys):
    from reconforge.cli import _display_assessment

    scan = ScanResult(
        scan_id="outcome-test",
        status="partial",
        metadata={
            "duration_ms": 1234.567,
            "operational_errors": [
                {"component": "dns", "error": "IP targets are not queried."},
                {"component": "osint", "error": "Implementation unavailable."},
                {
                    "component": "partial.module",
                    "target": "https://example.test/",
                    "error": "one endpoint timed out",
                }
            ],
        },
        module_results=[
            ModuleResult(
                "dns",
                "not_applicable",
                error="Forward record queries need a hostname.",
            ),
            ModuleResult("osint", "unavailable", error="Not implemented."),
            ModuleResult("optional", "skipped", error="Disabled by configuration."),
            ModuleResult("network", "failed"),
            ModuleResult(
                "partial.module",
                "partial",
                error="one endpoint timed out",
                summary={"duration_ms": 1250},
            ),
            ModuleResult("web", "completed", error="A recorded check failed."),
        ],
    )

    markdown = generate_report(scan)
    encoded = json.loads(generate_json_report(scan))
    html = generate_html_report(scan)
    _display_assessment(scan, "example.test", no_color=True)
    rich_output = capsys.readouterr().out

    assert "Operational errors: **3**." in markdown
    assert "| Operational errors | 3 |" in markdown
    assert "not_applicable" in markdown
    assert "UNAVAILABLE" in markdown
    assert "No operational error" not in markdown
    assert markdown.count("one endpoint timed out") == 1
    assert "1.23s" in markdown
    assert "1.25s" in markdown
    assert "1.23s" in rich_output
    assert "1.25s" in rich_output
    assert "3 operational error(s)" in rich_output
    assert "3 operational error(s)" in html
    assert "Forward record queries need a hostname." not in html
    assert encoded["metadata"]["operational_error_count"] == 3
    assert encoded["metadata"]["duration_ms"] == 1234.567
    assert encoded["module_results"][4]["summary"]["duration_ms"] == 1250


def test_recommendations_are_deduplicated_and_grouped_by_category():
    duplicate = "Set the observed header to a valid value."
    scan = ScanResult(
        findings=[
            Finding(
                "f1", "Header A", "Weak value", Severity.LOW, "web-headers",
                "https://example.test", "Header A: bad", duplicate,
                evidence_ids=["e1"],
            ),
            Finding(
                "f2", "Header B", "Weak value", Severity.LOW, "web-headers",
                "https://example.test", "Header B: bad", duplicate,
                evidence_ids=["e2"],
            ),
            Finding(
                "f3", "Certificate", "Expired", Severity.MEDIUM, "tls",
                "example.test", "notAfter", duplicate,
                evidence_ids=["e3"],
            ),
            Finding(
                "f4", "Certificate", "Expired", Severity.MEDIUM, "tls",
                "example.test", "notAfter", "Renew the certificate.",
                evidence_ids=["e4"],
            ),
        ]
    )

    report = generate_report(scan)
    recommendations = report.split("## 12. Recommendations\n", 1)[1].split(
        "\n## 13.", 1
    )[0]
    assert recommendations.count(duplicate) == 1
    assert "### web-headers" in recommendations
    assert "### tls" in recommendations


def test_no_actionable_recommendations_are_explicit():
    scan = ScanResult(
        findings=[
            Finding(
                "f1", "Observation", "Informational", Severity.INFORMATIONAL,
                "web-headers", "https://example.test", "observed", "",
                evidence_ids=["e1"],
            )
        ]
    )
    report = generate_report(scan)
    assert "No actionable, evidence-supported recommendations were identified." in report


def test_unavailable_historical_comparison_is_not_rendered_as_zero_counts(capsys):
    from reconforge.cli import _display_assessment

    scan = ScanResult(
        module_results=[ModuleResult("scan", "completed")],
        metadata={
            "network_comparison": {
                "available": False,
                "reason": "No prior completed network assessment with the same normalized scope.",
            }
        },
    )
    markdown = generate_report(scan)
    encoded = json.loads(generate_json_report(scan))
    html = generate_html_report(scan)
    _display_assessment(scan, "192.0.2.10", no_color=True)
    rich = capsys.readouterr().out

    for output in (markdown, html, rich):
        assert "comparison unavailable" in output.lower()
        assert "New hosts observed: 0" not in output
    assert encoded["metadata"]["network_comparison"]["available"] is False


def test_report_status_sentence_does_not_duplicate_final_punctuation():
    scan = ScanResult(
        module_results=[
            ModuleResult("web", "partial", error="HTTP inspection was not performed.")
        ]
    )
    report = generate_report(scan)
    assert "HTTP inspection was not performed.." not in report
    assert "HTTP inspection was not performed." in report

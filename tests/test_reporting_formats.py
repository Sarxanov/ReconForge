import json

from reconforge.core.models import Finding, Host, ModuleResult, Port, ScanResult, Severity
from reconforge.reporter import generate_report, write_report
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
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "Module execution summary" in html
    assert "&lt;script&gt;incomplete&lt;/script&gt;" in html
    assert json.loads(encoded)["scan_id"] == "format-test"
    destination = write_report("body", tmp_path, "one.md")
    assert destination.read_text() == "body"
    assert destination.stat().st_mode & 0o077 == 0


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

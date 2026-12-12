import json

import pytest

from reconforge.core.models import ModuleResult, ScanResult
from reconforge.core.outcomes import (
    assessment_status,
    module_error_text,
    module_status_description,
    operational_errors,
)
from reconforge.reporter import generate_report
from reconforge.reporting.html import generate_html_report
from reconforge.reporting.json_report import generate_json_report


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ("completed", "completed"),
        ("denied", "Explicitly denied"),
        ("awaiting_approval", "Waiting for explicit approval"),
        ("partial", "incomplete"),
        ("failed", "could not be completed"),
        ("skipped", "Intentionally not executed"),
        ("not_applicable", "Does not apply"),
        ("unavailable", "Not provided"),
    ],
)
def test_module_statuses_have_human_readable_descriptions(status, expected):
    assert expected in module_status_description(status)


def test_denied_dependency_is_not_an_operational_error_or_module_error():
    denied = ModuleResult(
        "web",
        "denied",
        error="Dependency denied: Technology identification evidence is unavailable.",
    )
    scan = ScanResult(
        module_results=[denied],
        metadata={
            "operational_errors": [
                {
                    "component": "web",
                    "error": "Dependency denied: Technology identification evidence is unavailable.",
                }
            ]
        },
    )

    assert operational_errors(scan) == []
    assert module_error_text(denied, operational_errors(scan)) == ""
    assert module_error_text(
        denied,
        [{"component": "web", "error": "must not be shown as an operational error"}],
    ) == ""


def test_markdown_and_json_report_denial_as_coverage_not_operational_error():
    scan = ScanResult(
        status="partial",
        module_results=[
            ModuleResult(
                "web",
                "denied",
                error="Dependency denied: Technology evidence is unavailable.",
            ),
            ModuleResult("vuln", "not_applicable"),
        ],
        metadata={
            "denied_dependencies": [
                {
                    "requesting_module": "vuln",
                    "required_module": "web",
                    "reason": "Technology evidence is unavailable.",
                    "approved": False,
                }
            ],
            "dependency_decisions": [
                {
                    "requesting_module": "vuln.intelligence",
                    "required_module": "web.inspect",
                    "status": "denied",
                    "source": "non_interactive_default",
                    "reason": "Technology evidence is unavailable.",
                    "evidence_ids": [],
                    "assessment_id": "assessment-1",
                    "target": "example.test",
                },
                {
                    "requesting_module": "fixture",
                    "required_module": "fixture.optional",
                    "status": "unavailable",
                    "source": "registry",
                    "reason": "No implementation is registered.",
                },
            ],
        },
    )

    markdown = generate_report(scan)
    html = generate_html_report(scan)
    encoded = json.loads(generate_json_report(scan))

    assert "Explicitly denied" in markdown
    assert "Dependency denied:" not in markdown
    assert "Technology evidence is unavailable." in markdown
    assert "Operational errors: **0**." in markdown
    assert "was explicitly denied" in html
    assert "is unavailable" in html
    assert "Technology evidence is unavailable." in html
    assert "is unavailable" in markdown
    assert encoded["metadata"]["operational_error_count"] == 0
    assert any(item["status"] == "denied" for item in encoded["module_results"])
    decision = encoded["metadata"]["dependency_decisions"][0]
    assert decision["source"] == "non_interactive_default"
    assert decision["assessment_id"] == "assessment-1"
    assert "Dependency denied:" in next(
        item["error"] for item in encoded["module_results"] if item["status"] == "denied"
    )


@pytest.mark.parametrize(
    ("results", "selected", "denied", "expected"),
    [
        ([ModuleResult("web", "completed")], ["web"], [], "completed"),
        (
            [ModuleResult("vuln", "not_applicable"), ModuleResult("web", "denied")],
            ["vuln"],
            [{"required_module": "web"}],
            "partial",
        ),
        ([ModuleResult("web", "failed")], ["web"], [], "failed"),
        (
            [ModuleResult("web", "completed"), ModuleResult("dns", "failed")],
            ["web", "dns"],
            [],
            "partial",
        ),
        ([ModuleResult("dns", "not_applicable")], ["dns"], [], "completed"),
    ],
)
def test_overall_assessment_status_classification(results, selected, denied, expected):
    assert assessment_status(
        results, selected, denied_dependencies=denied
    ) == expected


def test_denied_dependency_assessment_is_partial_not_failed(tmp_path):
    from reconforge.core.orchestrator import AssessmentOrchestrator
    from reconforge.storage.database import Database

    result = AssessmentOrchestrator(
        Database(tmp_path / "outcomes.sqlite"),
        tmp_path / "reports",
        dependency_approver=lambda _request: False,
    ).run("example.test", ["vuln"])

    assert result.status == "partial"
    denied = next(item for item in result.module_results if item.status == "denied")
    assert {item.module for item in result.module_results if item.status == "denied"} == {
        "web",
        "vuln",
    }
    assert "vuln" not in {
        item.module
        for item in result.module_results
        if item.status in {"completed", "partial", "failed"}
    }
    assert module_error_text(denied, operational_errors(result)) == ""
    assert operational_errors(result) == []

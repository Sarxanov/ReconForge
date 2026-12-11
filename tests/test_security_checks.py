from reconforge.core.models import Severity
from reconforge.core.models import Host, Port, ScanResult
from reconforge.http_inspector import HttpInspectionResult
from reconforge.reporter import generate_report
from reconforge.storage.database import Database
from reconforge.modules.security.checks import (
    analyze_security_headers,
    analyze_service_exposure,
    attach_http_evidence,
    security_header_state,
)


def test_absent_headers_are_observations_not_security_findings():
    findings = analyze_security_headers("http://example.test/", {})
    assert findings == []
    assert security_header_state("Content-Security-Policy", None) == "absent"
    assert security_header_state("Content-Security-Policy", "") == "empty"


def test_empty_malformed_and_weak_header_values_remain_distinct_and_actionable():
    assert security_header_state("Strict-Transport-Security", "max-age=invalid") == "malformed"
    assert security_header_state(
        "Content-Security-Policy", "script-src 'unsafe-inline'"
    ) == "weak"
    findings = analyze_security_headers(
        "https://example.test/",
        {
            "Strict-Transport-Security": "",
            "X-Content-Type-Options": "off",
        },
    )
    assert len(findings) == 2
    assert all(item.severity == Severity.LOW for item in findings)
    assert all(item.confidence == "potential" for item in findings)
    assert all(item.recommendation for item in findings)
    assert all("not observed" not in item.description for item in findings)


def test_one_http_response_evidence_record_supports_multiple_header_observations(tmp_path):
    inspection = HttpInspectionResult(
        url="https://example.test/",
        final_url="https://example.test/",
        status_code=200,
        headers={
            "Content-Security-Policy": "script-src 'unsafe-inline'",
            "X-Content-Type-Options": "off",
        },
        findings=analyze_security_headers(
            "https://example.test/",
            {
                "Content-Security-Policy": "script-src 'unsafe-inline'",
                "X-Content-Type-Options": "off",
            },
        ),
    )
    scan = ScanResult()

    evidence_id = attach_http_evidence(scan, inspection)
    scan.findings.extend(inspection.findings)

    assert len(scan.evidence) == 1
    assert {tuple(finding.evidence_ids) for finding in scan.findings} == {
        (evidence_id,)
    }
    header_observations = [
        item for item in scan.observations if item.kind == "web.security_header"
    ]
    assert len(header_observations) == 6
    assert all(item.evidence_ids == [evidence_id] for item in header_observations)
    csp = next(item for item in header_observations if item.value["header_name"] == "Content-Security-Policy")
    assert csp.value["observed_value"] == "script-src 'unsafe-inline'"
    assert csp.value["response_status"] == 200
    assert csp.value["endpoint"] == "https://example.test/"
    assert csp.value["observed_at"]
    response_evidence = scan.evidence[0]
    assert response_evidence.id == evidence_id
    assert "script-src 'unsafe-inline'" in response_evidence.value
    assert response_evidence.collected_at == csp.observed_at
    database = Database(tmp_path / "history.sqlite3")
    database.save_scan(scan)
    saved = database.get_scan(scan.scan_id)
    assert len(saved.evidence) == 1
    assert all(finding.evidence_ids == [evidence_id] for finding in saved.findings)
    report = generate_report(saved)
    assert "header: Content-Security-Policy" in report
    assert "script-src 'unsafe-inline'" in report
    assert "HTTP status: 200" in report


def test_http_findings_require_successfully_received_response():
    inspection = HttpInspectionResult(
        url="https://example.test/",
        error="connection refused",
    )
    scan = ScanResult()
    assert attach_http_evidence(scan, inspection) == ""
    assert scan.evidence == []
    assert scan.observations == []


def test_absent_headers_are_recorded_only_after_a_successful_response():
    successful = HttpInspectionResult(
        url="https://example.test/",
        final_url="https://example.test/",
        status_code=204,
        headers={},
    )
    scan = ScanResult()

    attach_http_evidence(scan, successful)

    missing = [
        item
        for item in scan.observations
        if item.kind == "web.security_header"
        and item.value["header_name"] == "Content-Security-Policy"
    ]
    assert len(missing) == 1
    assert missing[0].value["state"] == "absent"
    assert missing[0].value["response_status"] == 204


def test_http_only_hsts_is_not_applicable_and_error_response_is_indeterminate():
    http_response = HttpInspectionResult(
        url="http://example.test/",
        final_url="http://example.test/",
        status_code=200,
        headers={},
    )
    http_scan = ScanResult()
    attach_http_evidence(http_scan, http_response)
    hsts = next(
        item
        for item in http_scan.observations
        if item.kind == "web.security_header"
        and item.value["header_name"] == "Strict-Transport-Security"
    )
    assert hsts.value["state"] == "not_applicable"
    assert analyze_security_headers("http://example.test/", {}) == []

    error_response = HttpInspectionResult(
        url="https://example.test/missing",
        final_url="https://example.test/missing",
        status_code=404,
        headers={},
        findings=analyze_security_headers(
            "https://example.test/missing", {}, response_status=404
        ),
    )
    error_scan = ScanResult()
    attach_http_evidence(error_scan, error_response)
    csp = next(
        item
        for item in error_scan.observations
        if item.kind == "web.security_header"
        and item.value["header_name"] == "Content-Security-Policy"
    )
    assert error_response.findings == []
    assert csp.value["state"] == "indeterminate_error_response"
    assert csp.value["observed_state"] == "absent"


def test_weak_headers_are_potential_low_severity_findings():
    findings = analyze_security_headers(
        "https://example.test/",
        {
            "Strict-Transport-Security": "max-age=60",
            "Content-Security-Policy": "script-src 'unsafe-inline'",
            "X-Content-Type-Options": "off",
            "X-Frame-Options": "allow",
            "Referrer-Policy": "unsafe-url",
            "Permissions-Policy": "camera=*",
        },
    )
    assert len(findings) == 6
    assert all(item.severity == Severity.LOW for item in findings)
    assert all(item.confidence == "potential" for item in findings)


def test_unusual_service_port_is_an_informational_observation_only():
    findings = analyze_service_exposure(
        [Host("192.0.2.1", ports=[Port(2222, "tcp", "open", "ssh", "OpenSSH", "9")])]
    )
    assert len(findings) == 1
    assert findings[0].severity == Severity.INFORMATIONAL
    assert findings[0].confidence == "potential"
    assert "Verify" in findings[0].recommendation

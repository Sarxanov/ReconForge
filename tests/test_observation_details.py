import json
import re

from reconforge.cli import _display_assessment
from reconforge.core.models import (
    Evidence,
    Observation,
    ScanResult,
)
from reconforge.reporter import generate_report
from reconforge.reporting.html import generate_html_report
from reconforge.reporting.json_report import generate_json_report


def _observation(kind, value):
    return Observation(
        id=f"observation-{kind}",
        asset_id="192.0.2.10",
        kind=kind,
        value=value,
        source="fixture",
        evidence_ids=["evidence-1"],
    )


def test_observation_details_are_consistent_across_all_report_formats(capsys):
    observations = [
        _observation(
            "network.host_state",
            {"state": "up", "hostnames": ["app.example.test"]},
        ),
        _observation(
            "network.port",
            {
                "number": 8443,
                "protocol": "tcp",
                "service": "https",
                "product": "nginx",
                "version": "1.25",
                "state": "open",
            },
        ),
        _observation(
            "web.technology_hint",
            {
                "name": "nginx",
                "detection_source": "Server response header",
                "endpoint": "https://app.example.test:8443/",
                "confidence": "medium",
            },
        ),
        _observation(
            "web.cookie_attributes",
            {
                "name": "session_id",
                "secure": True,
                "httponly": True,
                "samesite": "lax",
                "endpoint": "https://app.example.test/",
                "value": "cookie-value-secret",
            },
        ),
        _observation(
            "web.http_response",
            {
                "endpoint": "https://app.example.test/",
                "response_status": 200,
                "content_type": "text/html",
                "server": "nginx",
            },
        ),
        _observation(
            "dns.record.a",
            {"record_type": "A", "value": "192.0.2.10", "ttl": 120},
        ),
    ]
    scan = ScanResult(observations=observations, evidence=[
        Evidence("evidence-1", "fixture", "typed observation evidence")
    ])

    markdown = generate_report(scan)
    encoded = generate_json_report(scan)
    html = generate_html_report(scan)
    _display_assessment(scan, "192.0.2.10", no_color=True)
    rich = capsys.readouterr().out

    for output in (markdown, encoded, html, rich):
        compact = re.sub(r"\s+", "", output)
        assert "app.example.test" in compact
        assert "8443" in compact
        assert "nginx" in compact
        assert "session_id" in compact
        assert "cookie-value-secret" not in compact
    for output in (markdown, html, rich):
        assert "Server response header" in output
        assert "Secure: yes" in output
        assert "HttpOnly: yes" in output
        assert "192.0.2.10" in output
    structured = json.loads(encoded)
    assert structured["schema_version"] == 2
    assert structured["observations"][3]["value"]["name"] == "session_id"
    assert "value" not in structured["observations"][3]["value"]
    assert "detection source: Server response header" in structured["observations"][2]["display_details"]


def test_header_details_explain_hsts_and_error_response_context_across_formats(capsys):
    observations = [
        _observation(
            "web.security_header",
            {
                "header_name": "Strict-Transport-Security",
                "state": "not_applicable",
                "observed_state": "absent",
                "observed_value": None,
                "response_status": 200,
                "endpoint": "http://app.example.test/",
                "response_context": "HTTP response received.",
                "observed_at": "2026-12-11T00:00:00+00:00",
            },
        ),
        _observation(
            "web.security_header",
            {
                "header_name": "Content-Security-Policy",
                "state": "indeterminate_error_response",
                "observed_state": "absent",
                "observed_value": None,
                "response_status": 404,
                "endpoint": "https://app.example.test/missing",
                "response_context": "HTTP error response; header configuration may belong to a proxy or error handler.",
                "observed_at": "2026-12-11T00:00:00+00:00",
            },
        ),
    ]
    scan = ScanResult(observations=observations)

    markdown = generate_report(scan)
    encoded = generate_json_report(scan)
    html = generate_html_report(scan)
    _display_assessment(scan, "app.example.test", no_color=True)
    rich = capsys.readouterr().out

    for output in (markdown, encoded, html, rich):
        normalized = re.sub(r"\s+", "", output)
        normalized = normalized.lower()
        assert "hstsisonlyapplicabletohttpsresponses" in normalized
        assert "indeterminate_error_response" in normalized or "indeterminate(httperrorresponse" in normalized
        assert "httpstatus:404" in normalized
        assert "proxyorerrorhandler" in normalized
    assert "Strict-Transport-Security was not observed" not in markdown

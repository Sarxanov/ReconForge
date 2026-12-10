from reconforge.core.models import Severity
from reconforge.core.models import Host, Port
from reconforge.modules.security.checks import analyze_security_headers, analyze_service_exposure


def test_missing_headers_are_informational_and_hsts_is_https_only():
    findings = analyze_security_headers("http://example.test/", {})
    assert len(findings) == 5
    assert all(item.severity == Severity.INFORMATIONAL for item in findings)
    assert all(item.confidence == "observed" for item in findings)
    assert any("clickjacking" in item.description for item in findings)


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

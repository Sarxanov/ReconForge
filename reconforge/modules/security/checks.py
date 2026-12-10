"""Evidence-based security header checks."""

from __future__ import annotations

from hashlib import sha256
from urllib.parse import urlsplit

from ...core.models import Finding, Severity
from ...http_inspector import SECURITY_HEADERS


_RECOMMENDATIONS = {
    "Strict-Transport-Security": "For HTTPS sites, configure an appropriate max-age and consider includeSubDomains after validating subdomain readiness.",
    "Content-Security-Policy": "Define a restrictive Content-Security-Policy appropriate to the application.",
    "X-Content-Type-Options": "Set X-Content-Type-Options to nosniff.",
    "X-Frame-Options": "Set a compatible frame-ancestors CSP directive or X-Frame-Options.",
    "Referrer-Policy": "Use a policy that limits cross-origin referrer disclosure, such as strict-origin-when-cross-origin.",
    "Permissions-Policy": "Explicitly restrict browser features the application does not need.",
}
_MISSING_HEADER_IMPACT = {
    "Strict-Transport-Security": "Browsers may not be instructed to prefer HTTPS on later visits, increasing exposure to downgrade or interception risks.",
    "Content-Security-Policy": "The response does not provide a browser-enforced policy to limit content sources and reduce some injection impact.",
    "X-Content-Type-Options": "Without nosniff, browsers may infer content types differently from the declared media type.",
    "X-Frame-Options": "No framing policy was observed; depending on application behavior, this can leave clickjacking protections to other controls.",
    "Referrer-Policy": "The response does not specify how much referrer information browsers should disclose to other origins.",
    "Permissions-Policy": "The response does not declare restrictions for browser features that the application may not need.",
}


def analyze_security_headers(url: str, headers: dict[str, str]) -> list[Finding]:
    """Report missing and clearly weak header configurations without overclaiming."""
    values = {key.lower(): value.strip() for key, value in headers.items()}
    findings: list[Finding] = []
    for header in SECURITY_HEADERS:
        value = values.get(header.lower())
        if header == "Strict-Transport-Security" and urlsplit(url).scheme.lower() != "https":
            continue
        if value is None:
            findings.append(
                _make_finding(
                    url,
                    header,
                    f"{header} was not observed. {_MISSING_HEADER_IMPACT[header]}",
                    Severity.INFORMATIONAL,
                    "observed",
                    "The header is absent from this response; whether it is required depends on the application and deployment.",
                )
            )
            continue
        weak_reason = _weak_header_reason(header, value)
        if weak_reason:
            findings.append(
                _make_finding(
                    url,
                    header,
                    weak_reason,
                    Severity.LOW,
                    "potential",
                    "Review the policy and adjust it to the application's intended security behavior.",
                )
            )
    return findings


def analyze_service_exposure(hosts) -> list[Finding]:
    """Flag observed service/port mismatches as low-confidence inventory notes."""
    expected_ports = {
        "ssh": {22},
        "telnet": {23},
        "smtp": {25, 465, 587},
        "domain": {53},
        "dns": {53},
        "http": {80, 8000, 8080, 8888},
        "https": {443, 8443, 9443},
        "ftp": {21},
        "mysql": {3306},
        "postgresql": {5432},
        "redis": {6379},
    }
    findings: list[Finding] = []
    for host in hosts:
        for port in host.ports:
            expected = expected_ports.get(port.service.lower())
            if (
                port.state.lower() != "open"
                or port.number is None
                or expected is None
                or port.number in expected
            ):
                continue
            description = (
                f"Nmap identified {port.service} on TCP/UDP port {port.number}, "
                "which differs from the common port mapping for that service."
            )
            identifier = sha256(
                f"{host.address}|{port.protocol}|{port.number}|{port.service}".encode()
            ).hexdigest()[:16]
            findings.append(
                Finding(
                    id=f"service-{identifier}",
                    title="Service on an uncommon port",
                    description=description,
                    severity=Severity.INFORMATIONAL,
                    category="network-service",
                    affected_asset=host.address,
                    evidence=f"{port.protocol}/{port.number}: {port.service} ({port.product} {port.version})".strip(),
                    recommendation="Verify that the service and its exposure on this port are intentional.",
                    confidence="potential",
                )
            )
    return findings


def _weak_header_reason(header: str, value: str) -> str:
    lower = value.lower()
    if header == "Strict-Transport-Security":
        try:
            max_age = int(next(
                part.split("=", 1)[1]
                for part in lower.split(";")
                if part.strip().startswith("max-age=")
            ))
        except (StopIteration, ValueError):
            return "Strict-Transport-Security is present but has no valid max-age directive."
        if max_age < 15_552_000:
            return f"Strict-Transport-Security max-age is {max_age} seconds, below the six-month review threshold."
    elif header == "Content-Security-Policy":
        if (
            "unsafe-inline" in lower
            or "unsafe-eval" in lower
            or any(
                source.strip() == "*"
                for directive in lower.split(";")
                for source in directive.split()[1:]
            )
        ):
            return "Content-Security-Policy includes a broadly permissive source directive."
        if not any(item.strip().startswith("default-src") for item in lower.split(";")):
            return "Content-Security-Policy does not define a default-src directive."
    elif header == "X-Content-Type-Options" and lower != "nosniff":
        return f"X-Content-Type-Options has the unexpected value {value!r}."
    elif header == "X-Frame-Options" and lower not in {"deny", "sameorigin"}:
        return "X-Frame-Options does not use a recognized DENY or SAMEORIGIN value."
    elif header == "Referrer-Policy" and lower in {"unsafe-url", "no-referrer-when-downgrade"}:
        return f"Referrer-Policy uses a potentially permissive value: {value}."
    elif header == "Permissions-Policy" and "*" in value:
        return "Permissions-Policy contains a wildcard feature allowance."
    return ""


def _make_finding(
    url: str, header: str, description: str, severity: Severity, confidence: str,
    recommendation: str,
) -> Finding:
    identifier = sha256(f"{url}|{header}|{description}".encode()).hexdigest()[:16]
    return Finding(
        id=f"header-{identifier}",
        title=f"{header} configuration",
        description=description,
        severity=severity,
        category="web-headers",
        affected_asset=url,
        evidence=f"{header}: {description}",
        recommendation=recommendation or _RECOMMENDATIONS[header],
        confidence=confidence,
    )

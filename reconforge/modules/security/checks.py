"""Evidence-based security header checks."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from hashlib import sha256
from urllib.parse import urlsplit

from ...core.models import Asset, Evidence, Finding, Observation, ScanResult, Severity
from ...http_inspector import SECURITY_HEADERS

_RECOMMENDATIONS = {
    "Strict-Transport-Security": "For HTTPS sites, configure an appropriate max-age and consider includeSubDomains after validating subdomain readiness.",
    "Content-Security-Policy": "Define a restrictive Content-Security-Policy appropriate to the application.",
    "X-Content-Type-Options": "Set X-Content-Type-Options to nosniff.",
    "X-Frame-Options": "Set a compatible frame-ancestors CSP directive or X-Frame-Options.",
    "Referrer-Policy": "Use a policy that limits cross-origin referrer disclosure, such as strict-origin-when-cross-origin.",
    "Permissions-Policy": "Explicitly restrict browser features the application does not need.",
}
def analyze_security_headers(
    url: str, headers: dict[str, str], *, response_status: int | None = 200
) -> list[Finding]:
    """Report only present, empty, malformed, or weakly configured headers."""
    if response_status is None or response_status >= 400:
        return []
    values = {key.lower(): value.strip() for key, value in headers.items()}
    findings: list[Finding] = []
    for header in SECURITY_HEADERS:
        value = values.get(header.lower())
        if header == "Strict-Transport-Security" and urlsplit(url).scheme.lower() != "https":
            continue
        if value is None:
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
                    _recommendation_for(header, weak_reason),
                    value,
                )
            )
    return findings


def security_header_state(
    header: str, value: str | None, *, response_status: int | None = None
) -> str:
    """Classify a successful response's header as absent, empty, malformed, or weak."""
    if response_status is not None and response_status >= 400:
        return "indeterminate_error_response"
    if value is None:
        return "absent"
    value = value.strip()
    if not value:
        return "empty"
    reason = _weak_header_reason(header, value)
    if not reason:
        return "present"
    if any(
        marker in reason.lower()
        for marker in ("no valid", "unexpected value", "does not use a recognized")
    ):
        return "malformed"
    return "weak"


def attach_http_evidence(
    scan: ScanResult,
    inspection,
    *,
    source: str = "web",
    asset_id: str | None = None,
) -> str:
    """Record one immutable response and link its evidence to header observations."""
    if inspection.status_code is None or inspection.error:
        if inspection.findings:
            raise ValueError("HTTP findings require a successfully received response")
        return ""

    endpoint = inspection.final_url or inspection.url
    parsed = urlsplit(endpoint)
    hostname = parsed.hostname or endpoint
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    asset_id = asset_id or f"web:{hostname}:{port}"
    if not any(asset.id == asset_id for asset in scan.assets):
        scan.assets.append(
            Asset(
                id=asset_id,
                address=hostname,
                hostname=hostname,
                asset_type="web",
                metadata={"url": endpoint},
            )
        )

    observed_at = datetime.now(timezone.utc).isoformat()
    response_value = {
        "endpoint": endpoint,
        "response_status": inspection.status_code,
        "headers": dict(inspection.headers),
        "observed_at": observed_at,
    }
    serialized = json.dumps(response_value, sort_keys=True, separators=(",", ":"))
    evidence_id = "evidence-http-" + sha256(serialized.encode()).hexdigest()[:20]
    evidence = Evidence(
        id=evidence_id,
        source=source,
        value=serialized,
        collected_at=observed_at,
    )
    existing = next((item for item in scan.evidence if item.id == evidence_id), None)
    if existing is not None and existing != evidence:
        raise ValueError(f"Evidence ID collision for {evidence_id}")
    if existing is None:
        scan.evidence.append(evidence)

    response_observation_id = f"observation-{evidence_id}"
    if not any(
        item.id == response_observation_id for item in scan.observations
    ):
        scan.observations.append(
            Observation(
                id=response_observation_id,
                asset_id=asset_id,
                kind="web.http_response",
                value=response_value,
                source=source,
                evidence_ids=[evidence_id],
                observed_at=observed_at,
            )
        )

    values = {name.lower(): value for name, value in inspection.headers.items()}
    header_evidence: dict[str, str] = {}
    for header in SECURITY_HEADERS:
        observed_value = values.get(header.lower())
        observed_state = security_header_state(header, observed_value)
        state = (
            "not_applicable"
            if header == "Strict-Transport-Security"
            and parsed.scheme.lower() != "https"
            else security_header_state(
                header,
                observed_value,
                response_status=inspection.status_code,
            )
        )
        observation_value = {
            "header_name": header,
            "observed_value": observed_value,
            "state": state,
            "observed_state": observed_state,
            "response_status": inspection.status_code,
            "response_context": (
                "HTTP error response; header configuration may belong to a proxy or error handler."
                if inspection.status_code >= 400
                else "HTTP response received."
            ),
            "endpoint": endpoint,
            "observed_at": observed_at,
        }
        observation_id = "observation-header-" + sha256(
            f"{evidence_id}|{header}".encode()
        ).hexdigest()[:20]
        if not any(item.id == observation_id for item in scan.observations):
            scan.observations.append(
                Observation(
                    id=observation_id,
                    asset_id=asset_id,
                    kind="web.security_header",
                    value=observation_value,
                    source=source,
                    evidence_ids=[evidence_id],
                    observed_at=observed_at,
                )
            )
        header_evidence[header.lower()] = evidence_id

    known_headers = {header.lower() for header in SECURITY_HEADERS}
    for finding in inspection.findings:
        finding_header = next(
            (name for name in known_headers if finding.title.lower().startswith(name)),
            None,
        )
        if finding_header is None or finding_header not in header_evidence:
            raise ValueError(
                f"HTTP finding {finding.id} does not identify a supporting header"
            )
        finding.evidence_ids = [header_evidence[finding_header]]
    return evidence_id


def _recommendation_for(header: str, reason: str) -> str:
    if "empty" in reason.lower():
        return f"Provide a non-empty, valid {header} value appropriate to the endpoint."
    if header == "Strict-Transport-Security" and "max-age" in reason.lower():
        return "On HTTPS, configure a valid HSTS max-age after reviewing deployment readiness."
    if header == "Content-Security-Policy" and "permissive" in reason.lower():
        return "Remove unnecessary broad sources from Content-Security-Policy and validate the resulting policy."
    if header == "X-Content-Type-Options":
        return "Set X-Content-Type-Options to nosniff."
    if header == "X-Frame-Options":
        return "Use a supported framing policy, or define an appropriate CSP frame-ancestors directive."
    return _RECOMMENDATIONS[header]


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
    if not value.strip():
        return f"{header} is present but empty."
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
    recommendation: str, observed_value: str,
) -> Finding:
    identifier = sha256(f"{url}|{header}|{description}".encode()).hexdigest()[:16]
    return Finding(
        id=f"header-{identifier}",
        title=f"{header} configuration",
        description=description,
        severity=severity,
        category="web-headers",
        affected_asset=url,
        evidence=f"{header}: {observed_value}",
        recommendation=recommendation or _RECOMMENDATIONS[header],
        confidence=confidence,
    )

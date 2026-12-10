"""Certificate and negotiated TLS inspection with verification enabled."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import socket
import ssl
from urllib.parse import urlsplit

from ...core.exceptions import ScopeError
from ...core.scope import ScopeManager


@dataclass
class TLSInspectionResult:
    host: str
    port: int
    certificate_subject: str = ""
    certificate_issuer: str = ""
    not_before: str = ""
    not_after: str = ""
    expired: bool | None = None
    hostname_matches: bool | None = None
    tls_version: str = ""
    certificate_verified: bool | None = None
    error: str = ""


def inspect_tls(
    target: str,
    scope: ScopeManager,
    *,
    timeout: float = 5.0,
    confirmed: bool = False,
) -> TLSInspectionResult:
    """Connect using the platform trust store; never disable verification."""
    if timeout <= 0 or timeout > 30:
        raise ValueError("TLS timeout must be greater than zero and at most 30 seconds")
    parsed = urlsplit(target if "://" in target else f"https://{target}")
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("TLS target must be an HTTPS URL or hostname")
    if scope.require_confirmation and not confirmed:
        raise ScopeError("Explicit confirmation is required for TLS inspection")
    scope.validate_url(f"https://{parsed.hostname}:{parsed.port or 443}/")
    host = parsed.hostname
    port = parsed.port or 443
    result = TLSInspectionResult(host=host, port=port)
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as connection:
                certificate = connection.getpeercert()
                result.certificate_subject = _format_name(certificate.get("subject", ()))
                result.certificate_issuer = _format_name(certificate.get("issuer", ()))
                result.not_before = certificate.get("notBefore", "")
                result.not_after = certificate.get("notAfter", "")
                if result.not_after:
                    expires = ssl.cert_time_to_seconds(result.not_after)
                    result.expired = expires < datetime.now(timezone.utc).timestamp()
                result.hostname_matches = True
                result.tls_version = connection.version() or ""
                result.certificate_verified = True
    except ssl.SSLCertVerificationError as exc:
        result.certificate_verified = False
        if "certificate has expired" in str(exc).lower():
            result.expired = True
        result.hostname_matches = (
            False if "hostname" in str(exc).lower() or "ip address mismatch" in str(exc).lower()
            else None
        )
        result.error = f"Certificate verification failed: {exc}"
    except (OSError, ssl.SSLError, ScopeError) as exc:
        result.error = str(exc)
    return result


def _format_name(name) -> str:
    return ", ".join(
        f"{key}={value}"
        for group in name
        for key, value in group
    )

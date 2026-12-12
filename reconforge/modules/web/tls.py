"""Certificate and negotiated TLS inspection with pinned, verified connections."""

from __future__ import annotations

import math
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

from ...core.exceptions import ScopeError
from ...core.scope import ResolvedTarget, ScopeManager
from .connection import connect_numeric


@dataclass
class TLSInspectionResult:
    host: str
    port: int
    certificate_subject: str = ""
    certificate_issuer: str = ""
    subject_alt_names: list[dict[str, str]] = field(default_factory=list)
    not_before: str = ""
    not_after: str = ""
    certificate_expiry: str = ""
    expired: bool | None = None
    hostname_matches: bool | None = None
    tls_version: str = ""
    tls_cipher: str = ""
    tls_cipher_bits: int | None = None
    tls_protocol_probe_status: str = "not_probed"
    certificate_verified: bool | None = None
    chain_validated: bool | None = None
    chain_certificate_count: int | None = None
    endpoint_address: str = ""
    resolved_addresses: list[str] = field(default_factory=list)
    error: str = ""


def inspect_tls(
    target: str,
    scope: ScopeManager,
    *,
    timeout: float = 5.0,
    confirmed: bool = False,
) -> TLSInspectionResult:
    """Inspect an HTTPS target using a pinned IP and original-hostname SNI."""
    if not math.isfinite(timeout) or timeout <= 0 or timeout > 30:
        raise ValueError("TLS timeout must be greater than zero and at most 30 seconds")
    candidate = target if "://" in target else f"https://{target}"
    try:
        scope.validate_url(candidate)
        parsed = urlsplit(candidate)
        hostname = parsed.hostname or ""
        port = parsed.port or 443
    except ScopeError:
        raise
    except ValueError as exc:
        raise ValueError(f"Invalid TLS target: {exc}") from exc
    if parsed.scheme.lower() != "https" or not hostname:
        raise ValueError("TLS target must be an HTTPS URL or hostname")
    if scope.require_confirmation and not confirmed:
        raise ScopeError("Explicit confirmation is required for TLS inspection")
    try:
        destination: ResolvedTarget = scope.resolve_url(candidate)
        scope.validate_resolved(destination)
    except ScopeError as exc:
        raise ScopeError(f"Unable to authorize TLS destination: {exc}") from exc

    result = TLSInspectionResult(
        host=hostname,
        port=port,
        resolved_addresses=list(destination.addresses),
    )
    context = ssl.create_default_context()
    errors: list[str] = []
    for address in destination.addresses:
        result.endpoint_address = address
        try:
            raw = connect_numeric(address, port, timeout)
            try:
                with context.wrap_socket(raw, server_hostname=hostname) as connection:
                    certificate = connection.getpeercert()
                    if certificate is None:
                        raise ssl.SSLError("Peer certificate unavailable")
                    result.certificate_subject = _format_name(
                        certificate.get("subject", ())
                    )
                    result.certificate_issuer = _format_name(
                        certificate.get("issuer", ())
                    )
                    subject_alt_names = certificate.get("subjectAltName", ())
                    if isinstance(subject_alt_names, tuple):
                        result.subject_alt_names = [
                            {"type": str(kind), "value": str(value)}
                            for kind, value in subject_alt_names
                            if isinstance(kind, str) and isinstance(value, str)
                        ]
                    not_before = certificate.get("notBefore", "")
                    not_after = certificate.get("notAfter", "")
                    result.not_before = (
                        not_before if isinstance(not_before, str) else ""
                    )
                    result.not_after = (
                        not_after if isinstance(not_after, str) else ""
                    )
                    result.certificate_expiry = result.not_after
                    if result.not_after:
                        expires = ssl.cert_time_to_seconds(result.not_after)
                        result.expired = (
                            expires < datetime.now(timezone.utc).timestamp()
                        )
                    result.hostname_matches = True
                    result.tls_version = connection.version() or ""
                    cipher = connection.cipher()
                    if isinstance(cipher, tuple) and len(cipher) >= 3:
                        result.tls_cipher = str(cipher[0] or "")
                        result.tls_cipher_bits = (
                            int(cipher[2]) if isinstance(cipher[2], int) else None
                        )
                    result.certificate_verified = True
                    result.chain_validated = True
                    get_verified_chain = getattr(connection, "get_verified_chain", None)
                    if callable(get_verified_chain):
                        try:
                            chain = get_verified_chain()
                        except (OSError, ssl.SSLError):
                            chain = None
                        if chain is not None:
                            result.chain_certificate_count = len(chain)
                    return result
            finally:
                raw.close()
        except ssl.SSLCertVerificationError as exc:
            result.certificate_verified = False
            result.chain_validated = False
            if "certificate has expired" in str(exc).lower():
                result.expired = True
            result.hostname_matches = (
                False
                if "hostname" in str(exc).lower()
                or "ip address mismatch" in str(exc).lower()
                else None
            )
            result.error = f"Certificate verification failed: {exc}"
            return result
        except (OSError, ssl.SSLError, TimeoutError) as exc:
            errors.append(f"{address}: {exc}")
    result.error = "; ".join(errors) or "No authorized TLS destinations were available"
    return result


def _format_name(name) -> str:
    return ", ".join(
        f"{key}={value}"
        for group in name
        for key, value in group
    )


class TLSInspector:
    """Explicit registry adapter for verified TLS certificate inspection."""

    name = "web.tls"
    version = "2.0"
    description = "Inspect one authorized HTTPS endpoint with verification enabled."
    category = "tls"

    def run(
        self,
        target: str,
        scope: ScopeManager,
        *,
        timeout: float = 5.0,
        confirmed: bool = False,
    ) -> TLSInspectionResult:
        return inspect_tls(
            target, scope, timeout=timeout, confirmed=confirmed
        )

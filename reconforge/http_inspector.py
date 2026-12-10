"""Scoped HTTP inspection pinned to DNS addresses validated before connect."""

from __future__ import annotations

from dataclasses import dataclass, field
from http.client import HTTPConnection, HTTPException, HTTPResponse
import math
from time import monotonic
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler
import ssl

from .core.exceptions import ScopeError
from .core.models import Finding
from .core.scope import ResolvedTarget, ScopeManager
from .modules.web.connection import connect_numeric
from .modules.web.technology import identify_technologies

SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)
MAX_RESPONSE_BYTES = 64 * 1024
MAX_REDIRECTS = 5
SENSITIVE_RESPONSE_HEADERS = {
    "set-cookie",
    "set-cookie2",
    "authorization",
    "www-authenticate",
    "proxy-authorization",
    "proxy-authenticate",
    "cookie",
}
REDIRECT_CODES = {301, 302, 303, 307, 308}


class HttpInspectionError(ValueError):
    """Raised for invalid inspection input or a scope violation."""


@dataclass
class HttpInspectionResult:
    """Observed HTTP response and security-header findings."""

    url: str
    final_url: str = ""
    status_code: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    present_security_headers: list[str] = field(default_factory=list)
    missing_security_headers: list[str] = field(default_factory=list)
    error: str = ""
    redirected: bool = False
    response_time_ms: float | None = None
    content_type: str = ""
    server: str = ""
    technologies: list[dict[str, str]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


class _PinnedHTTPConnection(HTTPConnection):
    """HTTPConnection that opens a socket to a validated IP literal only."""

    def __init__(
        self,
        host: str,
        port: int,
        address: str,
        timeout: float,
        context: ssl.SSLContext | None,
    ) -> None:
        super().__init__(host, port, timeout=timeout)
        self.address = address
        self.context = context

    def connect(self) -> None:
        connection = connect_numeric(self.address, self.port, self.timeout)
        try:
            if self.context is not None:
                connection = self.context.wrap_socket(
                    connection, server_hostname=self.host
                )
            self.sock = connection
        except BaseException:
            connection.close()
            raise


def _validate_url(url: str) -> str:
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise HttpInspectionError(f"Invalid URL: {exc}") from exc
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise HttpInspectionError(
            "URL must be an absolute HTTP(S) URL without credentials"
        )
    return url


def _authority(hostname: str, port: int, scheme: str) -> str:
    host = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    default_port = 443 if scheme == "https" else 80
    return host if port == default_port else f"{host}:{port}"


def _request_target(url: str) -> tuple[str, str, int, str]:
    parsed = urlsplit(url)
    hostname = parsed.hostname or ""
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"
    return hostname, scheme, port, path


def _safe_headers(items) -> dict[str, str]:
    """Keep useful metadata but redact cookie and authentication values."""
    headers: dict[str, str] = {}
    for key, value in items:
        normalized = key.strip()
        lowered = normalized.lower()
        sensitive = lowered in SENSITIVE_RESPONSE_HEADERS or any(
            marker in lowered
            for marker in ("token", "api-key", "api_key", "secret", "auth-key")
        )
        headers[normalized] = (
            "[redacted]"
            if sensitive
            else value.strip()
        )
    return headers


class _ScopedRedirectHandler(HTTPRedirectHandler):
    """Compatibility helper that validates a redirect before urllib follows it."""

    def __init__(self, scope: ScopeManager) -> None:
        super().__init__()
        self.scope = scope

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            self.scope.validate_url(newurl)
        except ScopeError as exc:
            raise HttpInspectionError(f"Redirect blocked: {exc}") from exc
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _SameHostRedirectHandler(HTTPRedirectHandler):
    """Compatibility helper retained from the ReconForge 1.0 API."""

    def __init__(self, original_host: str) -> None:
        super().__init__()
        self.original_host = original_host.lower()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        destination = urlsplit(newurl)
        if (destination.hostname or "").lower() != self.original_host:
            raise HttpInspectionError(
                "Redirect blocked because it points to a different host"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _request_once(
    url: str,
    address: str,
    timeout: float,
    user_agent: str,
) -> tuple[int, str, dict[str, str], bytes]:
    hostname, scheme, port, path = _request_target(url)
    context = ssl.create_default_context() if scheme == "https" else None
    connection = _PinnedHTTPConnection(hostname, port, address, timeout, context)
    try:
        connection.putrequest(
            "GET", path, skip_host=True, skip_accept_encoding=True
        )
        connection.putheader("Host", _authority(hostname, port, scheme))
        connection.putheader("User-Agent", user_agent)
        connection.putheader("Accept-Encoding", "identity")
        connection.putheader("Connection", "close")
        connection.endheaders()
        response: HTTPResponse = connection.getresponse()
        headers = _safe_headers(response.getheaders())
        body = response.read(MAX_RESPONSE_BYTES)
        return response.status, response.reason or "", headers, body
    finally:
        connection.close()


def _pinned_request(
    url: str,
    scope: ScopeManager,
    timeout: float,
    user_agent: str,
    destination: ResolvedTarget | None = None,
) -> tuple[int, str, dict[str, str], bytes]:
    try:
        destination = destination or scope.resolve_url(url)
        scope.validate_resolved(destination)
    except ScopeError as exc:
        raise HttpInspectionError(str(exc)) from exc

    failures: list[str] = []
    for address in destination.addresses:
        try:
            return _request_once(url, address, timeout, user_agent)
        except (OSError, HTTPException, ssl.SSLError, TimeoutError) as exc:
            failures.append(f"{address}: {exc}")
    detail = "; ".join(failures) or "no validated destinations"
    raise OSError(detail)


def inspect_http_url(
    url: str,
    timeout: float = 10.0,
    user_agent: str = "ReconForge/2.1 (authorized security assessment)",
    *,
    scope: ScopeManager | None = None,
    confirmed: bool = False,
) -> HttpInspectionResult:
    """Inspect one scoped HTTP(S) URL, pinning each validated DNS destination."""
    _validate_url(url)
    if not math.isfinite(timeout) or timeout <= 0 or timeout > 60:
        raise HttpInspectionError("Timeout must be greater than zero and at most 60 seconds")
    if scope is None:
        raise HttpInspectionError("A configured ScopeManager is required for HTTP inspection")
    if scope.require_confirmation and not confirmed:
        raise HttpInspectionError("Explicit confirmation is required for HTTP inspection")
    try:
        scope.validate_url(url)
    except ScopeError as exc:
        raise HttpInspectionError(str(exc)) from exc

    result = HttpInspectionResult(url=url)
    started = monotonic()
    current_url = url
    visited = {url}
    pinned_next: ResolvedTarget | None = None
    for redirect_count in range(MAX_REDIRECTS + 1):
        result.final_url = current_url
        try:
            status, _reason, headers, body = _pinned_request(
                current_url, scope, timeout, user_agent, pinned_next
            )
            pinned_next = None
        except HttpInspectionError:
            raise
        except (OSError, HTTPException, ssl.SSLError, TimeoutError) as exc:
            result.error = str(exc)
            break
        result.status_code = status
        result.headers = _safe_headers(headers.items())
        lower_headers = {key.lower(): value for key, value in headers.items()}
        location = lower_headers.get("location")
        if status in REDIRECT_CODES and location:
            destination_url = urljoin(current_url, location)
            try:
                _validate_url(destination_url)
                # Resolve and validate now, before following the redirect.
                pinned_next = scope.resolve_url(destination_url)
                scope.validate_resolved(pinned_next)
            except (HttpInspectionError, ScopeError) as exc:
                raise HttpInspectionError(f"Redirect blocked: {exc}") from exc
            if destination_url in visited:
                result.error = "Redirect loop detected"
                break
            if redirect_count == MAX_REDIRECTS:
                result.error = f"Redirect limit exceeded ({MAX_REDIRECTS})"
                break
            visited.add(destination_url)
            current_url = destination_url
            result.redirected = True
            continue
        # A non-2xx HTTP status is a valid response observation, not an
        # inspection failure. Preserve the status code and headers as evidence.
        break

    result.response_time_ms = round((monotonic() - started) * 1000, 2)
    if result.status_code is None:
        return result
    lower_headers = {key.lower(): value for key, value in result.headers.items()}
    result.content_type = lower_headers.get("content-type", "")
    result.server = lower_headers.get("server", "")
    result.present_security_headers = [
        header for header in SECURITY_HEADERS if header.lower() in lower_headers
    ]
    result.missing_security_headers = [
        header
        for header in SECURITY_HEADERS
        if header not in result.present_security_headers
    ]
    result.technologies = identify_technologies(result.headers, body if not result.error else b"")
    from .modules.security.checks import analyze_security_headers

    result.findings = analyze_security_headers(result.final_url or url, result.headers)
    return result


inspect_url = inspect_http_url


"""Conservative HTTP security-header inspection for explicitly supplied URLs."""

from __future__ import annotations

from dataclasses import dataclass, field
from time import monotonic
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    Request,
    build_opener,
)

from .core.exceptions import ScopeError
from .core.models import Finding
from .core.scope import ScopeManager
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
SENSITIVE_RESPONSE_HEADERS = {
    "set-cookie",
    "set-cookie2",
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
}


class HttpInspectionError(ValueError):
    """Raised for invalid inspection input."""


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


class _SameHostRedirectHandler(HTTPRedirectHandler):
    """Allow redirects only when the destination keeps the original host."""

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


def _validate_url(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HttpInspectionError("URL must be an absolute http:// or https:// URL")
    if parsed.username is not None or parsed.password is not None:
        raise HttpInspectionError("URL credentials are not allowed")
    return url


class _ScopedRedirectHandler(HTTPRedirectHandler):
    def __init__(self, scope: ScopeManager) -> None:
        super().__init__()
        self.scope = scope

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            self.scope.validate_url(newurl)
        except ScopeError as exc:
            raise HttpInspectionError(f"Redirect blocked: {exc}") from exc
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def inspect_http_url(
    url: str,
    timeout: float = 10.0,
    user_agent: str = "ReconForge/2.0 (authorized security assessment)",
    *,
    scope: ScopeManager | None = None,
    confirmed: bool = False,
) -> HttpInspectionResult:
    """Inspect one explicitly supplied HTTP(S) URL without making extra requests."""

    _validate_url(url)
    if timeout <= 0 or timeout > 60:
        raise HttpInspectionError("Timeout must be greater than zero and at most 60 seconds")
    if scope is None:
        raise HttpInspectionError("A configured ScopeManager is required for HTTP inspection")
    if scope.require_confirmation and not confirmed:
        raise HttpInspectionError("Explicit confirmation is required for HTTP inspection")
    try:
        scope.validate_url(url)
    except ScopeError as exc:
        raise HttpInspectionError(str(exc)) from exc
    request = Request(url, headers={"User-Agent": user_agent}, method="GET")
    opener = build_opener(_ScopedRedirectHandler(scope))
    result = HttpInspectionResult(url=url)
    started = monotonic()
    body = b""
    try:
        with opener.open(request, timeout=timeout) as response:
            result.status_code = response.getcode()
            result.final_url = response.geturl()
            scope.validate_url(result.final_url)
            result.redirected = result.final_url != url
            result.headers = _safe_headers(response.headers.items())
            body = response.read(MAX_RESPONSE_BYTES)
    except HTTPError as exc:
        result.status_code = exc.code
        result.final_url = exc.geturl() or url
        try:
            scope.validate_url(result.final_url)
        except ScopeError as scope_error:
            raise HttpInspectionError(str(scope_error)) from scope_error
        result.headers = _safe_headers(exc.headers.items() if exc.headers else [])
        result.error = f"HTTP error {exc.code}: {exc.reason}"
    except HttpInspectionError:
        raise
    except ScopeError as exc:
        raise HttpInspectionError(str(exc)) from exc
    except (URLError, TimeoutError, OSError) as exc:
        result.error = str(exc)
        return result

    result.response_time_ms = round((monotonic() - started) * 1000, 2)
    lower_headers = {key.lower(): value for key, value in result.headers.items()}
    result.content_type = lower_headers.get("content-type", "")
    result.server = lower_headers.get("server", "")
    result.present_security_headers = [
        header for header in SECURITY_HEADERS if header.lower() in lower_headers
    ]
    result.missing_security_headers = [
        header for header in SECURITY_HEADERS if header not in result.present_security_headers
    ]
    result.technologies = identify_technologies(result.headers, body)
    from .modules.security.checks import analyze_security_headers

    result.findings = analyze_security_headers(url, result.headers)
    return result


def _safe_headers(headers) -> dict[str, str]:
    """Keep useful response metadata while redacting cookie/token values."""
    return {
        key: "[redacted]" if key.lower() in SENSITIVE_RESPONSE_HEADERS else value
        for key, value in headers
    }


inspect_url = inspect_http_url

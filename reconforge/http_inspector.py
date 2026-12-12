"""Scoped HTTP inspection pinned to DNS addresses validated before connect."""

from __future__ import annotations

import math
import ssl
from dataclasses import dataclass, field
from http.client import HTTPConnection, HTTPException, HTTPResponse
from time import monotonic
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler

from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException

from .core.exceptions import ScopeError
from .core.models import Finding
from .core.scope import ResolvedTarget, ScopeManager
from .modules.web.connection import connect_numeric
from .modules.web.technology import extract_page_metadata, identify_technologies

SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)
MAX_RESPONSE_BYTES = 64 * 1024
MAX_PUBLIC_METADATA_BYTES = 16 * 1024
MAX_REDIRECTS = 5
MAX_COOKIE_HEADERS = 64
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
    content_length: int | None = None
    https_inspected: bool = False
    server: str = ""
    technologies: list[dict[str, str]] = field(default_factory=list)
    cookies: list[dict[str, object]] = field(default_factory=list)
    redirect_chain: list[dict[str, object]] = field(default_factory=list)
    page_metadata: dict[str, str] = field(default_factory=dict)
    public_metadata: dict[str, dict[str, object]] = field(default_factory=dict)
    response_body_truncated: bool = False
    findings: list[Finding] = field(default_factory=list)


@dataclass
class _FetchedResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    final_url: str
    redirects: list[dict[str, object]]
    cookies: list[dict[str, object]]
    body_truncated: bool
    response_time_ms: float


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
        if self.timeout is None:
            raise OSError("HTTP connection timeout is not configured")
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
            else _safe_location(value)
            if lowered == "location"
            else value.strip()
        )
    return headers


def _safe_location(value: str) -> str:
    """Keep redirect paths for context while dropping potentially secret queries."""
    parsed = urlsplit(value.strip())
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


def _safe_url(value: str) -> str:
    parsed = urlsplit(value)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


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
    *,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
    include_metadata: bool = False,
):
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
        raw_headers = response.getheaders()
        headers = _safe_headers(raw_headers)
        body = response.read(max_response_bytes + 1)
        truncated = len(body) > max_response_bytes
        body = body[:max_response_bytes]
        result = (response.status, response.reason or "", headers, body)
        if include_metadata:
            location = next(
                (value.strip() for key, value in raw_headers if key.lower() == "location"),
                "",
            )
            return (*result, _cookie_metadata(raw_headers), truncated, location)
        return result
    finally:
        connection.close()


def _pinned_request(
    url: str,
    scope: ScopeManager,
    timeout: float,
    user_agent: str,
    destination: ResolvedTarget | None = None,
    *,
    deadline: float | None = None,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
):
    try:
        destination = destination or scope.resolve_url(url)
        scope.validate_resolved(destination)
    except ScopeError as exc:
        raise HttpInspectionError(str(exc)) from exc

    failures: list[str] = []
    for address in destination.addresses:
        try:
            remaining = timeout
            if deadline is not None:
                remaining = min(timeout, deadline - monotonic())
                if remaining <= 0:
                    raise TimeoutError("Overall HTTP inspection timeout exceeded")
            response = _request_once(
                url,
                address,
                remaining,
                user_agent,
                max_response_bytes=max_response_bytes,
                include_metadata=True,
            )
            if len(response) == 4:
                return (*response, [], False, "")
            if len(response) == 6:
                return (*response, "")
            return response
        except (OSError, HTTPException, ssl.SSLError, TimeoutError) as exc:
            failures.append(f"{address}: {exc}")
    detail = "; ".join(failures) or "no validated destinations"
    raise OSError(detail)


def inspect_http_url(
    url: str,
    timeout: float = 10.0,
    user_agent: str = "ReconForge/3.1.0 (authorized security assessment)",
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

    result = HttpInspectionResult(url=_safe_url(url))
    started = monotonic()
    deadline = started + timeout
    try:
        response = _fetch_chain(
            url,
            scope,
            timeout,
            user_agent,
            deadline=deadline,
        )
    except HttpInspectionError:
        raise
    except (OSError, HTTPException, ssl.SSLError, TimeoutError) as exc:
        result.error = str(exc)
        result.response_time_ms = round((monotonic() - started) * 1000, 2)
        return result

    result.final_url = _safe_url(response.final_url)
    result.status_code = response.status
    result.headers = response.headers
    result.redirect_chain = response.redirects
    result.redirected = bool(response.redirects)
    result.cookies = response.cookies
    result.response_body_truncated = response.body_truncated
    result.response_time_ms = response.response_time_ms
    lower_headers = {key.lower(): value for key, value in result.headers.items()}
    result.content_type = lower_headers.get("content-type", "")
    result.https_inspected = urlsplit(result.final_url).scheme.lower() == "https"
    try:
        result.content_length = int(lower_headers.get("content-length", ""))
    except ValueError:
        result.content_length = None
    result.server = lower_headers.get("server", "")
    result.present_security_headers = [
        header for header in SECURITY_HEADERS if header.lower() in lower_headers
    ]
    if result.status_code is not None and result.status_code < 400:
        result.missing_security_headers = [
            header
            for header in SECURITY_HEADERS
            if header not in result.present_security_headers
        ]
    result.technologies = identify_technologies(result.headers, response.body)
    result.page_metadata = extract_page_metadata(result.headers, response.body)
    if "html" in result.content_type.lower():
        result.public_metadata = _inspect_public_metadata(
            result.final_url,
            scope,
            timeout,
            user_agent,
            deadline,
        )
    from .modules.security.checks import analyze_security_headers

    result.findings = analyze_security_headers(
        result.final_url or url,
        result.headers,
        response_status=result.status_code,
    )
    return result


def _fetch_chain(
    url: str,
    scope: ScopeManager,
    timeout: float,
    user_agent: str,
    *,
    deadline: float,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
) -> _FetchedResponse:
    started = monotonic()
    current_url = url
    visited = {url}
    redirects: list[dict[str, object]] = []
    cookies: list[dict[str, object]] = []
    pinned_next: ResolvedTarget | None = None
    for redirect_count in range(MAX_REDIRECTS + 1):
        response = _pinned_request(
            current_url,
            scope,
            timeout,
            user_agent,
            pinned_next,
            deadline=deadline,
            max_response_bytes=max_response_bytes,
        )
        (
            status,
            _reason,
            headers,
            body,
            response_cookies,
            truncated,
            raw_location,
        ) = response
        headers = _safe_headers(headers.items())
        cookies.extend(response_cookies)
        lower_headers = {key.lower(): value for key, value in headers.items()}
        location = raw_location or lower_headers.get("location")
        if status in REDIRECT_CODES and location:
            destination_url = urljoin(current_url, location)
            try:
                _validate_url(destination_url)
                pinned_next = scope.resolve_url(destination_url)
                scope.validate_resolved(pinned_next)
            except (HttpInspectionError, ScopeError) as exc:
                raise HttpInspectionError(
                    "Redirect blocked: destination is invalid or outside authorized scope"
                ) from exc
            if destination_url in visited:
                raise HttpInspectionError("Redirect loop detected")
            if redirect_count == MAX_REDIRECTS:
                raise HttpInspectionError(
                    f"Redirect limit exceeded ({MAX_REDIRECTS})"
                )
            redirects.append(
                {"from": current_url, "to": destination_url, "status": status}
            )
            visited.add(destination_url)
            current_url = destination_url
            continue
        return _FetchedResponse(
            status=status,
            headers=headers,
            body=body,
            final_url=_safe_url(current_url),
            redirects=[
                {
                    "from": _safe_url(str(item["from"])),
                    "to": _safe_url(str(item["to"])),
                    "status": item["status"],
                }
                for item in redirects
            ],
            cookies=cookies,
            body_truncated=truncated,
            response_time_ms=round((monotonic() - started) * 1000, 2),
        )
    raise HttpInspectionError("Redirect handling terminated unexpectedly")


def _cookie_metadata(headers) -> list[dict[str, object]]:
    """Extract cookie names and security attributes without retaining values."""
    cookies: list[dict[str, object]] = []
    for key, value in headers:
        if key.lower() != "set-cookie" or len(cookies) >= MAX_COOKIE_HEADERS:
            continue
        cookie_pair = value.split(";", 1)[0].strip()
        cookie_name = cookie_pair.split("=", 1)[0].strip()[:128]
        attributes = {}
        for item in value.split(";")[1:]:
            key_value = item.strip().split("=", 1)
            if not key_value[0]:
                continue
            attributes[key_value[0].lower()] = (
                key_value[1].strip() if len(key_value) == 2 else ""
            )
        same_site = attributes.get("samesite", "")
        cookies.append(
            {
                "name": cookie_name,
                "secure": "secure" in attributes,
                "httponly": "httponly" in attributes,
                "samesite": same_site[:32].lower() or None,
                "path": attributes.get("path", "")[:256] or None,
                "domain": attributes.get("domain", "")[:256] or None,
                "max_age": attributes.get("max-age", "")[:32] or None,
                "expires": attributes.get("expires", "")[:64] or None,
            }
        )
    return cookies


def _inspect_public_metadata(
    page_url: str,
    scope: ScopeManager,
    timeout: float,
    user_agent: str,
    deadline: float,
) -> dict[str, dict[str, object]]:
    parsed = urlsplit(page_url)
    results: dict[str, dict[str, object]] = {}
    for filename in ("robots.txt", "sitemap.xml"):
        metadata_url = urlunsplit(
            (parsed.scheme, parsed.netloc, f"/{filename}", "", "")
        )
        if monotonic() >= deadline:
            results[filename] = {"status": "not_checked", "reason": "timeout budget exhausted"}
            continue
        try:
            response = _fetch_chain(
                metadata_url,
                scope,
                min(timeout, 2.0),
                user_agent,
                deadline=deadline,
                max_response_bytes=MAX_PUBLIC_METADATA_BYTES,
            )
        except (HttpInspectionError, OSError, HTTPException, ssl.SSLError, TimeoutError) as exc:
            results[filename] = {"status": "error", "error": str(exc)[:500]}
            continue
        item: dict[str, object] = {
            "status": response.status,
            "final_url": response.final_url,
            "redirects": response.redirects,
            "truncated": response.body_truncated,
        }
        if response.status < 200 or response.status >= 300:
            item["available"] = False
        elif filename == "robots.txt":
            directives = []
            for line in response.body.decode("utf-8", errors="replace").splitlines():
                value = line.strip()
                if value and not value.startswith("#") and ":" in value:
                    name, content = value.split(":", 1)
                    if name.strip().lower() in {"user-agent", "allow", "disallow", "sitemap"}:
                        directives.append(
                            {"directive": name.strip().lower(), "value": content.strip()[:512]}
                        )
                if len(directives) >= 100:
                    break
            item.update({"available": True, "directives": directives})
        else:
            try:
                root = ET.fromstring(response.body)
                locations = sum(
                    element.tag.rsplit("}", 1)[-1].lower() == "loc"
                    for element in root.iter()
                )
                item.update({"available": True, "location_count": locations})
            except (ET.ParseError, DefusedXmlException):
                item.update({"available": True, "parse_status": "invalid_xml"})
        results[filename] = item
    return results


inspect_url = inspect_http_url


class WebInspector:
    name = "web.inspect"
    version = "2.0"
    description = "Bounded scoped HTTP inspection, public metadata, and security-header analysis."
    category = "web"

    def run(self, url, scope, *, timeout=10.0, confirmed=False):
        return inspect_http_url(
            url, timeout=timeout, scope=scope, confirmed=confirmed
        )

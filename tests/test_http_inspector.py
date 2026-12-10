
from unittest.mock import MagicMock, patch
from urllib.error import URLError

import pytest

from reconforge.http_inspector import (
    HttpInspectionError,
    _SameHostRedirectHandler,
    _ScopedRedirectHandler,
    inspect_http_url,
)
from reconforge.core.scope import ScopeManager


SCOPE = ScopeManager(["example.test"])


def _response(status=200, headers=None, url="https://example.test/"):
    response = MagicMock()
    response.getcode.return_value = status
    response.geturl.return_value = url
    response.headers.items.return_value = list((headers or {}).items())
    response.__enter__.return_value = response
    return response


def test_success_and_missing_headers():
    response = _response(
        headers={
            "Content-Security-Policy": "default-src 'self'",
            "Set-Cookie": "session=secret",
        }
    )
    with patch("reconforge.http_inspector.build_opener") as build:
        build.return_value.open.return_value = response
        result = inspect_http_url("https://example.test/", scope=SCOPE, confirmed=True)
    assert result.status_code == 200
    assert "Content-Security-Policy" in result.present_security_headers
    assert "X-Frame-Options" in result.missing_security_headers
    assert result.headers["Set-Cookie"] == "[redacted]"


def test_http_error_preserves_status_and_headers():
    from urllib.error import HTTPError

    error = HTTPError("https://example.test/", 404, "Not Found", {"X-Test": "yes"}, None)
    with patch("reconforge.http_inspector.build_opener") as build:
        build.return_value.open.side_effect = error
        result = inspect_http_url("https://example.test/", scope=SCOPE, confirmed=True)
    assert result.status_code == 404
    assert result.error.startswith("HTTP error 404")


def test_connection_error_is_reported():
    with patch("reconforge.http_inspector.build_opener") as build:
        build.return_value.open.side_effect = URLError("offline")
        result = inspect_http_url("https://example.test/", scope=SCOPE, confirmed=True)
    assert "offline" in result.error


@pytest.mark.parametrize("url", ["example.test", "ftp://example.test", ""])
def test_invalid_url(url):
    with pytest.raises(HttpInspectionError):
        inspect_http_url(url)


def test_invalid_timeout():
    with pytest.raises(HttpInspectionError):
        inspect_http_url("https://example.test/", timeout=0, scope=SCOPE, confirmed=True)


def test_inspection_requires_configured_scope():
    with pytest.raises(HttpInspectionError, match="ScopeManager"):
        inspect_http_url("https://example.test/")
    with pytest.raises(HttpInspectionError, match="confirmation"):
        inspect_http_url("https://example.test/", scope=SCOPE)


def test_out_of_scope_url_is_rejected_before_request():
    with pytest.raises(HttpInspectionError, match="outside configured scope"):
        inspect_http_url(
            "https://other.example/",
            scope=SCOPE,
            confirmed=True,
        )


def test_cross_host_redirect_is_rejected():
    with pytest.raises(HttpInspectionError):
        _SameHostRedirectHandler("example.test").redirect_request(
            MagicMock(),
            MagicMock(),
            302,
            "Found",
            {},
            "https://other.example/",
        )


def test_scoped_redirect_cannot_escape_configured_targets():
    with pytest.raises(HttpInspectionError, match="Redirect blocked"):
        _ScopedRedirectHandler(SCOPE).redirect_request(
            MagicMock(),
            MagicMock(),
            302,
            "Found",
            {},
            "https://other.example/",
        )

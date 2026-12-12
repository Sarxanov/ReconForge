from unittest.mock import MagicMock, patch

import pytest

from reconforge.core.scope import ScopeManager
from reconforge.http_inspector import (
    HttpInspectionError,
    _cookie_metadata,
    _request_once,
    _SameHostRedirectHandler,
    _ScopedRedirectHandler,
    inspect_http_url,
)

SCOPE = ScopeManager(["example.test"])


def _inspect_with_response(status=200, headers=None, body=b""):
    with (
        patch.object(ScopeManager, "resolve", return_value={"192.0.2.10"}),
        patch(
            "reconforge.http_inspector._request_once",
            return_value=(status, "OK", headers or {}, body),
        ) as request,
    ):
        result = inspect_http_url(
            "https://example.test/", scope=SCOPE, confirmed=True
        )
    return result, request


def test_success_headers_are_redacted_and_host_uses_pinned_address():
    result, request = _inspect_with_response(
        headers={
            "Content-Security-Policy": "default-src 'self'",
            "Set-Cookie": "session=secret",
            "X-Auth-Token": "token-value",
        }
    )
    assert result.status_code == 200
    assert "Content-Security-Policy" in result.present_security_headers
    assert "X-Frame-Options" in result.missing_security_headers
    assert result.headers["Set-Cookie"] == "[redacted]"
    assert result.headers["X-Auth-Token"] == "[redacted]"
    assert request.call_args.args[1] == "192.0.2.10"


def test_error_response_headers_are_not_reported_as_application_configuration():
    result, _ = _inspect_with_response(
        status=404,
        headers={"Server": "proxy", "X-Content-Type-Options": "off"},
    )
    assert result.status_code == 404
    assert result.missing_security_headers == []
    assert result.findings == []


def test_cookie_metadata_keeps_security_attributes_but_not_values():
    cookies = _cookie_metadata(
        [
            (
                "Set-Cookie",
                "session=secret-token; Path=/; Secure; HttpOnly; SameSite=None",
            ),
            ("Set-Cookie", "preference=value; SameSite=Lax"),
        ]
    )

    assert cookies == [
        {
            "name": "session",
            "secure": True,
            "httponly": True,
            "samesite": "none",
            "path": "/",
            "domain": None,
            "max_age": None,
            "expires": None,
        },
        {
            "name": "preference",
            "secure": False,
            "httponly": False,
            "samesite": "lax",
            "path": None,
            "domain": None,
            "max_age": None,
            "expires": None,
        },
    ]
    assert "secret-token" not in repr(cookies)


def test_html_metadata_robots_and_sitemap_are_bounded_and_passive():
    html = (
        b"<html><head><title>Lab</title>"
        b'<meta name="description" content="Local service">'
        b"</head><body>ok</body></html>"
    )
    sitemap = (
        b"<urlset><url><loc>https://example.test/page</loc></url></urlset>"
    )
    responses = [
        (
            200,
            "OK",
            {
                "Content-Type": "text/html; charset=utf-8",
                "Content-Length": str(len(html)),
                "Set-Cookie": "[redacted]",
            },
            html,
            [{"secure": True, "httponly": True, "samesite": "lax"}],
            False,
        ),
        (
            200,
            "OK",
            {"Content-Type": "text/plain"},
            b"User-agent: *\nDisallow: /private\n",
            [],
            False,
        ),
        (
            200,
            "OK",
            {"Content-Type": "application/xml"},
            sitemap,
            [],
            False,
        ),
    ]
    with (
        patch.object(ScopeManager, "resolve", return_value={"192.0.2.10"}),
        patch(
            "reconforge.http_inspector._request_once",
            side_effect=responses,
        ) as request,
    ):
        result = inspect_http_url(
            "https://example.test/?api_token=do-not-store",
            scope=SCOPE,
            confirmed=True,
        )

    assert result.status_code == 200
    assert result.content_length == len(html)
    assert result.https_inspected
    assert result.page_metadata == {"title": "Lab", "description": "Local service"}
    assert result.cookies == [
        {"secure": True, "httponly": True, "samesite": "lax"}
    ]
    assert result.public_metadata["robots.txt"]["directives"] == [
        {"directive": "user-agent", "value": "*"},
        {"directive": "disallow", "value": "/private"},
    ]
    assert result.public_metadata["sitemap.xml"]["location_count"] == 1
    assert request.call_count == 3
    assert "do-not-store" not in repr(result)


def test_sitemap_rejects_internal_xml_entities():
    sitemap = (
        b'<!DOCTYPE urlset [<!ENTITY x "expanded">]>'
        b"<urlset><url><loc>&x;</loc></url></urlset>"
    )
    responses = [
        (200, "OK", {"Content-Type": "text/html"}, b"<html></html>"),
        (200, "OK", {"Content-Type": "text/plain"}, b"User-agent: *\n"),
        (200, "OK", {"Content-Type": "application/xml"}, sitemap),
    ]
    with (
        patch.object(ScopeManager, "resolve", return_value={"192.0.2.10"}),
        patch("reconforge.http_inspector._request_once", side_effect=responses),
    ):
        result = inspect_http_url(
            "https://example.test/", scope=SCOPE, confirmed=True
        )

    assert result.public_metadata["sitemap.xml"]["parse_status"] == "invalid_xml"


def test_non_2xx_status_is_a_response_not_an_operational_error():
    result, _ = _inspect_with_response(
        status=404,
        headers={"X-Test": "yes"},
    )
    assert result.status_code == 404
    assert result.headers["X-Test"] == "yes"
    assert result.error == ""


def test_connection_error_is_reported_as_operational_error():
    with (
        patch.object(ScopeManager, "resolve", return_value={"192.0.2.10"}),
        patch(
            "reconforge.http_inspector._request_once",
            side_effect=OSError("offline"),
        ),
    ):
        result = inspect_http_url(
            "https://example.test/", scope=SCOPE, confirmed=True
        )
    assert "offline" in result.error
    assert result.status_code is None
    assert result.findings == []
    assert result.missing_security_headers == []


@pytest.mark.parametrize(
    "url",
    ["example.test", "ftp://example.test", "", "https://u:p@example.test"],
)
def test_invalid_url(url):
    with pytest.raises(HttpInspectionError):
        inspect_http_url(url, scope=SCOPE, confirmed=True)


def test_invalid_timeout():
    with pytest.raises(HttpInspectionError):
        inspect_http_url(
            "https://example.test/", timeout=0, scope=SCOPE, confirmed=True
        )
    with pytest.raises(HttpInspectionError, match="Timeout"):
        inspect_http_url(
            "https://example.test/", timeout=float("nan"), scope=SCOPE, confirmed=True
        )


def test_inspection_requires_configured_scope_and_confirmation():
    with pytest.raises(HttpInspectionError, match="ScopeManager"):
        inspect_http_url("https://example.test/")
    with pytest.raises(HttpInspectionError, match="confirmation"):
        inspect_http_url("https://example.test/", scope=SCOPE)


def test_out_of_scope_url_is_rejected_before_request():
    with patch("reconforge.http_inspector._request_once") as request:
        with pytest.raises(HttpInspectionError, match="outside configured scope"):
            inspect_http_url(
                "https://other.example/",
                scope=SCOPE,
                confirmed=True,
            )
    request.assert_not_called()


def test_redirect_is_resolved_once_and_connected_to_that_pinned_address():
    scope = ScopeManager(["example.test"])
    with (
        patch.object(
            ScopeManager,
            "resolve",
            side_effect=[{"192.0.2.10"}, {"192.0.2.11"}],
        ) as resolver,
        patch(
            "reconforge.http_inspector._request_once",
            side_effect=[
                (302, "Found", {"Location": "/next"}, b""),
                (200, "OK", {"Content-Type": "text/plain"}, b"ok"),
            ],
        ) as request,
    ):
        result = inspect_http_url(
            "https://example.test/", scope=scope, confirmed=True
        )
    assert result.status_code == 200
    assert result.final_url == "https://example.test/next"
    assert result.redirected
    assert resolver.call_count == 2
    assert [call.args[1] for call in request.call_args_list] == [
        "192.0.2.10",
        "192.0.2.11",
    ]


def test_redirect_query_is_followed_but_not_retained_in_result():
    with (
        patch.object(ScopeManager, "resolve", return_value={"192.0.2.10"}),
        patch(
            "reconforge.http_inspector._request_once",
            side_effect=[
                (
                    302,
                    "Found",
                    {"Location": "/next?token=private"},
                    b"",
                    [],
                    False,
                    "/next?token=private",
                ),
                (200, "OK", {"Content-Type": "text/plain"}, b"ok", [], False, ""),
            ],
        ) as request,
    ):
        result = inspect_http_url(
            "https://example.test/", scope=SCOPE, confirmed=True
        )

    assert request.call_args_list[1].args[0] == (
        "https://example.test/next?token=private"
    )
    assert result.final_url == "https://example.test/next"
    assert "private" not in repr(result)


def test_cidr_hostname_dns_rebinding_cannot_change_connected_address():
    scope = ScopeManager(["192.0.2.0/24"])
    with (
        patch.object(
            ScopeManager,
            "resolve",
            side_effect=[
                {"192.0.2.15"},
                {"198.51.100.15"},
            ],
        ) as resolver,
        patch(
            "reconforge.http_inspector._request_once",
            return_value=(200, "OK", {}, b""),
        ) as request,
    ):
        result = inspect_http_url(
            "https://host.example.test/",
            scope=scope,
            confirmed=True,
        )
    assert result.status_code == 200
    resolver.assert_called_once_with("host.example.test")
    assert request.call_args.args[1] == "192.0.2.15"


def test_redirect_to_out_of_scope_target_is_blocked():
    with (
        patch.object(ScopeManager, "resolve", return_value={"192.0.2.10"}),
        patch(
            "reconforge.http_inspector._request_once",
            return_value=(302, "Found", {"Location": "https://other.example/"}, b""),
        ),pytest.raises(HttpInspectionError, match="Redirect blocked")
    ):
        inspect_http_url(
            "https://example.test/", scope=SCOPE, confirmed=True
        )


def test_http_request_preserves_host_header_and_url_path():
    response = MagicMock()
    response.status = 200
    response.reason = "OK"
    response.getheaders.return_value = [("Content-Type", "text/plain")]
    response.read.return_value = b"ok"
    with patch("reconforge.http_inspector._PinnedHTTPConnection") as factory:
        factory.return_value.getresponse.return_value = response
        status, _reason, headers, body = _request_once(
            "https://example.test:8443/path?q=1",
            "192.0.2.10",
            4.0,
            "ReconForge test",
        )
    instance = factory.return_value
    instance.putrequest.assert_called_once_with(
        "GET", "/path?q=1", skip_host=True, skip_accept_encoding=True
    )
    instance.putheader.assert_any_call("Host", "example.test:8443")
    assert factory.call_args.args[:4] == (
        "example.test", 8443, "192.0.2.10", 4.0
    )
    assert status == 200 and headers["Content-Type"] == "text/plain" and body == b"ok"
    instance.close.assert_called_once()


def test_legacy_and_scoped_redirect_handlers_validate_destinations():
    with pytest.raises(HttpInspectionError):
        _SameHostRedirectHandler("example.test").redirect_request(
            MagicMock(),
            MagicMock(),
            302,
            "Found",
            {},
            "https://other.example/",
        )
    with pytest.raises(HttpInspectionError, match="Redirect blocked"):
        _ScopedRedirectHandler(SCOPE).redirect_request(
            MagicMock(),
            MagicMock(),
            302,
            "Found",
            {},
            "https://other.example/",
        )

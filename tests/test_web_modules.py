import ssl
from unittest.mock import MagicMock, patch

import pytest

from reconforge.core.exceptions import ScopeError
from reconforge.core.scope import ScopeManager
from reconforge.modules.web.dns import resolve_authorized_target
from reconforge.modules.web.technology import identify_technologies
from reconforge.modules.web.tls import inspect_tls


def test_technology_fingerprints_are_passive_and_confidence_labeled():
    results = identify_technologies(
        {
            "Server": "example-server/1",
            "X-Powered-By": "ExampleRuntime",
            "Content-Type": "text/html",
        },
        b"<html><head><title>Portal</title>"
        b'<meta name="generator" content="CMS X"></head></html>',
    )
    assert {item["name"] for item in results} == {
        "example-server/1",
        "ExampleRuntime",
        "CMS X",
        "Page title: Portal",
    }
    assert all(item["confidence"] in {"low", "medium"} for item in results)


def test_authorized_dns_resolution_returns_distinct_addresses(monkeypatch):
    scope = ScopeManager(["example.test"])
    monkeypatch.setattr(
        ScopeManager,
        "resolve",
        staticmethod(lambda _hostname: {"192.0.2.2", "192.0.2.1"}),
    )
    assert resolve_authorized_target(
        "example.test", scope, confirmed=True
    ) == ["192.0.2.1", "192.0.2.2"]


def test_dns_resolution_requires_confirmation_before_lookup(monkeypatch):
    scope = ScopeManager(["example.test"])
    with patch.object(ScopeManager, "resolve") as resolve:
        with pytest.raises(ScopeError, match="confirmation"):
            resolve_authorized_target("example.test", scope)
    resolve.assert_not_called()


def test_tls_inspection_keeps_certificate_verification_enabled():
    scope = ScopeManager(["example.test"])
    context = MagicMock()
    connection = MagicMock()
    connection.getpeercert.return_value = {
        "subject": ((("commonName", "example.test"),),),
        "issuer": ((("commonName", "Test CA"),),),
        "subjectAltName": (("DNS", "example.test"), ("DNS", "www.example.test")),
        "notBefore": "Jan  1 00:00:00 2025 GMT",
        "notAfter": "Jan  1 00:00:00 2035 GMT",
    }
    connection.version.return_value = "TLSv1.3"
    connection.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    connection.__enter__.return_value = connection
    raw_socket = MagicMock()
    context.wrap_socket.return_value = connection
    with (
        patch.object(ScopeManager, "resolve", return_value={"192.0.2.10"}),
        patch("reconforge.modules.web.tls.ssl.create_default_context", return_value=context),
        patch("reconforge.modules.web.tls.connect_numeric", return_value=raw_socket),
    ):
        result = inspect_tls("https://example.test/", scope, confirmed=True)
    assert result.certificate_verified is True
    assert result.hostname_matches is True
    assert result.tls_version == "TLSv1.3"
    assert result.tls_cipher == "TLS_AES_256_GCM_SHA384"
    assert result.tls_cipher_bits == 256
    assert result.certificate_expiry == "Jan  1 00:00:00 2035 GMT"
    assert result.tls_protocol_probe_status == "not_probed"
    assert result.subject_alt_names == [
        {"type": "DNS", "value": "example.test"},
        {"type": "DNS", "value": "www.example.test"},
    ]
    assert result.chain_validated is True
    context.wrap_socket.assert_called_once_with(raw_socket, server_hostname="example.test")
    assert result.endpoint_address == "192.0.2.10"


def test_tls_inspection_requires_confirmation_before_connecting():
    with patch("reconforge.modules.web.tls.connect_numeric") as connect:
        with pytest.raises(ScopeError, match="confirmation"):
            inspect_tls("https://example.test/", ScopeManager(["example.test"]))
    connect.assert_not_called()


def test_tls_verification_failure_is_an_inspection_error_not_a_finding():
    scope = ScopeManager(["example.test"])
    context = MagicMock()
    context.wrap_socket.side_effect = ssl.SSLCertVerificationError("hostname mismatch")
    raw_socket = MagicMock()
    with (
        patch.object(ScopeManager, "resolve", return_value={"192.0.2.10"}),
        patch("reconforge.modules.web.tls.ssl.create_default_context", return_value=context),
        patch("reconforge.modules.web.tls.connect_numeric", return_value=raw_socket),
    ):
        result = inspect_tls("example.test", scope, confirmed=True)
    assert result.certificate_verified is False
    assert result.chain_validated is False
    assert result.hostname_matches is False
    assert "verification failed" in result.error.lower()


def test_tls_expiry_error_is_reported_without_disabling_verification():
    scope = ScopeManager(["example.test"])
    context = MagicMock()
    context.wrap_socket.side_effect = ssl.SSLCertVerificationError(
        "certificate has expired"
    )
    raw_socket = MagicMock()
    with (
        patch.object(ScopeManager, "resolve", return_value={"192.0.2.10"}),
        patch("reconforge.modules.web.tls.ssl.create_default_context", return_value=context),
        patch("reconforge.modules.web.tls.connect_numeric", return_value=raw_socket),
    ):
        result = inspect_tls("example.test", scope, confirmed=True)
    assert result.expired is True
    assert result.certificate_verified is False


def test_tls_refuses_out_of_scope_target_before_connecting():
    with patch("reconforge.modules.web.tls.connect_numeric") as connect:
        with pytest.raises(ScopeError):
            inspect_tls(
                "https://outside.example/", ScopeManager(["example.test"]), confirmed=True
            )
    connect.assert_not_called()

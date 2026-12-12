import socket

import pytest

from reconforge.core.exceptions import ScopeError
from reconforge.core.scope import ResolvedTarget, ScopeManager, normalize_target


def test_special_purpose_address_emits_warning():
    with pytest.warns(RuntimeWarning, match="Special-purpose address"):
        ScopeManager(["0.0.0.0"]).validate_target("0.0.0.0")


def test_ip_cidr_and_ipv6_scope_validation():
    scope = ScopeManager(["192.0.2.0/28", "2001:db8::1"])
    assert scope.validate_target("192.0.2.4") == "192.0.2.4"
    assert scope.validate_target("2001:db8::1") == "2001:db8::1"
    with pytest.raises(ScopeError):
        scope.validate_target("192.0.2.16")


def test_cidr_must_be_strict_and_inside_scope():
    scope = ScopeManager(["192.0.2.0/24"])
    assert scope.validate_target("192.0.2.0/25") == "192.0.2.0/25"
    with pytest.raises(ScopeError):
        scope.validate_target("192.0.2.1/24")
    with pytest.raises(ScopeError):
        scope.validate_target("198.51.100.0/24")


def test_only_configured_hostname_is_allowed_without_cidr_scope():
    scope = ScopeManager(["authorized.example.test"])
    assert scope.validate_target("AUTHORIZED.example.test.") == "authorized.example.test"
    with pytest.raises(ScopeError):
        scope.validate_target("other.example.test")


def test_cidr_hostname_requires_every_resolved_address_in_range(monkeypatch):
    scope = ScopeManager(["192.0.2.0/24"])
    monkeypatch.setattr(
        ScopeManager,
        "resolve",
        staticmethod(lambda _host: {"192.0.2.2", "198.51.100.2"}),
    )
    with pytest.raises(ScopeError, match="outside configured scope"):
        scope.validate_target("host.example.test")


def test_url_validation_rejects_credentials_and_unscoped_redirects():
    scope = ScopeManager(["authorized.example.test"])
    assert scope.validate_url("https://authorized.example.test/path")
    with pytest.raises(ScopeError):
        scope.validate_url("https://user:pass@authorized.example.test/")
    with pytest.raises(ScopeError):
        scope.validate_url("https://other.example.test/")


def test_dns_resolution_error_is_reported(monkeypatch):
    scope = ScopeManager(["192.0.2.0/24"])
    def fail(*_args, **_kwargs):
        raise socket.gaierror("offline")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    with pytest.raises(ScopeError, match="Unable to resolve"):
        scope.validate_target("host.example.test")


def test_resolved_target_is_pinned_and_revalidated_without_dns(monkeypatch):
    scope = ScopeManager(["192.0.2.0/24"])
    calls = []

    def resolver(hostname):
        calls.append(hostname)
        return {"192.0.2.25"}

    monkeypatch.setattr(ScopeManager, "resolve", staticmethod(resolver))
    target = scope.resolve_target("app.example.test")
    scope.validate_resolved(target)
    assert target.addresses == ("192.0.2.25",)
    assert calls == ["app.example.test"]


def test_forged_resolved_target_cannot_bypass_scope():
    scope = ScopeManager(["authorized.example.test"])
    forged = ResolvedTarget(
        "authorized.example.test",
        ("127.0.0.1",),
        hostname="authorized.example.test",
    )
    with pytest.raises(ScopeError, match="not authorized by this scope"):
        scope.validate_resolved(forged)


def test_explicit_url_scope_authorizes_only_matching_origin():
    scope = ScopeManager(["https://service.example.test:8443/path"])
    assert scope.validate_url("https://service.example.test:8443/other")
    with pytest.raises(ScopeError, match="outside configured scope"):
        scope.validate_url("http://service.example.test:8443/")
    with pytest.raises(ScopeError, match="outside configured scope"):
        scope.validate_url("https://service.example.test/")
    with pytest.raises(ScopeError):
        scope.validate_target("service.example.test")


@pytest.mark.parametrize(
    "url",
    ["http://192.0.2.10/path?q=1", "https://[2001:db8::10]:8443/path?q=1"],
)
def test_ip_scope_authorizes_http_urls_and_pins_literal_address(url):
    host = "192.0.2.10" if "192.0.2.10" in url else "2001:db8::10"
    scope = ScopeManager([host])
    assert scope.validate_url(url) == url
    target = scope.resolve_url(url)
    scope.validate_resolved(target)
    assert target.addresses == (host,)


def test_url_only_scope_authorizes_its_exact_ip_origin():
    scope = ScopeManager(["https://192.0.2.10:8443/base"])
    url = "https://192.0.2.10:8443/path?q=1"
    assert scope.validate_url(url) == url
    scope.validate_resolved(scope.resolve_url(url))
    with pytest.raises(ScopeError):
        scope.validate_url("http://192.0.2.10:8443/")


def test_target_normalization_preserves_original_url_and_canonical_identity():
    supplied = "HTTPS://[2001:DB8::10]:8443/a/b?q=one"
    normalized = normalize_target(supplied)
    assert normalized.original == supplied
    assert normalized.canonical == "https://[2001:db8::10]:8443/a/b?q=one"
    assert normalized.hostname == "2001:db8::10"
    assert normalized.port == 8443
    assert normalized.is_url and normalized.is_ip


@pytest.mark.parametrize(
    "target",
    ["127.1", "2130706433", "0x7f000001", "::ffff:127.0.0.1"],
)
def test_ambiguous_ip_representations_are_rejected(target):
    scope = ScopeManager(["127.0.0.0/8"])
    with pytest.raises(ScopeError):
        scope.validate_target(target)

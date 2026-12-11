from types import SimpleNamespace

import dns.exception
import dns.resolver
import dns.rrset
import pytest

from reconforge.core.exceptions import ScopeError
from reconforge.core.scope import ScopeManager
from reconforge.modules.web.dns import DNS_RECORD_TYPES, DNSResolver


class FixtureResolver:
    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def resolve(self, name, record_type, **kwargs):
        self.calls.append((name, record_type, kwargs))
        value = self.answers.get(record_type)
        if isinstance(value, Exception):
            raise value
        if value is None:
            return SimpleNamespace(rrset=None, response=SimpleNamespace(answer=[]))
        return SimpleNamespace(
            rrset=value,
            response=SimpleNamespace(answer=[value]),
        )


def _rrset(record_type, value, ttl=120):
    return dns.rrset.from_text(
        "example.test.", ttl, "IN", record_type, value
    )


def test_queries_supported_record_types_and_normalizes_evidence_source():
    resolver = FixtureResolver(
        {
            "A": _rrset("A", "192.0.2.10"),
            "AAAA": _rrset("AAAA", "2001:db8::10"),
            "CNAME": _rrset("CNAME", "alias.example.test."),
            "MX": _rrset("MX", "10 mail.example.test."),
            "NS": _rrset("NS", "ns1.example.test."),
            "TXT": _rrset("TXT", '"v=spf1 -all"'),
            "SOA": _rrset(
                "SOA",
                "ns1.example.test. hostmaster.example.test. "
                "2026121101 3600 900 1209600 300",
            ),
        }
    )
    module = DNSResolver()
    module._resolver = resolver

    result = module.run(
        "example.test",
        ScopeManager(["example.test"]),
        confirmed=True,
        timeout=4,
    )

    assert [record_type for _, record_type, _ in resolver.calls] == list(DNS_RECORD_TYPES)
    assert {item.record_type for item in result.records} == set(DNS_RECORD_TYPES)
    assert result.query_status == {record_type: "answer" for record_type in DNS_RECORD_TYPES}
    assert all(call[2]["search"] is False for call in resolver.calls)
    assert all(call[2]["lifetime"] <= 4 for call in resolver.calls)
    assert all(item.ttl == 120 for item in result.records)
    assert "192.0.2.10" not in repr(result.errors)


def test_dns_distinguishes_negative_answers_from_resolver_failures():
    resolver = FixtureResolver(
        {
            "A": dns.resolver.NXDOMAIN(),
            "AAAA": None,
            "CNAME": dns.exception.Timeout(),
        }
    )
    module = DNSResolver()
    module._resolver = resolver

    result = module.run(
        "example.test",
        ScopeManager(["example.test"]),
        confirmed=True,
        timeout=2,
    )

    assert result.query_status["A"] == "nxdomain"
    assert result.query_status["AAAA"] == "no_answer"
    assert result.query_status["CNAME"] == "timeout"
    assert result.errors


def test_dns_rejects_unconfirmed_and_out_of_scope_queries_before_resolver():
    module = DNSResolver()
    resolver = FixtureResolver({})
    module._resolver = resolver
    scope = ScopeManager(["example.test"])

    with pytest.raises(ScopeError, match="confirmation"):
        module.run("example.test", scope)
    with pytest.raises(ScopeError, match="outside configured scope"):
        module.run(
            "outside.test",
            scope,
            confirmed=True,
        )
    assert resolver.calls == []


def test_dns_rejects_ip_targets_and_invalid_timeouts_before_queries():
    resolver = FixtureResolver({})
    module = DNSResolver()
    module._resolver = resolver
    scope = ScopeManager(["192.0.2.10"])

    with pytest.raises(ValueError, match="hostname"):
        module.run("192.0.2.10", scope, confirmed=True)
    with pytest.raises(ValueError, match="timeout"):
        module.run(
            "192.0.2.10",
            scope,
            confirmed=True,
            timeout=float("nan"),
        )
    assert resolver.calls == []

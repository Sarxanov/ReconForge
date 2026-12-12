"""Bounded DNS intelligence for one explicitly authorized hostname."""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field

from ...core.exceptions import ScopeError
from ...core.scope import ScopeManager

DNS_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA")
MAX_DNS_RECORDS = 256
MAX_DNS_VALUE_LENGTH = 4096


@dataclass(frozen=True)
class DNSRecord:
    """One normalized DNS record without resolver-specific object state."""

    record_type: str
    value: str
    ttl: int | None = None


@dataclass
class DNSInspectionResult:
    """Results and per-record-type statuses from bounded DNS queries."""

    hostname: str
    records: list[DNSRecord] = field(default_factory=list)
    query_status: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    @property
    def error(self) -> str:
        """Return a concise error string for orchestrator status handling."""
        return "; ".join(self.errors)


def resolve_authorized_target(
    hostname: str,
    scope: ScopeManager,
    *,
    confirmed: bool = False,
    timeout: float = 5.0,
) -> list[str]:
    """Resolve scoped A/AAAA addresses with the system resolver."""
    if scope.require_confirmation and not confirmed:
        raise ScopeError("Explicit confirmation is required for DNS resolution")
    return list(scope.resolve_target(hostname).addresses)


class DNSResolver:
    """Query common DNS record types without expanding active assessment scope."""

    name = "web.dns"
    version = "2.0"
    description = "Query A, AAAA, CNAME, MX, NS, TXT, and SOA for one scoped name."
    category = "dns"

    def __init__(self) -> None:
        self._resolver = None

    def run(
        self,
        hostname: str,
        scope: ScopeManager,
        *,
        confirmed: bool = False,
        timeout: float = 10.0,
    ) -> DNSInspectionResult:
        """Collect supported records under a single overall query deadline."""
        if not math.isfinite(timeout) or timeout <= 0 or timeout > 60:
            raise ValueError("DNS timeout must be greater than zero and at most 60 seconds")
        if scope.require_confirmation and not confirmed:
            raise ScopeError("Explicit confirmation is required for DNS resolution")
        canonical = scope.validate_target(hostname, resolve=False)
        if _is_ip_address(canonical):
            raise ValueError("DNS record queries require a hostname, not an IP address")
        resolver = self._get_resolver()
        try:
            import dns.exception
            import dns.resolver
        except ImportError as exc:
            from ...core.exceptions import ModuleUnavailableError

            raise ModuleUnavailableError(
                "DNS intelligence requires dnspython; install the declared runtime dependency."
            ) from exc
        result = DNSInspectionResult(hostname=canonical)
        deadline = time.monotonic() + timeout
        seen: set[tuple[str, str, int | None]] = set()

        for record_type in DNS_RECORD_TYPES:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                result.query_status[record_type] = "timeout"
                result.errors.append(f"{record_type}: overall DNS timeout exceeded")
                continue
            try:
                answer = resolver.resolve(
                    f"{canonical}.",
                    record_type,
                    lifetime=remaining,
                    search=False,
                    raise_on_no_answer=False,
                )
                if answer.rrset is None:
                    result.query_status[record_type] = "no_answer"
                    continue
                result.query_status[record_type] = "answer"
                response = answer.response
                rrsets = response.answer if response is not None else (answer.rrset,)
                for rrset in rrsets:
                    rr_type = getattr(rrset, "rdtype", None)
                    actual_type = _type_text(rr_type, record_type)
                    if actual_type not in DNS_RECORD_TYPES:
                        continue
                    for record in rrset:
                        value = record.to_text()[:MAX_DNS_VALUE_LENGTH]
                        ttl = int(rrset.ttl) if rrset.ttl is not None else None
                        key = (actual_type, value, ttl)
                        if key in seen:
                            continue
                        seen.add(key)
                        result.records.append(DNSRecord(actual_type, value, ttl))
                        if len(result.records) >= MAX_DNS_RECORDS:
                            result.errors.append(
                                f"DNS result truncated at {MAX_DNS_RECORDS} records"
                            )
                            return result
            except dns.resolver.NXDOMAIN:
                result.query_status[record_type] = "nxdomain"
            except dns.resolver.NoAnswer:
                result.query_status[record_type] = "no_answer"
            except dns.exception.Timeout as exc:
                result.query_status[record_type] = "timeout"
                result.errors.append(f"{record_type}: DNS query timed out: {exc}")
            except dns.resolver.NoNameservers as exc:
                result.query_status[record_type] = "servfail"
                result.errors.append(f"{record_type}: resolver failed: {exc}")
            except Exception as exc:  # noqa: BLE001
                result.query_status[record_type] = "error"
                result.errors.append(
                    f"{record_type}: {exc.__class__.__name__}: {exc}"
                )
        return result

    def _get_resolver(self):
        if self._resolver is not None:
            return self._resolver
        try:
            import dns.resolver
        except ImportError as exc:
            from ...core.exceptions import ModuleUnavailableError

            raise ModuleUnavailableError(
                "DNS intelligence requires dnspython; install the declared runtime dependency."
            ) from exc
        resolver = dns.resolver.Resolver(configure=True)
        resolver.cache = dns.resolver.LRUCache(max_size=256)
        resolver.use_edns(edns=0, payload=1232)
        self._resolver = resolver
        return resolver


def _is_ip_address(value: str) -> bool:
    from ipaddress import ip_address

    try:
        ip_address(value)
    except ValueError:
        return False
    return True


def _type_text(value, fallback: str) -> str:
    try:
        import dns.rdatatype

        return dns.rdatatype.to_text(value)
    except (ImportError, ValueError, TypeError):
        return fallback

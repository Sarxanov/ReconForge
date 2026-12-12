"""Centralized authorization, DNS pinning, and target-scope validation."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import socket
import warnings
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from urllib.parse import urlsplit

from .exceptions import ScopeError

IPAddress = IPv4Address | IPv6Address


def _warn_for_special_address(address: IPAddress) -> None:
    if address in {
        # This is a membership check for a special-purpose address, not a socket bind.
        ip_address("0.0.0.0"),  # nosec B104
        ip_address("255.255.255.255"),
        ip_address("169.254.169.254"),
    }:
        warnings.warn(
            f"Special-purpose address {address} is explicitly authorized; "
            "confirm that this target is intended.",
            RuntimeWarning,
            stacklevel=3,
        )


def _normalize_hostname(value: str) -> str:
    try:
        name = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ScopeError(f"Invalid hostname: {value!r}") from exc
    if not name or len(name) > 253:
        raise ScopeError(f"Invalid hostname: {value!r}")
    labels = name.split(".")
    if _looks_like_legacy_ipv4(labels):
        raise ScopeError(f"Ambiguous numeric target is not accepted: {value!r}")
    if any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        or not all(char.isalnum() or char == "-" for char in label)
        for label in labels
    ):
        raise ScopeError(f"Invalid hostname: {value!r}")
    return name


def _looks_like_legacy_ipv4(labels: list[str]) -> bool:
    """Reject inet_aton-style numeric shorthands that are not canonical IPs."""
    if not 1 <= len(labels) <= 4:
        return False
    for label in labels:
        if label.isdigit():
            continue
        if label.lower().startswith("0x") and label[2:] and all(
            char in "0123456789abcdef" for char in label[2:].lower()
        ):
            continue
        return False
    return True


@dataclass(frozen=True)
class ResolvedTarget:
    """A target authorized before lookup, with all connection IPs pinned."""

    requested: str
    addresses: tuple[str, ...]
    hostname: str = ""
    network: bool = False
    scheme: str = ""
    port: int | None = None
    _authorization: str = field(default="", repr=False)

    @property
    def display(self) -> str:
        """Show the authorized name and the exact destinations to the operator."""
        if self.network:
            return self.requested
        if self.hostname:
            return f"{self.requested} -> {', '.join(self.addresses)}"
        return ", ".join(self.addresses)


@dataclass(frozen=True)
class TargetIdentity:
    """Keep the supplied value separate from its canonical assessment identity."""

    original: str
    canonical: str
    hostname: str
    scheme: str = ""
    port: int | None = None
    path: str = ""
    query: str = ""
    is_url: bool = False
    is_ip: bool = False


def normalize_target(target: str) -> TargetIdentity:
    """Parse and normalize an IP, hostname, or HTTP(S) URL consistently."""
    original = target
    candidate = target.strip()
    if not candidate:
        raise ScopeError("Target must not be empty")
    if "://" in candidate:
        parsed, hostname, port = ScopeManager._parse_url(candidate)
        default_port = 443 if parsed.scheme.lower() == "https" else 80
        host = f"[{hostname}]" if ":" in hostname else hostname
        authority = host
        if parsed.port is not None:
            authority += f":{port}"
        canonical = urlsplit(candidate)._replace(
            scheme=parsed.scheme.lower(), netloc=authority, fragment=""
        ).geturl()
        return TargetIdentity(
            original=original,
            canonical=canonical,
            hostname=hostname,
            scheme=parsed.scheme.lower(),
            port=port if parsed.port is not None else default_port,
            path=parsed.path or "/",
            query=parsed.query,
            is_url=True,
            is_ip=_is_ip(hostname),
        )
    try:
        address = ip_address(candidate)
    except ValueError:
        return TargetIdentity(
            original=original,
            canonical=_normalize_hostname(candidate),
            hostname=_normalize_hostname(candidate),
        )
    ScopeManager._reject_ambiguous_ip(address, candidate)
    canonical = str(address)
    return TargetIdentity(
        original=original,
        canonical=canonical,
        hostname=canonical,
        is_ip=True,
    )


def _is_ip(value: str) -> bool:
    try:
        ip_address(value)
    except ValueError:
        return False
    return True


class ScopeManager:
    """Validates explicit IPs, CIDRs, hostnames, and URL origins."""

    def __init__(
        self, targets: list[str] | tuple[str, ...], require_confirmation: bool = True
    ) -> None:
        self.targets = tuple(target.strip() for target in targets if target.strip())
        if not self.targets:
            raise ScopeError("At least one authorized target must be configured")
        self.require_confirmation = require_confirmation
        self._authorization_key = secrets.token_bytes(32)
        self._addresses: set[IPAddress] = set()
        self._networks = []
        self._hostnames: set[str] = set()
        self._url_origins: set[tuple[str, str, int]] = set()
        for target in self.targets:
            if target.lower().startswith(("http://", "https://")):
                parsed, hostname, port = self._parse_url(target)
                self._url_origins.add((parsed.scheme.lower(), hostname, port))
                continue
            try:
                address = ip_address(target)
                self._reject_ambiguous_ip(address, target)
                self._addresses.add(address)
                continue
            except ValueError:
                pass
            try:
                network = ip_network(target, strict=True)
                self._networks.append(network)
                continue
            except ValueError:
                pass
            self._hostnames.add(_normalize_hostname(target))

    def validate_target(self, target: str, *, resolve: bool = True) -> str:
        """Validate a host, IP, or strict CIDR and return its canonical form."""
        candidate = target.strip()
        try:
            ip = ip_address(candidate)
        except ValueError:
            ip = None
        if ip is not None:
            _warn_for_special_address(ip)
            self._reject_ambiguous_ip(ip, candidate)
            if not self._ip_is_authorized(ip):
                raise ScopeError(f"Target is outside configured scope: {target}")
            return str(ip)
        try:
            network = ip_network(candidate, strict=True)
        except ValueError:
            network = None
        if network is not None:
            return self.resolve_target(candidate, resolve=resolve).requested
        hostname = _normalize_hostname(candidate)
        if hostname in self._hostnames:
            return hostname
        return self.resolve_target(target, resolve=resolve).requested

    def resolve_target(
        self,
        target: str,
        *,
        resolve: bool = True,
        scheme: str = "",
        port: int | None = None,
    ) -> ResolvedTarget:
        """Authorize a target and pin all DNS answers before a network operation.

        For an explicitly configured hostname, its DNS answers are authorized by
        that exact hostname entry. For a hostname allowed only by CIDR, every
        returned address must independently belong to configured networks.
        """
        candidate = target.strip()
        if not candidate:
            raise ScopeError("Target must not be empty")
        if "%" in candidate:
            raise ScopeError("IPv6 zone identifiers are not accepted as assessment targets")
        try:
            address = ip_address(candidate)
        except ValueError:
            address = None
        if address is not None:
            _warn_for_special_address(address)
            self._reject_ambiguous_ip(address, candidate)
            if not self._ip_is_authorized(address) and not self._url_authorizes_host(
                str(address), scheme, port
            ):
                raise ScopeError(f"Target is outside configured scope: {target}")
            canonical = str(address)
            return self._issue_target(
                canonical,
                (canonical,),
                hostname=canonical if scheme and port is not None else "",
                scheme=scheme,
                port=port,
            )

        try:
            network = ip_network(candidate, strict=True)
        except ValueError:
            network = None
        if network is not None:
            if not any(
                network.version == allowed.version
                and network.network_address in allowed
                and network.broadcast_address in allowed
                for allowed in self._networks
            ):
                if network.num_addresses != 1 or not self._ip_is_authorized(network.network_address):
                    raise ScopeError(f"Network is outside configured scope: {target}")
                address = network.network_address
                return self._issue_target(str(address), (str(address),))
            return self._issue_target(str(network), (str(network),), network=True)

        hostname = _normalize_hostname(candidate)
        explicitly_authorized = hostname in self._hostnames or self._url_authorizes_host(
            hostname, scheme, port
        )
        if not explicitly_authorized and not self._networks:
            raise ScopeError(f"Target is outside configured scope: {target}")
        if not resolve:
            if not explicitly_authorized:
                raise ScopeError(
                    f"Target cannot be confirmed in configured network scope without DNS: {target}"
                )
            return self._issue_target(
                hostname, (), hostname, scheme=scheme, port=port
            )
        answers = self.resolve(hostname)
        parsed_answers: set[IPAddress] = set()
        for answer in answers:
            try:
                parsed = ip_address(answer)
            except ValueError as exc:
                raise ScopeError(f"Resolver returned an invalid IP address: {answer}") from exc
            self._reject_ambiguous_ip(parsed, answer)
            if not explicitly_authorized and not self._ip_is_authorized(parsed):
                raise ScopeError(
                    f"Resolved address {parsed} is outside configured scope for {hostname}"
                )
            parsed_answers.add(parsed)
        if not parsed_answers:
            raise ScopeError(f"Hostname resolved to no addresses: {hostname}")
        addresses = tuple(sorted(parsed_answers, key=lambda item: (item.version, int(item))))
        return self._issue_target(
            hostname,
            tuple(str(item) for item in addresses),
            hostname=hostname,
            scheme=scheme,
            port=port,
        )

    def validate_resolved(self, target: ResolvedTarget) -> None:
        """Recheck a pinned destination without performing another DNS lookup."""
        expected = self._target_authorization(
            target.requested,
            target.addresses,
            target.hostname,
            target.network,
            target.scheme,
            target.port,
        )
        if not hmac.compare_digest(target._authorization, expected):
            raise ScopeError("Resolved target was not authorized by this scope")
        if target.network:
            self.resolve_target(target.requested, resolve=False)
            return
        if not target.addresses:
            raise ScopeError("Resolved target has no pinned destination addresses")
        name_is_authorized = (
            target.hostname in self._hostnames
            or self._url_authorizes_host(target.hostname, target.scheme, target.port)
        )
        for item in target.addresses:
            try:
                address = ip_address(item)
            except ValueError as exc:
                raise ScopeError(f"Invalid pinned IP address: {item}") from exc
            self._reject_ambiguous_ip(address, item)
            if not name_is_authorized and not self._ip_is_authorized(address):
                raise ScopeError(
                    f"Pinned address {address} is outside configured scope for {target.requested}"
                )

    def _issue_target(
        self,
        requested: str,
        addresses: tuple[str, ...],
        hostname: str = "",
        *,
        network: bool = False,
        scheme: str = "",
        port: int | None = None,
    ) -> ResolvedTarget:
        authorization = self._target_authorization(
            requested, addresses, hostname, network, scheme, port
        )
        return ResolvedTarget(
            requested,
            addresses,
            hostname,
            network,
            scheme,
            port,
            authorization,
        )

    def _target_authorization(
        self,
        requested: str,
        addresses: tuple[str, ...],
        hostname: str,
        network: bool,
        scheme: str,
        port: int | None,
    ) -> str:
        payload = repr((requested, addresses, hostname, network, scheme, port))
        return hmac.new(
            self._authorization_key, payload.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def validate_url(self, url: str) -> str:
        """Validate URL syntax and authorization; does not perform DNS lookup."""
        parsed, hostname, port = self._parse_url(url)
        scheme = parsed.scheme.lower()
        if self._host_is_explicitly_authorized(hostname, scheme, port):
            return url
        try:
            address = ip_address(hostname)
        except ValueError:
            if not self._networks:
                raise ScopeError(f"URL is outside configured scope: {url}")
            return url
        self._reject_ambiguous_ip(address, hostname)
        if not self._ip_is_authorized(address) and not self._url_authorizes_host(
            str(address), scheme, port
        ):
            raise ScopeError(f"URL is outside configured scope: {url}")
        return url

    def resolve_url(self, url: str) -> ResolvedTarget:
        """Validate a URL and resolve its host exactly once for pinned use."""
        parsed, hostname, port = self._parse_url(url)
        self.validate_url(url)
        return self.resolve_target(
            hostname,
            scheme=parsed.scheme.lower(),
            port=port,
        )

    @staticmethod
    def _parse_url(url: str):
        try:
            parsed = urlsplit(url)
            hostname = parsed.hostname
            explicit_port = parsed.port
        except ValueError as exc:
            raise ScopeError(f"Invalid URL: {exc}") from exc
        scheme = parsed.scheme.lower()
        if (
            scheme not in {"http", "https"}
            or not hostname
            or parsed.username is not None
            or parsed.password is not None
            or (explicit_port is not None and not 1 <= explicit_port <= 65535)
        ):
            raise ScopeError("URL must be an absolute HTTP(S) URL without credentials")
        if "%" in hostname:
            raise ScopeError("IPv6 zone identifiers are not accepted in URLs")
        try:
            address = ip_address(hostname)
        except ValueError:
            hostname = _normalize_hostname(hostname)
        else:
            ScopeManager._reject_ambiguous_ip(address, hostname)
            hostname = str(address)
        port = explicit_port or (443 if scheme == "https" else 80)
        return parsed, hostname, port

    def _host_is_explicitly_authorized(
        self, hostname: str, scheme: str, port: int
    ) -> bool:
        if hostname in self._hostnames:
            return True
        return self._url_authorizes_host(hostname, scheme, port)

    def _url_authorizes_host(self, hostname: str, scheme: str, port: int | None) -> bool:
        if not scheme or port is None:
            return False
        return (scheme.lower(), hostname, port) in self._url_origins

    @staticmethod
    def resolve(hostname: str) -> set[str]:
        """Resolve a hostname once through the system A/AAAA stream resolver."""
        try:
            records = socket.getaddrinfo(
                hostname, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
            )
        except OSError as exc:
            raise ScopeError(f"Unable to resolve scoped hostname {hostname}: {exc}") from exc
        return {str(record[4][0]) for record in records}

    def _ip_is_authorized(self, address: IPAddress) -> bool:
        return address in self._addresses or any(
            address.version == network.version and address in network
            for network in self._networks
        )

    @staticmethod
    def _reject_ambiguous_ip(address: IPAddress, original: str) -> None:
        if isinstance(address, IPv6Address) and (
            address.ipv4_mapped is not None or address.scope_id is not None
        ):
            raise ScopeError(f"Ambiguous IPv6 representation is not accepted: {original}")

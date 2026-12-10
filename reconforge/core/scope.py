"""Centralized authorization and target-scope validation."""

from __future__ import annotations

from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit
import socket

from .exceptions import ScopeError


def _normalize_hostname(value: str) -> str:
    name = value.rstrip(".").encode("idna").decode("ascii").lower()
    if not name or len(name) > 253:
        raise ScopeError(f"Invalid hostname: {value!r}")
    labels = name.split(".")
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


class ScopeManager:
    """Validates literal targets, CIDRs, hostnames, URLs and DNS results."""

    def __init__(
        self, targets: list[str] | tuple[str, ...], require_confirmation: bool = True
    ) -> None:
        if not targets:
            raise ScopeError("At least one authorized target must be configured")
        self.targets = tuple(target.strip() for target in targets if target.strip())
        self.require_confirmation = require_confirmation
        self._addresses = []
        self._networks = []
        self._hostnames = set()
        for target in self.targets:
            try:
                address = ip_address(target)
                self._addresses.append(address)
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
        """Return a canonical target or raise if it is not explicitly scoped."""
        candidate = target.strip()
        if not candidate:
            raise ScopeError("Target must not be empty")
        try:
            address = ip_address(candidate)
        except ValueError:
            try:
                network = ip_network(candidate, strict=True)
            except ValueError:
                hostname = _normalize_hostname(candidate)
                if hostname in self._hostnames:
                    return hostname
                if resolve and self._networks:
                    resolved = [ip_address(item) for item in self.resolve(hostname)]
                    if resolved and all(self._ip_is_authorized(item) for item in resolved):
                        return hostname
                raise ScopeError(f"Target is outside configured scope: {target}")
            if any(network.version == allowed.version and network.subnet_of(allowed)
                   for allowed in self._networks):
                return str(network)
            if network.num_addresses == 1 and self._ip_is_authorized(network.network_address):
                return str(network.network_address)
            raise ScopeError(f"Network is outside configured scope: {target}")
        if self._ip_is_authorized(address):
            return str(address)
        raise ScopeError(f"Target is outside configured scope: {target}")

    def validate_url(self, url: str) -> str:
        """Validate an absolute HTTP(S) URL against this scope."""
        try:
            parsed = urlsplit(url)
            hostname = parsed.hostname
            port = parsed.port
        except ValueError as exc:
            raise ScopeError(f"Invalid URL: {exc}") from exc
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not hostname
            or parsed.username is not None
            or parsed.password is not None
            or (port is not None and not 1 <= port <= 65535)
        ):
            raise ScopeError("URL must be an absolute HTTP(S) URL without credentials")
        self.validate_target(hostname)
        return url

    def validate_resolved_ip(self, address: str, original_target: str) -> str:
        """Ensure a DNS result fits the target's explicit authorization."""
        try:
            parsed_ip = ip_address(address)
        except ValueError as exc:
            raise ScopeError(f"Resolver returned an invalid IP address: {address}") from exc
        try:
            original = ip_address(original_target)
        except ValueError:
            hostname = _normalize_hostname(original_target)
            if hostname in self._hostnames:
                return str(parsed_ip)
        else:
            if parsed_ip == original and self._ip_is_authorized(parsed_ip):
                return str(parsed_ip)
        if not self._ip_is_authorized(parsed_ip):
            raise ScopeError(
                f"Resolved address {address} is outside configured scope for {original_target}"
            )
        return str(parsed_ip)

    @staticmethod
    def resolve(hostname: str) -> set[str]:
        """Resolve a hostname once and return its distinct IP addresses."""
        try:
            records = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ScopeError(f"Unable to resolve scoped hostname {hostname}: {exc}") from exc
        return {record[4][0] for record in records}

    def _ip_is_authorized(self, address) -> bool:
        return address in self._addresses or any(
            address.version == network.version and address in network
            for network in self._networks
        )

"""Single-name DNS resolution for authorized targets."""

from __future__ import annotations

from ...core.exceptions import ScopeError
from ...core.scope import ScopeManager


def resolve_authorized_target(
    hostname: str, scope: ScopeManager, *, confirmed: bool = False
) -> list[str]:
    """Resolve A/AAAA addresses once, ensuring the input is in scope."""
    if scope.require_confirmation and not confirmed:
        raise ScopeError("Explicit confirmation is required for DNS resolution")
    target = scope.validate_target(hostname)
    try:
        from ipaddress import ip_address

        ip_address(target)
    except ValueError:
        pass
    else:
        return [target]
    addresses = scope.resolve(target)
    return sorted(
        scope.validate_resolved_ip(address, target)
        for address in addresses
    )

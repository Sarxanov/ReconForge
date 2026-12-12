"""Passive OSINT module."""

from __future__ import annotations

from dataclasses import dataclass, field

from ...core.exceptions import ScopeError
from ...core.scope import ScopeManager
from .provider import CrtShProvider, OSINTProviderResult


@dataclass
class OSINTInspectionResult:
    target: str
    providers: list[OSINTProviderResult] = field(default_factory=list)
    status: str = "no_data"

    @property
    def error(self) -> str:
        return "; ".join(
            f"{provider.provider}: {provider.status}"
            for provider in self.providers
            if provider.status not in {"available", "completed"}
            or provider.errors
        )


class OSINTModule:
    name = "osint.public"
    version = "3.1"
    description = "Passive certificate-transparency collection without active target probing."
    category = "osint"

    def __init__(self, providers=None) -> None:
        self.providers = list(providers or (CrtShProvider(),))

    def run(
        self,
        target: str,
        scope: ScopeManager,
        *,
        confirmed: bool = False,
        timeout: float = 10.0,
    ) -> OSINTInspectionResult:
        canonical = scope.validate_target(target, resolve=False)
        if scope.require_confirmation and not confirmed:
            raise ScopeError("Explicit confirmation is required for OSINT collection")
        providers = []
        for provider in self.providers:
            try:
                providers.append(provider.run(canonical))
            except Exception as exc:  # noqa: BLE001
                providers.append(
                    OSINTProviderResult(
                        provider=getattr(provider, "name", provider.__class__.__name__),
                        status="failed",
                        errors=[str(exc) or exc.__class__.__name__],
                    )
                )
        failed = any(
            provider.status not in {"available", "completed"}
            for provider in providers
        )
        has_observations = any(provider.observations for provider in providers)
        status = "no_data" if failed or not has_observations else "completed"
        return OSINTInspectionResult(target=canonical, providers=providers, status=status)

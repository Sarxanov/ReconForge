"""Explicit registry for trusted built-in module implementations."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


class ReconModule(Protocol):
    name: str
    version: str
    description: str
    category: str

    def run(self, *args: Any, **kwargs: Any) -> Any: ...


@dataclass(frozen=True)
class ModuleEntry:
    module: ReconModule
    enabled: bool = True
    configuration: dict[str, Any] = field(default_factory=dict)


class ModuleRegistry:
    """Register known modules explicitly; never import arbitrary plugin files."""

    def __init__(self) -> None:
        self._modules: dict[str, ModuleEntry] = {}

    def register(
        self,
        module: ReconModule,
        *,
        enabled: bool = True,
        configuration: dict[str, Any] | None = None,
    ) -> None:
        name = module.name.strip()
        if not name or name in self._modules:
            raise ValueError(f"Module name is empty or already registered: {name!r}")
        self._modules[name] = ModuleEntry(module, enabled, configuration or {})

    def entries(self) -> tuple[ModuleEntry, ...]:
        return tuple(self._modules.values())

    def get(self, name: str) -> ModuleEntry:
        try:
            return self._modules[name]
        except KeyError as exc:
            raise KeyError(f"Unknown module: {name}") from exc

    def run(self, name: str, *args: Any, **kwargs: Any) -> Any:
        entry = self.get(name)
        if not entry.enabled:
            raise RuntimeError(f"Module is disabled: {name}")
        return entry.module.run(*args, **kwargs)


def built_in_registry(config=None) -> ModuleRegistry:
    """Build the trusted module registry without scanning plugin directories."""
    from ..modules.network.scanner import NetworkScanner
    from ..modules.web.dns import DNSResolver
    from ..modules.web.inspector import WebInspector
    from ..modules.web.tls import TLSInspector

    registry = ModuleRegistry()
    network_enabled = getattr(config, "network_enabled", True)
    web_enabled = getattr(config, "web_enabled", True)
    registry.register(NetworkScanner(), enabled=network_enabled)
    registry.register(WebInspector(), enabled=web_enabled)
    registry.register(DNSResolver(), enabled=web_enabled)
    registry.register(TLSInspector(), enabled=web_enabled)
    return registry

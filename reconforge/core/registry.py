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
class ModuleMetadata:
    name: str
    version: str
    description: str
    dependencies: tuple[str, ...] = ()
    supported_targets: tuple[str, ...] = ("hostname", "ipv4", "ipv6")
    required_inputs: tuple[str, ...] = ()
    provided_outputs: tuple[str, ...] = ()
    execution_mode: str = "active"
    default_timeout: int = 30
    enabled: bool = True

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("Module metadata requires a name")


@dataclass(frozen=True)
class ModuleEntry:
    module: ReconModule
    metadata: ModuleMetadata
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
        metadata: ModuleMetadata | None = None,
    ) -> None:
        name = module.name.strip()
        if not name or name in self._modules:
            raise ValueError(f"Module name is empty or already registered: {name!r}")
        metadata = metadata or ModuleMetadata(
            name=name,
            version=getattr(module, "version", ""),
            description=getattr(module, "description", ""),
        )
        if metadata.name != name:
            raise ValueError(
                f"Registry name {name!r} does not match metadata name {metadata.name!r}"
            )
        self._modules[name] = ModuleEntry(
            module, metadata, enabled, configuration or {}
        )

    def validate(self) -> None:
        """Reject missing dependencies and dependency cycles deterministically."""
        names = set(self._modules)
        for entry in self._modules.values():
            for dependency in entry.metadata.dependencies:
                if dependency not in names:
                    raise ValueError(
                        f"Module {entry.metadata.name} requires missing module {dependency}"
                    )
        visiting: set[str] = set()
        visited: set[str] = set()

        def visit(name: str) -> None:
            if name in visiting:
                raise ValueError(f"Circular module dependency detected at {name}")
            if name in visited:
                return
            visiting.add(name)
            for dependency in self._modules[name].metadata.dependencies:
                visit(dependency)
            visiting.remove(name)
            visited.add(name)

        for name in sorted(names):
            visit(name)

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
    from ..modules.osint.module import OSINTModule
    from ..modules.vuln.module import VULNModule
    from ..modules.map.module import MAPModule

    registry = ModuleRegistry()
    network_enabled = getattr(config, "network_enabled", True)
    web_enabled = getattr(config, "web_enabled", True)
    registry.register(
        NetworkScanner(),
        enabled=network_enabled,
        metadata=ModuleMetadata(
            "network.scan", "2.0",
            "Conservative Nmap service inventory for authorized targets.",
            supported_targets=("hostname", "ipv4", "ipv6", "cidr"),
            provided_outputs=("hosts", "ports", "services"),
            execution_mode="active",
            default_timeout=600,
        ),
    )
    registry.register(
        WebInspector(),
        enabled=web_enabled,
        metadata=ModuleMetadata(
            "web.inspect", "2.0",
            "Bounded scoped HTTP inspection, public metadata, and security-header analysis.",
            supported_targets=("hostname", "ipv4", "ipv6", "http", "https"),
            provided_outputs=("technologies", "cookies", "http_evidence"),
            execution_mode="active",
            default_timeout=30,
        ),
    )
    registry.register(
        DNSResolver(),
        enabled=web_enabled,
        metadata=ModuleMetadata(
            "web.dns", "2.0",
            "Query A, AAAA, CNAME, MX, NS, TXT, and SOA for one scoped name.",
            supported_targets=("hostname",),
            provided_outputs=("dns_records", "resolved_addresses"),
            execution_mode="passive",
            default_timeout=10,
        ),
    )
    registry.register(
        TLSInspector(),
        enabled=web_enabled,
        metadata=ModuleMetadata(
            "web.tls", "2.0",
            "Inspect one authorized HTTPS endpoint with verification enabled.",
            supported_targets=("hostname", "ipv4", "https"),
            provided_outputs=("certificate", "tls_chain"),
            execution_mode="active",
            default_timeout=30,
        ),
    )
    registry.register(
        OSINTModule(),
        metadata=ModuleMetadata(
            "osint.public", "3.1",
            "Passive public-source intelligence with provenance and scope classification.",
            supported_targets=("hostname", "ipv4", "ipv6"),
            provided_outputs=("osint_observations", "provider_status"),
            execution_mode="passive",
            default_timeout=10,
        ),
    )
    registry.register(
        VULNModule(),
        metadata=ModuleMetadata(
            "vuln.intelligence", "3.1",
            "Conservative public vulnerability intelligence enrichment.",
            dependencies=("web.inspect",),
            supported_targets=("hostname", "ipv4", "ipv6", "http", "https"),
            required_inputs=("technology", "version"),
            provided_outputs=("vulnerability_matches", "findings"),
            execution_mode="passive",
            default_timeout=30,
        ),
    )
    registry.register(
        MAPModule(),
        metadata=ModuleMetadata(
            "map.graph", "3.1",
            "Build and serialize the normalized asset relationship graph.",
            provided_outputs=("nodes", "relationships", "graph"),
            execution_mode="analysis",
            default_timeout=5,
        ),
    )
    registry.validate()
    return registry

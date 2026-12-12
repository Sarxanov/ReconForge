"""Explicit registry for trusted built-in module implementations."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol


class ReconModule(Protocol):
    name: str
    version: str
    description: str
    category: str

    def run(self, *args: Any, **kwargs: Any) -> Any: ...


@dataclass(frozen=True)
class EvidenceRequirement:
    """Evidence contract needed by a module before a dependency can be skipped."""

    name: str
    provided_output: str
    observation_kinds: tuple[str, ...]
    required_fields: tuple[str, ...]
    text_fields: tuple[str, ...] = ()
    field_patterns: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if not self.name or not self.provided_output or not self.observation_kinds:
            raise ValueError("Evidence requirements need a name, output, and observation kind")
        if len(set(self.required_fields)) != len(self.required_fields):
            raise ValueError(f"Evidence requirement {self.name} repeats required fields")
        if not set(self.text_fields) <= set(self.required_fields):
            raise ValueError(
                f"Evidence text fields for {self.name} must be required fields"
            )
        for field_name, pattern in self.field_patterns:
            if field_name not in self.required_fields:
                raise ValueError(
                    f"Evidence pattern field {field_name} is not a required field"
                )
            re.compile(pattern)


@dataclass(frozen=True)
class ModuleMetadata:
    name: str
    version: str
    description: str
    dependencies: tuple[str, ...] = ()
    supported_targets: tuple[str, ...] = ("hostname", "ipv4", "ipv6")
    required_inputs: tuple[str, ...] = ()
    provided_outputs: tuple[str, ...] = ()
    evidence_requirements: tuple[EvidenceRequirement, ...] = ()
    execution_after: tuple[str, ...] = ()
    execution_mode: str = "active"
    default_timeout: int = 30
    enabled: bool = True

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("Module metadata requires a name")
        if self.execution_mode not in {"active", "passive", "analysis", "serial"}:
            raise ValueError(f"Unsupported execution mode: {self.execution_mode}")
        if self.default_timeout <= 0:
            raise ValueError("Module timeout must be greater than zero")
        for label, values in (
            ("dependency", self.dependencies),
            ("execution ordering", self.execution_after),
        ):
            if any(not value or value.strip() != value for value in values):
                raise ValueError(f"Invalid {label} identifier in module metadata")
            if len(set(values)) != len(values):
                raise ValueError(f"Duplicate {label} identifier in module metadata")
        if self.name in self.dependencies or self.name in self.execution_after:
            raise ValueError("A module cannot depend on or execute after itself")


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
        self._aliases: dict[str, str] = {}

    def register(
        self,
        module: ReconModule,
        *,
        enabled: bool = True,
        configuration: dict[str, Any] | None = None,
        metadata: ModuleMetadata | None = None,
        aliases: tuple[str, ...] | list[str] | None = None,
    ) -> None:
        name = module.name.strip()
        if not name or name in self._modules:
            raise ValueError(f"Module name is empty or already registered: {name!r}")
        metadata = metadata or ModuleMetadata(
            name=name,
            version=getattr(module, "version", ""),
            description=getattr(module, "description", ""),
            supported_targets=(
                ("hostname",)
                if str(getattr(module, "category", "")).strip().lower() == "dns"
                else ("hostname", "ipv4", "ipv6")
            ),
        )
        if metadata.name != name:
            raise ValueError(
                f"Registry name {name!r} does not match metadata name {metadata.name!r}"
            )
        if aliases is None:
            category = str(getattr(module, "category", "")).strip().lower()
            inferred = category if category and category != "network" else name.rsplit(".", 1)[-1]
            aliases = (inferred,)
        normalized_aliases = tuple(dict.fromkeys(alias.strip().lower() for alias in aliases))
        if any(not alias for alias in normalized_aliases):
            raise ValueError("Module aliases must not be empty")
        collisions = [alias for alias in normalized_aliases if alias in self._aliases]
        if collisions:
            raise ValueError(
                "Module alias already registered: " + ", ".join(sorted(collisions))
            )
        self._modules[name] = ModuleEntry(
            module, metadata, enabled and metadata.enabled, configuration or {}
        )
        for alias in normalized_aliases:
            self._aliases[alias] = name

    def validate(self, *, allow_missing_dependencies: bool = False) -> None:
        """Reject invalid graph references and cycles deterministically."""
        names = set(self._modules)
        for entry in self._modules.values():
            dependency_outputs: set[str] = set()
            missing_dependency = False
            for dependency in entry.metadata.dependencies:
                if dependency not in names:
                    if allow_missing_dependencies:
                        missing_dependency = True
                        continue
                    raise ValueError(f"Module {entry.metadata.name} requires missing module {dependency}")
                dependency_outputs.update(
                    self._modules[dependency].metadata.provided_outputs
                )
            for requirement in entry.metadata.evidence_requirements:
                if (
                    not missing_dependency
                    and requirement.provided_output not in dependency_outputs
                ):
                    raise ValueError(
                        f"Module {entry.metadata.name} requires undeclared output "
                        f"{requirement.provided_output} from its dependencies"
                    )
            for dependency in entry.metadata.execution_after:
                if dependency not in names:
                    raise ValueError(
                        f"Module {entry.metadata.name} executes after missing module {dependency}"
                    )
        visiting: set[str] = set()
        visited: set[str] = set()

        def visit(name: str) -> None:
            if name in visiting:
                raise ValueError(f"Circular module dependency detected at {name}")
            if name in visited:
                return
            visiting.add(name)
            metadata = self._modules[name].metadata
            for dependency in (*metadata.dependencies, *metadata.execution_after):
                if dependency not in self._modules:
                    continue
                visit(dependency)
            visiting.remove(name)
            visited.add(name)

        for name in sorted(names):
            visit(name)

    def entries(self) -> tuple[ModuleEntry, ...]:
        return tuple(self._modules.values())

    def aliases(self) -> tuple[str, ...]:
        """Return the public short aliases in deterministic registration order."""
        return tuple(self._aliases)

    def canonical_names(self) -> tuple[str, ...]:
        return tuple(self._modules)

    def canonical_name(self, name_or_alias: str) -> str:
        if name_or_alias in self._modules:
            return name_or_alias
        try:
            return self._aliases[name_or_alias.lower()]
        except KeyError as exc:
            raise KeyError(f"Unknown module or alias: {name_or_alias}") from exc

    def alias_for(self, canonical_name: str) -> str:
        canonical = self.canonical_name(canonical_name)
        return next(
            (alias for alias, name in self._aliases.items() if name == canonical),
            canonical,
        )

    def get(self, name: str) -> ModuleEntry:
        try:
            return self._modules[self.canonical_name(name)]
        except KeyError as exc:
            raise KeyError(f"Unknown module: {name}") from exc

    def run(self, name: str, *args: Any, **kwargs: Any) -> Any:
        entry = self.get(name)
        if not entry.enabled:
            raise RuntimeError(f"Module is disabled: {name}")
        return entry.module.run(*args, **kwargs)


def built_in_registry(
    config=None,
    *,
    network_scan_timeout: int | None = None,
    tool_config_path: str | Path | None = None,
) -> ModuleRegistry:
    """Build the trusted module registry without scanning plugin directories."""
    from ..http_inspector import WebInspector
    from ..modules.map.module import MAPModule
    from ..modules.network.scanner import NetworkScanner
    from ..modules.osint.module import OSINTModule
    from ..modules.vuln.module import VULNModule
    from ..modules.web.dns import DNSResolver
    from ..modules.web.tls import TLSInspector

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
            default_timeout=(
                network_scan_timeout
                if network_scan_timeout is not None
                else getattr(config, "network_scan_timeout", 600)
            ),
        ),
        aliases=("scan",),
    )
    registry.register(
        WebInspector(),
        enabled=web_enabled,
        metadata=ModuleMetadata(
            "web.inspect", "2.0",
            "Bounded scoped HTTP inspection, public metadata, and security-header analysis.",
            supported_targets=("hostname", "ipv4", "ipv6", "http", "https"),
            provided_outputs=("technologies", "cookies", "http_evidence"),
            execution_after=("network.scan",),
            execution_mode="active",
            default_timeout=30,
        ),
        aliases=("web",),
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
        aliases=("dns",),
    )
    registry.register(
        TLSInspector(),
        enabled=web_enabled,
        metadata=ModuleMetadata(
            "web.tls", "2.0",
            "Inspect one authorized HTTPS endpoint with verification enabled.",
            supported_targets=("hostname", "ipv4", "https"),
            provided_outputs=("certificate", "tls_chain"),
            execution_after=("network.scan",),
            execution_mode="active",
            default_timeout=30,
        ),
        aliases=("tls",),
    )
    registry.register(
        OSINTModule(config_path=tool_config_path or getattr(config, "path", None)),
        metadata=ModuleMetadata(
            "osint.public", "3.1",
            "Passive public-source intelligence with provenance and scope classification.",
            supported_targets=("hostname",),
            provided_outputs=("osint_observations", "provider_status"),
            execution_mode="passive",
            default_timeout=120,
        ),
        aliases=("osint",),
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
            evidence_requirements=(
                EvidenceRequirement(
                    name="technology_version",
                    provided_output="technologies",
                    observation_kinds=("web.technology_hint",),
                    required_fields=("name", "version"),
                    text_fields=("name", "version"),
                    field_patterns=(("version", r"^\d+(?:\.\d+){0,3}(?:[-+._][A-Za-z0-9.-]+)?$"),),
                ),
            ),
            execution_mode="passive",
            default_timeout=30,
        ),
        aliases=("vuln",),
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
        aliases=("map",),
    )
    registry.validate()
    return registry

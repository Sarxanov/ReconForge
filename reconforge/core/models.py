"""Shared, JSON-serializable ReconForge data models."""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Ordered impact labels for assessment observations."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Service:
    """Service identification observed on a network port."""

    name: str = ""
    product: str = ""
    version: str = ""
    extra_information: str = ""
    confidence: int | None = None


@dataclass
class Port:
    """A port and its observed service details."""

    number: int | None
    protocol: str
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    extra_info: str = ""
    confidence: int | None = None

    @property
    def service_details(self) -> Service:
        """Return structured service metadata without duplicating stored values."""
        return Service(
            name=self.service,
            product=self.product,
            version=self.version,
            extra_information=self.extra_info,
            confidence=self.confidence,
        )


@dataclass
class Host:
    """A host discovered in a network assessment."""

    address: str
    hostnames: list[str] = field(default_factory=list)
    state: str = "unknown"
    ports: list[Port] = field(default_factory=list)


@dataclass
class Asset:
    """An addressable in-scope asset and its collected metadata."""

    id: str
    address: str
    hostname: str = ""
    asset_type: str = "host"
    first_seen: str = ""
    last_seen: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Evidence:
    """Source material supporting one or more normalized observations."""

    id: str
    source: str
    value: str
    collected_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    evidence_type: str = "observation"
    engine: str = ""
    target: str = ""
    collection_method: str = ""
    confidence: str = "observed"
    provenance: dict[str, Any] = field(default_factory=dict)
    integrity_hash: str = ""

    def __post_init__(self) -> None:
        if not self.id.strip() or not self.source.strip():
            raise ValueError("Evidence requires a non-empty ID and source")


@dataclass
class Observation:
    """A normalized, evidence-backed fact collected about an asset."""

    id: str
    asset_id: str
    kind: str
    value: dict[str, Any]
    source: str
    confidence: str = "observed"
    evidence_ids: list[str] = field(default_factory=list)
    observed_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def __post_init__(self) -> None:
        if not all(item.strip() for item in (self.id, self.asset_id, self.kind, self.source)):
            raise ValueError("Observation requires an ID, asset, kind, and source")


@dataclass
class Relationship:
    """Evidence-backed relationship between two observed entities."""

    id: str
    source_asset_id: str
    target_asset_id: str
    relationship_type: str
    evidence_ids: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    source_module: str = ""
    confidence: str = "observed"

    def __post_init__(self) -> None:
        if not all(
            item.strip()
            for item in (
                self.id,
                self.source_asset_id,
                self.target_asset_id,
                self.relationship_type,
            )
        ):
            raise ValueError("Relationship endpoints and type must not be empty")


@dataclass
class ModuleResult:
    """Execution status and structured output for one assessment module."""

    module: str
    status: str
    started_at: str = ""
    ended_at: str = ""
    error: str = ""
    summary: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.module.strip():
            raise ValueError("Module result requires a module name")
        if self.status not in {
            "completed",
            "partial",
            "failed",
            "skipped",
            "not_applicable",
            "unavailable",
            "awaiting_approval",
            "denied",
            "no_data",
        }:
            raise ValueError(f"Unsupported module result status: {self.status}")


@dataclass
class ReportMetadata:
    """Provenance for a report generated from an assessment."""

    format: str
    path: str
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def __post_init__(self) -> None:
        if self.format not in {"markdown", "html", "json", "sarif", "csv"} or not self.path.strip():
            raise ValueError("Report metadata requires a supported format and path")


@dataclass
class Finding:
    """A structured security or configuration observation."""

    id: str
    title: str
    description: str
    severity: Severity
    category: str
    affected_asset: str
    evidence: str
    recommendation: str
    confidence: str = "observed"
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    references: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    verification_status: str = "not_verified"
    evidence_quality: str = "observed"


@dataclass
class ScanResult:
    """Complete assessment result, including legacy Nmap parser fields."""

    hosts: list[Host] = field(default_factory=list)
    scanner: str = ""
    args: str = ""
    start_time: str = ""
    input_path: str = ""
    scan_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    scan_type: str = "import"
    end_time: str = ""
    targets: list[str] = field(default_factory=list)
    status: str = "completed"
    assets: list[Asset] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    relationships: list[Relationship] = field(default_factory=list)
    module_results: list[ModuleResult] = field(default_factory=list)
    report_metadata: list[ReportMetadata] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a stable JSON-compatible representation."""
        value = _json_value(self)
        value["schema_version"] = 2
        return value

    def to_json(self, *, indent: int | None = 2) -> str:
        """Serialize this result without Python-specific representations."""
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> ScanResult:
        """Rehydrate a result saved by ReconForge."""
        hosts = [
            Host(
                address=host["address"],
                hostnames=list(host.get("hostnames", [])),
                state=host.get("state", "unknown"),
                ports=[Port(**port) for port in host.get("ports", [])],
            )
            for host in value.get("hosts", [])
        ]
        assets = [Asset(**asset) for asset in value.get("assets", [])]
        observations = [
            Observation(**observation)
            for observation in value.get("observations", [])
        ]
        evidence = [Evidence(**item) for item in value.get("evidence", [])]
        relationships = [
            Relationship(**relationship)
            for relationship in value.get("relationships", [])
        ]
        module_results = [
            ModuleResult(**result) for result in value.get("module_results", [])
        ]
        report_metadata = [
            ReportMetadata(**report)
            for report in value.get("report_metadata", [])
        ]
        findings = [
            Finding(
                **{
                    **finding,
                    "severity": Severity(finding["severity"]),
                    "references": finding.get("references", []),
                    "evidence_ids": finding.get("evidence_ids", []),
                }
            )
            for finding in value.get("findings", [])
        ]
        allowed = {
            "scanner", "args", "start_time", "input_path", "scan_id",
            "scan_type", "end_time", "targets", "status", "metadata",
        }
        fields = {key: value[key] for key in allowed if key in value}
        return cls(
            hosts=hosts,
            assets=assets,
            observations=observations,
            evidence=evidence,
            relationships=relationships,
            module_results=module_results,
            report_metadata=report_metadata,
            findings=findings,
            **fields,
        )


def _json_value(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat()
    if is_dataclass(value) and not isinstance(value, type):
        return {key: _json_value(item) for key, item in asdict(value).items()}
    if isinstance(value, dict):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    return value

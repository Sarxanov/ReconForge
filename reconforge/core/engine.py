"""Application coordinator for scans, imports, and persistence."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from ..config import Config
from ..integrations.nmap import NmapError
from ..modules.security.checks import analyze_service_exposure
from ..nmap_parser import parse_nmap_xml
from ..storage.database import Database
from .models import Asset, ScanResult
from .registry import built_in_registry
from .scope import ResolvedTarget


class CoreEngine:
    """Coordinate configured modules, scope checks, and result persistence."""

    def __init__(self, config: Config, database: Database | None = None) -> None:
        self.config = config
        self.registry = built_in_registry(config)
        self.database = database or Database(config.database_path)

    def import_nmap_xml(self, path: str | Path) -> ScanResult:
        """Import existing Nmap XML as passive data and save the assessment."""
        result = parse_nmap_xml(path)
        result.scan_type = "nmap-import"
        result.targets = list(dict.fromkeys(result.targets))
        self._complete_result(result)
        self.database.save_scan(result)
        return result

    def scan_network(
        self,
        targets: Sequence[str | ResolvedTarget],
        *,
        confirmed: bool = False,
        timeout: float = 600.0,
    ) -> ScanResult:
        """Run the registered network scanner after centralized scope checks."""
        if not self.config.network_enabled:
            raise RuntimeError("Network module is disabled in configuration")
        if self.config.scope.require_confirmation and not confirmed:
            raise NmapError("Explicit confirmation is required before an active Nmap scan")
        if len(targets) > 256:
            raise NmapError("A scan is limited to 256 explicit targets")
        checked = [
            target if isinstance(target, ResolvedTarget)
            else self.config.scope.resolve_target(target)
            for target in targets
        ]
        try:
            result = self.registry.run(
                "network.scan",
                checked,
                self.config.scope,
                confirmed=confirmed,
                timeout=timeout,
            )
        except NmapError as exc:
            failed = ScanResult(
                scan_type="network",
                targets=[
                    address
                    for target in checked
                    for address in target.addresses
                ],
                status="failed",
                metadata={"error": str(exc)},
            )
            self._complete_result(failed)
            self.database.save_scan(failed)
            raise
        result.scan_type = "network"
        if not result.start_time:
            result.start_time = datetime.now(timezone.utc).isoformat()
        self._complete_result(result)
        self.database.save_scan(result)
        return result

    def save_result(self, result: ScanResult) -> None:
        """Persist a result after attaching its unified asset inventory."""
        self._complete_result(result)
        self.database.save_scan(result)

    @staticmethod
    def _complete_result(result: ScanResult) -> None:
        if not result.start_time:
            result.start_time = datetime.now(timezone.utc).isoformat()
        imported_without_end = (
            result.scan_type in {"import", "nmap-import"} and not result.end_time
        )
        if not result.end_time:
            result.end_time = datetime.now(timezone.utc).isoformat()
        if not result.assets:
            result.assets = [
                Asset(
                    id=host.address,
                    address=host.address,
                    hostname=host.hostnames[0] if host.hostnames else "",
                    first_seen=result.start_time,
                    last_seen=result.end_time,
                    metadata={"state": host.state},
                )
                for host in result.hosts
                if host.address != "unknown"
            ]
        result.assets[:] = list({asset.id: asset for asset in result.assets}.values())
        for asset in result.assets:
            if not asset.first_seen:
                asset.first_seen = result.start_time
            asset.last_seen = result.end_time
        if imported_without_end:
            result.metadata["duration_ms"] = None
        else:
            try:
                started = datetime.fromisoformat(result.start_time)
                ended = datetime.fromisoformat(result.end_time)
                result.metadata["duration_ms"] = round(
                    max(0.0, (ended - started).total_seconds() * 1000), 2
                )
            except ValueError:
                result.metadata["duration_ms"] = None
        known_findings = {finding.id for finding in result.findings}
        for finding in analyze_service_exposure(result.hosts):
            if finding.id not in known_findings:
                marker = finding.evidence.split(":", 1)[0]
                matching = [
                    observation
                    for observation in result.observations
                    if observation.asset_id == finding.affected_asset
                    and observation.kind == "network.port"
                    and marker
                    == f"{observation.value.get('protocol')}/{observation.value.get('number')}"
                ]
                finding.evidence_ids = list(
                    dict.fromkeys(
                        evidence_id
                        for observation in matching
                        for evidence_id in observation.evidence_ids
                    )
                )
                result.findings.append(finding)
                known_findings.add(finding.id)

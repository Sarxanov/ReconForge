"""Safe subprocess adapter for conservative Nmap service scans."""

from __future__ import annotations

import hashlib
import math
import shutil
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network

from ..core.models import Evidence, ModuleResult
from ..core.scope import ResolvedTarget, ScopeManager
from ..nmap_parser import NmapParseError, ScanResult, parse_nmap_xml_content

MAX_NMAP_XML_BYTES = 10 * 1024 * 1024
MAX_RAW_XML_EVIDENCE_BYTES = 2 * 1024 * 1024


class NmapError(RuntimeError):
    """Nmap is missing or did not complete successfully."""

    def __init__(self, message: str, *, stage: str = "execution") -> None:
        super().__init__(message)
        self.stage = stage


class NmapUnavailableError(NmapError):
    """Nmap is an optional system dependency and is not installed."""


@dataclass(frozen=True)
class NmapVersion:
    executable: str
    version: str


class NmapIntegration:
    """Invoke Nmap with a fixed, conservative argument profile."""

    def __init__(self, executable: str = "nmap") -> None:
        self.executable = shutil.which(executable) or ""

    def detect(self, *, timeout: float = 10.0) -> NmapVersion:
        if not self.executable:
            raise NmapUnavailableError(
                "Nmap was not found. Install Nmap separately and retry."
            )
        try:
            result = subprocess.run(
                [self.executable, "--version"],
                check=True,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise NmapError(f"Unable to detect Nmap version: {exc}") from exc
        first_line = result.stdout.splitlines()[0] if result.stdout else "Nmap version unknown"
        return NmapVersion(self.executable, first_line.strip())

    def scan(
        self,
        targets: list[str | ResolvedTarget],
        scope: ScopeManager,
        *,
        confirmed: bool = False,
        timeout: float = 600.0,
    ) -> ScanResult:
        """Run service/version detection only for targets validated by scope."""
        if scope.require_confirmation and not confirmed:
            raise NmapError("Explicit confirmation is required before an active Nmap scan")
        if not targets:
            raise NmapError("At least one explicitly scoped target is required")
        if not math.isfinite(timeout) or timeout <= 0 or timeout > 3600:
            raise NmapError("Scan timeout must be greater than zero and at most 3600 seconds")
        if len(targets) > 256:
            raise NmapError("A scan is limited to 256 explicit targets")
        deadline = time.monotonic() + timeout
        checked: list[str] = []
        resolution_metadata: dict[str, list[str]] = {}
        for requested in targets:
            resolved_target = (
                requested
                if isinstance(requested, ResolvedTarget)
                else scope.resolve_target(requested)
            )
            scope.validate_resolved(resolved_target)
            if resolved_target.hostname:
                resolution_metadata[resolved_target.requested] = list(
                    resolved_target.addresses
                )
            checked.extend(resolved_target.addresses)
        address_count = 0
        for checked_target in checked:
            try:
                network = ip_network(checked_target, strict=False)
            except ValueError:
                address_count += 1
                continue
            if network.num_addresses > 256:
                raise NmapError(
                    f"Refusing to scan {checked_target}: "
                    "a single scan is limited to 256 addresses"
                )
            address_count += network.num_addresses
        if address_count > 256:
            raise NmapError("A scan is limited to 256 total target addresses")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise NmapError(f"Nmap scan exceeded its {timeout:g}s timeout")
        version = self.detect(timeout=min(10.0, remaining))
        has_ipv4 = any(
            _target_family(target) == 4 for target in checked if "/" not in target
        )
        has_ipv6 = any(
            _target_family(target) == 6 for target in checked if "/" not in target
        )
        network_families = {
            ip_network(target, strict=False).version for target in checked if "/" in target
        }
        families = {4} if has_ipv4 else set()
        if has_ipv6:
            families.add(6)
        families.update(network_families)
        if not families:
            raise NmapError("No valid targets remain after scope validation")
        started = datetime.now(timezone.utc).isoformat()
        parsed_results: list[ScanResult] = []
        execution_errors: list[str] = []
        return_codes: list[int] = []
        parsing_errors: list[str] = []
        raw_xml_refs: list[str] = []
        execution_started = datetime.now(timezone.utc).isoformat()
        for family in sorted(families):
            family_targets = [
                target for target in checked if _target_family(target) == family
            ]
            command = [
                version.executable,
                *(["-6"] if family == 6 else []),
                "-sV",
                "--version-light",
                "-T3",
                "-oX",
                "-",
                "--",
                *family_targets,
            ]
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise NmapError(f"Nmap scan exceeded its {timeout:g}s timeout")
            try:
                completed = subprocess.run(
                    command,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=remaining,
                )
            except subprocess.TimeoutExpired as exc:
                raise NmapError(
                    f"Nmap scan exceeded its {timeout:g}s timeout",
                    stage="execution",
                ) from exc
            except OSError as exc:
                raise NmapError(f"Unable to execute Nmap: {exc}", stage="execution") from exc
            return_code = getattr(completed, "returncode", 0)
            return_codes.append(return_code)
            stderr = (completed.stderr or "").strip()[:2048]
            if return_code:
                execution_errors.append(
                    f"Nmap exited with status {return_code}"
                    + (f": {stderr}" if stderr else "")
                )
            xml_content = completed.stdout or ""
            xml_size = len(xml_content.encode("utf-8", errors="replace"))
            if xml_size > MAX_NMAP_XML_BYTES:
                parsing_errors.append(
                    f"Nmap XML output exceeded the {MAX_NMAP_XML_BYTES}-byte limit"
                )
                continue
            try:
                family_result = parse_nmap_xml_content(xml_content)
            except NmapParseError as exc:
                parsing_errors.append(str(exc))
                continue
            parsed_results.append(family_result)
            xml_digest = hashlib.sha256(
                f"{family}|{xml_content}".encode()
            ).hexdigest()
            raw_evidence_id = f"nmap-xml-{xml_digest[:20]}"
            if xml_size <= MAX_RAW_XML_EVIDENCE_BYTES:
                family_result.evidence.append(
                    Evidence(
                        id=raw_evidence_id,
                        source="nmap-xml",
                        value=xml_content,
                        collected_at=started,
                    )
                )
                raw_xml_refs.append(raw_evidence_id)
            else:
                raw_xml_refs.append(f"sha256:{xml_digest}")

        result = ScanResult(scan_type="nmap", start_time=started)
        for family_result in parsed_results:
            result.hosts.extend(family_result.hosts)
            result.observations.extend(family_result.observations)
            result.evidence.extend(family_result.evidence)
            result.targets.extend(family_result.targets)
            result.scanner = family_result.scanner or result.scanner
            result.args = family_result.args or result.args
        parse_status = (
            "failed" if parsing_errors and not parsed_results
            else "partial" if parsing_errors
            else "completed"
        )
        execution_status = (
            "failed" if execution_errors and not parsed_results
            else "partial" if execution_errors
            else "completed"
        )
        result.module_results = [
            ModuleResult(
                module="nmap.execution",
                status=execution_status,
                started_at=execution_started,
                ended_at=datetime.now(timezone.utc).isoformat(),
                error="; ".join(execution_errors),
                summary={"return_codes": return_codes},
            ),
            ModuleResult(
                module="nmap.xml.parse",
                status=parse_status,
                started_at=execution_started,
                ended_at=datetime.now(timezone.utc).isoformat(),
                error="; ".join(parsing_errors),
                summary={
                    "families_parsed": len(parsed_results),
                    "hosts": len(result.hosts),
                    "ports": sum(len(host.ports) for host in result.hosts),
                    "observation_count": len(result.observations),
                },
            ),
        ]
        result.targets = checked
        result.start_time = started
        result.end_time = datetime.now(timezone.utc).isoformat()
        errors = [*execution_errors, *parsing_errors]
        result.status = (
            "failed" if not parsed_results and errors
            else "partial" if errors
            else "completed"
        )
        result.metadata.update(
            {
                "nmap_version": version.version,
                "profile": "service-light",
                "resolved_targets": resolution_metadata,
                "raw_xml_evidence": raw_xml_refs,
                "operational_errors": [
                    {"component": "nmap", "error": error} for error in errors
                ],
            }
        )
        return result


def _target_family(target: str) -> int:
    try:
        return ip_address(target).version
    except ValueError:
        return ip_network(target, strict=False).version

"""Safe subprocess adapter for conservative Nmap service scans."""

from __future__ import annotations

import hashlib
import json
import math
import shutil
import subprocess
import time
import uuid
from collections.abc import Mapping, Sequence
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

    def scan_vuln_ports(
        self,
        ports_by_target: Mapping[str | ResolvedTarget, Sequence[tuple[str, int]]],
        scope: ScopeManager,
        *,
        confirmed: bool = False,
        timeout: float = 600.0,
        dry_run: bool = False,
    ) -> ScanResult:
        """Run Nmap `--script vuln` strictly against previously recorded open ports."""
        if scope.require_confirmation and not confirmed:
            raise NmapError(
                "Explicit confirmation is required before an active Nmap NSE scan"
            )
        if not math.isfinite(timeout) or timeout <= 0 or timeout > 3600:
            raise NmapError(
                "Scan timeout must be greater than zero and at most 3600 seconds"
            )
        if not ports_by_target:
            raise NmapError(
                "Nmap NSE --script vuln requires open ports recorded in a saved assessment"
            )
        if len(ports_by_target) > 256:
            raise NmapError("A scan is limited to 256 explicit targets")

        deadline = time.monotonic() + timeout
        target_specs: list[tuple[int, str, str, list[tuple[str, int]]]] = []
        resolution_metadata: dict[str, list[str]] = {}
        seen_target_ports: set[tuple[str, str, int]] = set()
        for requested, raw_ports in ports_by_target.items():
            normalized_ports = _normalize_vuln_ports(raw_ports)
            if not normalized_ports:
                continue
            if dry_run:
                if isinstance(requested, ResolvedTarget):
                    target_addr = requested.requested
                    scope.validate_target(target_addr, resolve=False)
                else:
                    target_addr = scope.validate_target(requested, resolve=False)
                addresses = [target_addr]
                requested_label = target_addr
            else:
                resolved_target = (
                    requested
                    if isinstance(requested, ResolvedTarget)
                    else scope.resolve_target(requested)
                )
                scope.validate_resolved(resolved_target)
                requested_label = resolved_target.requested
                if resolved_target.hostname:
                    resolution_metadata[requested_label] = list(
                        resolved_target.addresses
                    )
                addresses = list(resolved_target.addresses)
            for addr in addresses:
                if "/" in addr:
                    raise NmapError(
                        "Nmap NSE --script vuln requires concrete recorded host targets, not CIDR ranges"
                    )
                family = _dry_or_ip_family(addr)
                filtered_ports = []
                for proto, port_num in normalized_ports:
                    key = (addr, proto, port_num)
                    if key not in seen_target_ports:
                        seen_target_ports.add(key)
                        filtered_ports.append((proto, port_num))
                if filtered_ports:
                    target_specs.append((family, addr, requested_label, filtered_ports))

        if not target_specs:
            raise NmapError(
                "No valid in-scope recorded open ports remain for Nmap NSE --script vuln"
            )
        if len({item[1] for item in target_specs}) > 256:
            raise NmapError("A scan is limited to 256 total target addresses")

        grouped: dict[tuple[int, tuple[tuple[str, int], ...]], list[str]] = {}
        for family, addr, _label, port_list in target_specs:
            group_key = (family, tuple(sorted(set(port_list))))
            grouped.setdefault(group_key, []).append(addr)

        started = datetime.now(timezone.utc).isoformat()
        checked_targets = list(dict.fromkeys(item[1] for item in target_specs))
        if dry_run:
            executable = self.executable or "nmap"
            commands: list[list[str]] = []
            audit_evidence: list[Evidence] = []
            for (family, port_tuple), family_targets in grouped.items():
                command = _build_nmap_vuln_command(
                    executable, family, port_tuple, family_targets
                )
                commands.append(command)
                print(json.dumps(command, ensure_ascii=True))
                audit_evidence.append(
                    _nmap_audit_evidence(
                        target=", ".join(family_targets),
                        command=command,
                        version="not queried",
                        status="dry-run",
                    )
                )
            return ScanResult(
                scan_type="nmap-nse",
                start_time=started,
                end_time=datetime.now(timezone.utc).isoformat(),
                targets=checked_targets,
                status="skipped",
                evidence=audit_evidence,
                module_results=[
                    ModuleResult(
                        module="nmap.nse.vuln",
                        status="skipped",
                        started_at=started,
                        ended_at=datetime.now(timezone.utc).isoformat(),
                        error="dry-run requested; command not executed",
                        summary={"commands": commands},
                    )
                ],
                metadata={
                    "profile": "nse-vuln",
                    "dry_run": True,
                    "commands": commands,
                    "resolved_targets": resolution_metadata,
                },
            )

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise NmapError(f"Nmap NSE scan exceeded its {timeout:g}s timeout")
        version = self.detect(timeout=min(10.0, remaining))

        parsed_results: list[ScanResult] = []
        execution_errors: list[str] = []
        parsing_errors: list[str] = []
        return_codes: list[int] = []
        raw_xml_refs: list[str] = []
        audit_evidence = []
        execution_started = datetime.now(timezone.utc).isoformat()

        for (family, port_tuple), family_targets in grouped.items():
            command = _build_nmap_vuln_command(
                version.executable, family, port_tuple, family_targets
            )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise NmapError(f"Nmap NSE scan exceeded its {timeout:g}s timeout")
            try:
                completed = subprocess.run(
                    command,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=remaining,
                    shell=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise NmapError(
                    f"Nmap NSE scan exceeded its {timeout:g}s timeout",
                    stage="execution",
                ) from exc
            except OSError as exc:
                raise NmapError(
                    f"Unable to execute Nmap NSE: {exc}", stage="execution"
                ) from exc
            return_code = getattr(completed, "returncode", 0)
            return_codes.append(return_code)
            stderr = (completed.stderr or "").strip()[:2048]
            err_text = ""
            if return_code:
                err_text = f"Nmap NSE exited with status {return_code}" + (
                    f": {stderr}" if stderr else ""
                )
                execution_errors.append(err_text)
            xml_content = completed.stdout or ""
            audit_evidence.append(
                _nmap_audit_evidence(
                    target=", ".join(family_targets),
                    command=command,
                    version=version.version,
                    status="completed" if return_code == 0 else "partial",
                    stdout=xml_content,
                    stderr=stderr,
                    returncode=return_code,
                    error=err_text,
                )
            )
            xml_size = len(xml_content.encode("utf-8", errors="replace"))
            if xml_size > MAX_NMAP_XML_BYTES:
                parsing_errors.append(
                    f"Nmap NSE XML output exceeded the {MAX_NMAP_XML_BYTES}-byte limit"
                )
                continue
            try:
                family_result = parse_nmap_xml_content(xml_content)
            except NmapParseError as exc:
                parsing_errors.append(str(exc))
                continue
            parsed_results.append(family_result)
            xml_digest = hashlib.sha256(
                f"nse|{family}|{xml_content}".encode()
            ).hexdigest()
            raw_evidence_id = f"nmap-nse-xml-{xml_digest[:20]}"
            if xml_size <= MAX_RAW_XML_EVIDENCE_BYTES:
                family_result.evidence.append(
                    Evidence(
                        id=raw_evidence_id,
                        source="nmap-nse-xml",
                        value=xml_content,
                        collected_at=started,
                        evidence_type="tool_output",
                        engine="nmap",
                        collection_method="nmap-nse",
                    )
                )
                raw_xml_refs.append(raw_evidence_id)
            else:
                raw_xml_refs.append(f"sha256:{xml_digest}")

        result = ScanResult(scan_type="nmap-nse", start_time=started)
        result.evidence.extend(audit_evidence)
        nse_scripts: list[dict] = []
        for family_result in parsed_results:
            result.hosts.extend(family_result.hosts)
            result.observations.extend(family_result.observations)
            result.evidence.extend(family_result.evidence)
            result.findings.extend(family_result.findings)
            result.scanner = family_result.scanner or result.scanner
            result.args = family_result.args or result.args
            nse_scripts.extend(family_result.metadata.get("nse_scripts", []))

        parse_status = (
            "failed"
            if parsing_errors and not parsed_results
            else "partial"
            if parsing_errors
            else "completed"
        )
        execution_status = (
            "failed"
            if execution_errors and not parsed_results
            else "partial"
            if execution_errors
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
                    "nse_scripts": len(nse_scripts),
                },
            ),
        ]
        result.targets = checked_targets
        result.end_time = datetime.now(timezone.utc).isoformat()
        errors = [*execution_errors, *parsing_errors]
        result.status = (
            "failed"
            if not parsed_results and errors
            else "partial"
            if errors
            else "completed"
        )
        result.metadata.update(
            {
                "nmap_version": version.version,
                "profile": "nse-vuln",
                "resolved_targets": resolution_metadata,
                "raw_xml_evidence": raw_xml_refs,
                "nse_scripts": nse_scripts,
                "operational_errors": [
                    {"component": "nmap_vuln", "error": error} for error in errors
                ],
            }
        )
        return result


def _normalize_vuln_ports(
    raw_ports: Sequence[tuple[str, int]],
) -> list[tuple[str, int]]:
    normalized: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for item in raw_ports:
        if not isinstance(item, tuple) or len(item) != 2:
            raise NmapError("Recorded port specification must be (protocol, port)")
        proto, port_num = item
        proto_clean = str(proto or "tcp").strip().lower()
        if proto_clean not in {"tcp", "udp"}:
            raise NmapError(f"Unsupported recorded port protocol: {proto_clean}")
        if isinstance(port_num, bool) or not isinstance(port_num, int) or not 1 <= port_num <= 65535:
            raise NmapError(f"Recorded port number out of range: {port_num!r}")
        key = (proto_clean, port_num)
        if key not in seen:
            seen.add(key)
            normalized.append(key)
    return normalized


def _build_nmap_vuln_command(
    executable: str,
    family: int,
    ports: Sequence[tuple[str, int]],
    targets: Sequence[str],
) -> list[str]:
    tcp_ports = sorted({port for proto, port in ports if proto == "tcp"})
    udp_ports = sorted({port for proto, port in ports if proto == "udp"})
    scan_flags: list[str] = []
    if family == 6:
        scan_flags.append("-6")
    if udp_ports and tcp_ports:
        scan_flags.extend(["-sT", "-sU"])
        port_spec = (
            "T:"
            + ",".join(str(p) for p in tcp_ports)
            + ",U:"
            + ",".join(str(p) for p in udp_ports)
        )
    elif udp_ports:
        scan_flags.append("-sU")
        port_spec = ",".join(str(p) for p in udp_ports)
    else:
        port_spec = ",".join(str(p) for p in tcp_ports)
    return [
        executable,
        *scan_flags,
        "-sV",
        "--version-light",
        "-T3",
        "--script",
        "vuln",
        "-p",
        port_spec,
        "-oX",
        "-",
        "--",
        *targets,
    ]


def _nmap_audit_evidence(
    *,
    target: str,
    command: Sequence[str],
    version: str,
    status: str,
    stdout: str = "",
    stderr: str = "",
    returncode: int | None = None,
    error: str = "",
) -> Evidence:
    timestamp = datetime.now(timezone.utc).isoformat()
    raw_output = json.dumps({"stdout": stdout, "stderr": stderr}, ensure_ascii=True)
    output_bytes = raw_output.encode("utf-8")
    output_sha256 = hashlib.sha256(output_bytes).hexdigest()
    if len(output_bytes) > 32_768:
        raw_output = json.dumps(
            {
                "truncated": True,
                "sha256": output_sha256,
                "bytes": len(output_bytes),
            },
            sort_keys=True,
        )
    payload = {
        "tool": "nmap",
        "version": version,
        "arguments": list(command),
        "timestamp": timestamp,
        "scope_decision": "authorized",
        "status": status,
        "returncode": returncode,
        "output": raw_output,
        "output_sha256": output_sha256,
        "error": error,
    }
    return Evidence(
        id=f"tool-nmap-nse-{uuid.uuid4().hex[:16]}",
        source="tool.nmap_vuln",
        value=json.dumps(payload, sort_keys=True),
        collected_at=timestamp,
        evidence_type="tool_audit",
        engine="nmap",
        target=target,
        collection_method="subprocess",
        provenance={
            "tool": "nmap",
            "version": version,
            "arguments": list(command),
            "status": status,
            "output_sha256": output_sha256,
        },
    )


def _dry_or_ip_family(target: str) -> int:
    try:
        return ip_address(target).version
    except ValueError:
        return 4


def _target_family(target: str) -> int:
    try:
        return ip_address(target).version
    except ValueError:
        return ip_network(target, strict=False).version

"""Run independent, explicitly selected assessment modules."""

from __future__ import annotations

import hashlib
import json
import logging
import math
from collections.abc import Iterable, MutableSequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from ipaddress import ip_network
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ..http_inspector import HttpInspectionResult
from ..integrations.nmap import NmapError, NmapUnavailableError
from ..modules.analysis.comparison import compare_scans
from ..modules.map.module import MAPInspectionResult
from ..modules.osint.module import OSINTInspectionResult
from ..modules.security.checks import attach_http_evidence
from ..modules.vuln.module import VULNInspectionResult
from ..modules.web.dns import DNSInspectionResult, DNSRecord
from ..modules.web.tls import TLSInspectionResult
from ..reporter import generate_report, write_report
from ..reporting.json_report import generate_json_report
from ..storage.database import Database
from .correlation import CorrelationEngine
from .dependencies import DependencyResolver
from .exceptions import ModuleUnavailableError, ScopeError
from .models import (
    Asset,
    Evidence,
    Finding,
    ModuleResult,
    Observation,
    Relationship,
    ReportMetadata,
    ScanResult,
    Severity,
)
from .normalizers import PayloadNormalizer
from .outcomes import assessment_status
from .registry import ModuleRegistry, built_in_registry
from .scope import ScopeManager, normalize_target

logger = logging.getLogger(__name__)

MAX_ENDPOINTS_PER_MODULE = 20
MODULES = ("scan", "web", "dns", "tls", "osint", "vuln", "map")
MODULE_ENTRY_NAMES = {
    "scan": "network.scan",
    "web": "web.inspect",
    "dns": "web.dns",
    "tls": "web.tls",
    "osint": "osint.public",
    "vuln": "vuln.intelligence",
    "map": "map.graph",
}


@dataclass
class EndpointOutcome:
    endpoint: str
    payload: object | None = None
    error: str = ""


@dataclass
class EndpointBatch:
    module: str
    outcomes: list[EndpointOutcome]

    @property
    def error(self) -> str:
        return "; ".join(
            f"{item.endpoint}: {item.error or _payload_error(item.payload)}"
            for item in self.outcomes
            if item.error or _payload_error(item.payload)
        )

    @property
    def status(self) -> str:
        successful = sum(
            item.payload is not None and not _payload_error(item.payload)
            for item in self.outcomes
        )
        failed = sum(
            bool(item.error) or bool(_payload_error(item.payload))
            for item in self.outcomes
        )
        if successful and failed:
            return "partial"
        if failed:
            return "failed"
        return "completed"


class AssessmentOrchestrator:
    """Validate a per-run target, isolate module failures, and save reports."""

    def __init__(
        self,
        database: Database,
        output_directory: str | Path = "reports",
        *,
        registry: ModuleRegistry | None = None,
        timeout: float = 10.0,
        dependency_approver=None,
    ) -> None:
        if not math.isfinite(timeout) or timeout <= 0 or timeout > 3600:
            raise ValueError(
                "Timeout must be finite, greater than zero, and at most 3600 seconds"
            )
        self.database = database
        self.output_directory = Path(output_directory)
        self.registry = registry or built_in_registry()
        self.timeout = timeout
        self.dependency_resolver = DependencyResolver(
            self.registry,
            approver=dependency_approver,
        )

    def run(
        self,
        target: str,
        selected_modules: Iterable[str],
        *,
        confirmed: bool = False,
        scope: ScopeManager | None = None,
    ) -> ScanResult:
        """Execute selected modules independently for a single authorized target."""
        selected = tuple(dict.fromkeys(selected_modules))
        if not selected or any(name not in MODULES for name in selected):
            raise ValueError("At least one known assessment module must be selected")
        selected = tuple(sorted(selected, key=MODULES.index))
        scope = scope or ScopeManager([target])
        identity = normalize_target(target)
        if identity.is_url:
            if any(name in selected for name in ("scan", "dns")):
                raise ScopeError("URL targets can only be used with web and TLS modules")
            canonical_target = scope.validate_url(identity.canonical)
        else:
            canonical_target = scope.validate_target(identity.canonical, resolve=False)
        assessment_target = _safe_target(canonical_target)
        started = _now()
        assessment = ScanResult(
            scan_type="assessment",
            targets=[assessment_target],
            start_time=started,
        )
        approved_modules, dependency_decisions = self.dependency_resolver.resolve(
            selected,
            assessment.observations,
        )
        assessment.metadata["selected_modules"] = list(selected)
        assessment.metadata["approved_dependency_modules"] = list(approved_modules)
        assessment.metadata["denied_dependencies"] = [
            {
                "requesting_module": decision.request.requesting_module,
                "required_module": decision.request.required_module,
                "reason": decision.request.reason,
                "approved": decision.approved,
            }
            for decision in dependency_decisions
            if not decision.approved
        ]
        if dependency_decisions:
            denied_names = sorted(
                {
                    decision.request.required_module
                    for decision in dependency_decisions
                    if not decision.approved
                }
            )
            for denied_name in denied_names:
                request = next(
                    decision.request
                    for decision in dependency_decisions
                    if decision.request.required_module == denied_name
                    and not decision.approved
                )
                assessment.module_results.append(
                    ModuleResult(
                        module=denied_name,
                        status="denied",
                        started_at=_now(),
                        ended_at=_now(),
                        error=f"Dependency denied: {request.reason}",
                    )
                )

        executor = ThreadPoolExecutor(
            max_workers=min(4, max(1, len(selected)))
        )
        independent_futures = {}
        for module in ("scan", "dns", "osint"):
            if module not in selected:
                continue
            if module == "dns" and identity.is_ip:
                continue
            try:
                entry = self.registry.get(MODULE_ENTRY_NAMES[module])
            except KeyError:
                continue
            if not entry.enabled:
                continue
            independent_futures[module] = executor.submit(
                self._run_module,
                module,
                entry.module,
                canonical_target,
                scope,
                None,
                assessment=assessment,
            )
        if approved_modules:
            selected = tuple(
                dict.fromkeys(
                    [*selected, *approved_modules]
                )
            )
            selected = tuple(sorted(selected, key=MODULES.index))

        for module in selected:
            module_started = _now()
            entry_name = MODULE_ENTRY_NAMES.get(module)
            if entry_name is None:
                assessment.module_results.append(
                    ModuleResult(
                        module=module,
                        status="unavailable",
                        started_at=module_started,
                        ended_at=_now(),
                        error=f"The {module} module is not implemented in this release.",
                    )
                )
                continue
            try:
                entry = self.registry.get(entry_name)
            except KeyError:
                assessment.module_results.append(
                    ModuleResult(
                        module=module,
                        status="unavailable",
                        started_at=module_started,
                        ended_at=_now(),
                        error=f"No implementation is registered for {module}.",
                    )
                )
                continue
            if not entry.enabled:
                assessment.module_results.append(
                    ModuleResult(
                        module=module,
                        status="skipped",
                        started_at=module_started,
                        ended_at=_now(),
                        error="Module is disabled in general preferences.",
                    )
                )
                continue

            if module == "dns" and identity.is_ip:
                assessment.module_results.append(
                    ModuleResult(
                        module=module,
                        status="not_applicable",
                        started_at=module_started,
                        ended_at=_now(),
                        error="Forward DNS record queries require a hostname; reverse DNS is not performed.",
                    )
                )
                continue

            endpoints: list[str] | None = None
            if module in {"web", "tls"}:
                endpoints, reason, endpoint_status = self._select_endpoints(
                    module,
                    identity.original.strip() if identity.is_url else canonical_target,
                    identity.is_url,
                    selected,
                    assessment,
                )
                if not endpoints:
                    assessment.module_results.append(
                        ModuleResult(
                            module=module,
                            status=endpoint_status,
                            started_at=module_started,
                            ended_at=_now(),
                            error=reason,
                        )
                    )
                    continue
            try:
                if module in independent_futures:
                    payload = independent_futures[module].result(
                        timeout=max(1.0, min(self.timeout, 3600.0))
                    )
                else:
                    payload = self._run_module(
                        module,
                        entry.module,
                        canonical_target,
                        scope,
                        endpoints,
                        assessment=assessment,
                    )
                normalized = self._normalize_payload(
                    module, payload, assessment_target, assessment.scan_id
                )
                _merge_results(assessment, normalized)
                error = _payload_error(payload)
                payload_status = getattr(payload, "status", "")
                if payload_status in {
                    "failed",
                    "partial",
                    "skipped",
                    "not_applicable",
                    "unavailable",
                    "no_data",
                }:
                    module_status = payload_status
                else:
                    module_status = "partial" if error else "completed"
                summary = _payload_summary(module, payload)
                summary["observation_count"] = len(normalized.observations)
                summary["duration_ms"] = _elapsed_ms(module_started, _now())
                assessment.module_results.append(
                    ModuleResult(
                        module=module,
                        status=module_status,
                        started_at=module_started,
                        ended_at=_now(),
                        error=error,
                        summary=summary,
                    )
                )
            except NmapUnavailableError as exc:
                assessment.module_results.extend(
                    [
                        ModuleResult(
                            module=module,
                            status="unavailable",
                            started_at=module_started,
                            ended_at=_now(),
                            error=str(exc),
                        ),
                        ModuleResult(
                            module="nmap.execution",
                            status="unavailable",
                            started_at=module_started,
                            ended_at=_now(),
                            error=str(exc),
                        ),
                        ModuleResult(
                            module="nmap.xml.parse",
                            status="skipped",
                            started_at=module_started,
                            ended_at=_now(),
                            error="Nmap did not run, so no XML was available to parse.",
                        ),
                    ]
                )
            except NmapError as exc:
                assessment.module_results.append(
                    ModuleResult(
                        module=module,
                        status="failed",
                        started_at=module_started,
                        ended_at=_now(),
                        error=str(exc),
                    )
                )
                if exc.stage == "parsing":
                    execution_status, parse_status = "completed", "failed"
                else:
                    execution_status, parse_status = "failed", "skipped"
                assessment.module_results.extend(
                    [
                        ModuleResult(
                            module="nmap.execution",
                            status=execution_status,
                            started_at=module_started,
                            ended_at=_now(),
                            error=str(exc) if execution_status == "failed" else "",
                        ),
                        ModuleResult(
                            module="nmap.xml.parse",
                            status=parse_status,
                            started_at=module_started,
                            ended_at=_now(),
                            error=str(exc) if parse_status == "failed" else
                            "No valid Nmap XML was available to parse.",
                        ),
                    ]
                )
            except ModuleUnavailableError as exc:
                assessment.module_results.append(
                    ModuleResult(
                        module=module,
                        status="unavailable",
                        started_at=module_started,
                        ended_at=_now(),
                        error=str(exc),
                    )
                )
            except Exception as exc:  # noqa: BLE001
                logger.error("Assessment module %s failed: %s", module, exc)
                assessment.module_results.append(
                    ModuleResult(
                        module=module,
                        status="failed",
                        started_at=module_started,
                        ended_at=_now(),
                        error=str(exc) or exc.__class__.__name__,
                    )
                )

        executor.shutdown(wait=True)
        for module_result in assessment.module_results:
            module_result.summary.setdefault(
                "duration_ms",
                _elapsed_ms(module_result.started_at, module_result.ended_at),
            )
            module_result.summary.setdefault(
                "observation_count",
                sum(
                    observation.source == module_result.module
                    for observation in assessment.observations
                ),
            )
        return self._finalize_assessment(assessment, selected)

    def _finalize_assessment(
        self,
        assessment: ScanResult,
        selected: tuple[str, ...],
    ) -> ScanResult:
        selected_results = [
            item for item in assessment.module_results if item.module in selected
        ]
        assessment.status = assessment_status(
            selected_results,
            selected,
            denied_dependencies=assessment.metadata["denied_dependencies"],
        )
        scan_result = next(
            (item for item in assessment.module_results if item.module == "scan"), None
        )
        assessment.end_time = _now()
        assessment.metadata["duration_ms"] = _elapsed_ms(
            assessment.start_time, assessment.end_time
        )
        self._stamp_assets(assessment)
        assessment.relationships.extend(CorrelationEngine().correlate(assessment))
        if scan_result and scan_result.status in {"completed", "partial"}:
            self._add_network_history(assessment)
        report_status = self._generate_reports(assessment)
        assessment.module_results.append(report_status)
        if report_status.status != "completed" and assessment.status == "completed":
            assessment.status = "partial"
        self._refresh_report_status(assessment, report_status)
        self.database.save_scan(
            assessment,
            report_paths=[item.path for item in assessment.report_metadata],
        )
        return assessment

    def _refresh_report_status(
        self,
        assessment: ScanResult,
        report_status: ModuleResult,
    ) -> None:
        assessment.end_time = _now()
        assessment.metadata["duration_ms"] = _elapsed_ms(
            assessment.start_time, assessment.end_time
        )
        report_status.ended_at = assessment.end_time
        report_status.summary["duration_ms"] = _elapsed_ms(
            report_status.started_at, report_status.ended_at
        )
        refresh_errors = self._refresh_reports(assessment)
        if refresh_errors:
            report_status.error = "; ".join(
                filter(None, [report_status.error, *refresh_errors])
            )
            report_status.status = (
                "partial" if assessment.report_metadata else "failed"
            )
            if assessment.status == "completed":
                assessment.status = "partial"
        assessment.end_time = _now()
        assessment.metadata["duration_ms"] = _elapsed_ms(
            assessment.start_time, assessment.end_time
        )
        report_status.ended_at = assessment.end_time
        report_status.summary["duration_ms"] = _elapsed_ms(
            report_status.started_at, report_status.ended_at
        )
        final_refresh_errors = self._refresh_reports(assessment)
        if final_refresh_errors:
            report_status.error = "; ".join(
                filter(None, [report_status.error, *final_refresh_errors])
            )
            report_status.status = (
                "partial" if assessment.report_metadata else "failed"
            )
            if assessment.status == "completed":
                assessment.status = "partial"

    def _select_endpoints(
        self, name, target, is_url, selected, assessment
    ) -> tuple[list[str], str, str]:
        if is_url:
            if name == "tls" and not target.lower().startswith("https://"):
                return [], "TLS requires an explicitly supplied HTTPS URL.", "not_applicable"
            return [target], "", ""
        if "scan" in selected:
            scan_result = next(
                (item for item in assessment.module_results if item.module == "scan"),
                None,
            )
            if scan_result is None or scan_result.status not in {"completed", "partial"}:
                return (
                    [],
                    "Network discovery did not complete; validated endpoint evidence is unavailable.",
                    "skipped",
                )
            endpoints = _discovered_endpoints(target, name, assessment)
            if not endpoints:
                return (
                    [],
                    f"No open, identified {name.upper()} services were observed in validated network evidence.",
                    "not_applicable",
                )
            return endpoints, "", ""
        host = f"[{target}]" if ":" in target and not target.startswith("[") else target
        if name == "tls":
            return [f"https://{host}/"], "", ""
        return [f"http://{host}/", f"https://{host}/"], "", ""

    def _run_module(
        self,
        name,
        module,
        target,
        scope,
        endpoints=None,
        *,
        assessment=None,
    ):
        if name == "scan":
            resolved = scope.resolve_target(target)
            scope.validate_resolved(resolved)
            return module.run(
                [resolved],
                scope,
                confirmed=True,
                timeout=max(1.0, min(self.timeout, 3600.0)),
            )
        if name == "dns":
            if _is_ip(target):
                raise ScopeError("DNS record queries are not applicable to IP targets")
            return module.run(
                target,
                scope,
                confirmed=True,
                timeout=max(1.0, min(self.timeout, 60.0)),
            )
        if name in {"web", "tls"}:
            outcomes = []
            requested_endpoints = list(endpoints or ())
            for endpoint in requested_endpoints[:MAX_ENDPOINTS_PER_MODULE]:
                try:
                    scope.validate_url(endpoint)
                    result = module.run(
                        endpoint,
                        scope,
                        confirmed=True,
                        timeout=max(1.0, min(self.timeout, 60.0 if name == "web" else 30.0)),
                    )
                    outcomes.append(EndpointOutcome(endpoint, payload=result))
                except Exception as exc:  # noqa: BLE001
                    outcomes.append(
                        EndpointOutcome(
                            endpoint,
                            error=str(exc) or exc.__class__.__name__,
                        )
                    )
            outcomes.extend(
                EndpointOutcome(
                    endpoint,
                    error=f"Endpoint limit reached ({MAX_ENDPOINTS_PER_MODULE}); not inspected.",
                )
                for endpoint in requested_endpoints[MAX_ENDPOINTS_PER_MODULE:]
            )
            return EndpointBatch(name, outcomes)
        if name == "osint":
            return module.run(
                target,
                scope,
                confirmed=True,
                timeout=max(1.0, min(self.timeout, 60.0)),
            )
        if name == "vuln":
            technologies = [
                item.value
                for item in (assessment.observations if assessment else [])
                if item.kind == "web.technology_hint"
            ]
            return module.run(
                target,
                technologies=technologies,
                timeout=max(1.0, min(self.timeout, 60.0)),
            )
        if name == "map":
            return module.run(assessment or ScanResult(targets=[target]))
        raise ValueError(f"Unknown module: {name}")

    def _normalize_payload(self, name, payload, target, assessment_id):
        return PayloadNormalizer(self._normalize_payload_legacy).normalize(
            name, payload, target, assessment_id
        )

    def _normalize_payload_legacy(self, name, payload, target, assessment_id):
        if isinstance(payload, EndpointBatch):
            result = ScanResult(scan_type=name, targets=[target])
            endpoint_results = []
            http_results = []
            tls_results = []
            errors = []
            for outcome in payload.outcomes:
                endpoint_results.append(
                    {
                        "endpoint": _safe_target(outcome.endpoint),
                        "status": "failed"
                        if outcome.error or _payload_error(outcome.payload)
                        else "completed",
                        "error": outcome.error or _payload_error(outcome.payload),
                    }
                )
                if outcome.error:
                    errors.append(
                        {
                            "component": name,
                            "target": _safe_target(outcome.endpoint),
                            "error": outcome.error,
                        }
                    )
                elif _payload_error(outcome.payload):
                    errors.append(
                        {
                            "component": name,
                            "target": _safe_target(outcome.endpoint),
                            "error": _payload_error(outcome.payload),
                        }
                    )
                if outcome.error:
                    continue
                normalized = self._normalize_payload_legacy(
                    name, outcome.payload, target, assessment_id
                )
                _merge_results(result, normalized)
                if name == "web":
                    http_results.append(normalized.metadata.get("http", {}))
                else:
                    tls_results.append(normalized.metadata.get("tls", {}))
            result.metadata[f"{name}_endpoint_results"] = endpoint_results
            if errors:
                result.metadata["operational_errors"] = errors
            if name == "web":
                result.metadata["http_inspections"] = http_results
            else:
                result.metadata["tls_inspections"] = tls_results
            return result
        if isinstance(payload, ScanResult):
            if name == "scan":
                for host in payload.hosts:
                    if host.address == "unknown":
                        continue
                    payload.assets.append(
                        Asset(
                            id=host.address,
                            address=host.address,
                            hostname=host.hostnames[0] if host.hostnames else "",
                            asset_type="host",
                            metadata={"state": host.state},
                        )
                    )
                _add_network_observations(payload)
            return payload
        if isinstance(payload, HttpInspectionResult):
            result = ScanResult(scan_type="web", targets=[target])
            result.metadata["http"] = {
                "url": payload.url,
                "final_url": payload.final_url,
                "status_code": payload.status_code,
                "headers": payload.headers,
                "response_time_ms": payload.response_time_ms,
                "content_type": payload.content_type,
                "content_length": payload.content_length,
                "https_inspected": payload.https_inspected,
                "server": payload.server,
                "technologies": payload.technologies,
                "cookies": payload.cookies,
                "redirect_chain": payload.redirect_chain,
                "page_metadata": payload.page_metadata,
                "public_metadata": payload.public_metadata,
                "error": payload.error,
            }
            hostname = urlsplit(payload.url).hostname or target
            parsed_url = urlsplit(payload.url)
            endpoint_port = parsed_url.port or (
                443 if parsed_url.scheme.lower() == "https" else 80
            )
            asset_id = f"web:{hostname}:{endpoint_port}"
            result.assets.append(
                Asset(
                    id=asset_id,
                    address=hostname,
                    hostname=hostname,
                    asset_type="web",
                    metadata={"url": payload.url},
                )
            )
            attach_http_evidence(
                result, payload, source=name, asset_id=asset_id
            )
            result.findings.extend(payload.findings)
            endpoint = payload.final_url or payload.url
            for technology in payload.technologies:
                details = {
                    **technology,
                    "endpoint": technology.get("endpoint") or endpoint,
                    "detection_source": technology.get("detection_source")
                    or technology.get("evidence"),
                }
                self._add_observation(
                    result,
                    assessment_id,
                    name,
                    asset_id,
                    "web.technology_hint",
                    details,
                )
            for cookie in payload.cookies:
                details = {**cookie, "endpoint": endpoint}
                self._add_observation(
                    result,
                    assessment_id,
                    name,
                    asset_id,
                    "web.cookie_attributes",
                    details,
                )
            return result
        if name == "dns" and isinstance(payload, list):
            payload = DNSInspectionResult(
                hostname=target,
                records=[DNSRecord("A", str(address)) for address in payload],
            )
        if name == "dns" and isinstance(payload, DNSInspectionResult):
            result = ScanResult(scan_type="dns", targets=[target])
            hostname = payload.hostname
            addresses = [
                item.value for item in payload.records
                if item.record_type in {"A", "AAAA"}
            ]
            result.metadata["dns"] = {
                "hostname": hostname,
                "addresses": addresses,
                "records": [
                    {"type": item.record_type, "value": item.value, "ttl": item.ttl}
                    for item in payload.records
                ],
                "query_status": payload.query_status,
                "errors": payload.errors,
            }
            result.assets.append(
                Asset(
                    id=f"domain:{hostname}",
                    address=hostname,
                    hostname=hostname,
                    asset_type="domain",
                )
            )
            domain_asset_id = f"domain:{hostname}"
            for record in payload.records:
                evidence_id, observation_id = self._add_observation(
                    result,
                    assessment_id,
                    name,
                    domain_asset_id,
                    f"dns.record.{record.record_type.lower()}",
                    {"record_type": record.record_type, "value": record.value, "ttl": record.ttl},
                )
                if record.record_type in {"A", "AAAA"}:
                    address = record.value.split()[0]
                    asset_id = f"ip:{address}"
                    result.assets.append(
                        Asset(
                            id=asset_id,
                            address=address,
                            hostname=hostname,
                            asset_type="ip",
                        )
                    )
                    relation_id = hashlib.sha256(
                        f"{domain_asset_id}|{asset_id}|resolves_to".encode()
                    ).hexdigest()[:20]
                    result.relationships.append(
                        Relationship(
                            id=f"relationship-{relation_id}",
                            source_asset_id=domain_asset_id,
                            target_asset_id=asset_id,
                            relationship_type="resolves_to",
                            evidence_ids=[evidence_id],
                            metadata={"observation_id": observation_id},
                        )
                    )
            for record_type, status in payload.query_status.items():
                self._add_observation(
                    result,
                    assessment_id,
                    name,
                    domain_asset_id,
                    "dns.query_status",
                    {"record_type": record_type, "status": status},
                )
            return result
        if name == "tls" and isinstance(payload, TLSInspectionResult):
            result = ScanResult(scan_type="tls", targets=[target])
            result.metadata["tls"] = asdict(payload)
            hostname = payload.host
            asset_id = f"tls:{hostname}:{payload.port}"
            result.assets.append(
                Asset(
                    id=asset_id,
                    address=payload.endpoint_address or hostname,
                    hostname=hostname,
                    asset_type="tls",
                    metadata={"port": payload.port},
                )
            )
            certificate = asdict(payload)
            evidence_id, _ = self._add_observation(
                result,
                assessment_id,
                name,
                asset_id,
                "tls.certificate",
                certificate,
            )
            if payload.expired:
                result.findings.append(
                    Finding(
                        id=_finding_id(hostname, "expired"),
                        title="TLS certificate is expired",
                        description="The verified certificate validity period has ended.",
                        severity=Severity.MEDIUM,
                        category="tls",
                        affected_asset=hostname,
                        evidence=f"Certificate notAfter: {payload.not_after}",
                        recommendation="Renew the certificate and verify automated renewal.",
                        confidence="observed",
                        evidence_ids=[evidence_id],
                    )
                )
            if payload.hostname_matches is False:
                result.findings.append(
                    Finding(
                        id=_finding_id(hostname, "hostname"),
                        title="TLS certificate hostname verification failed",
                        description="The presented certificate did not verify for the requested hostname.",
                        severity=Severity.MEDIUM,
                        category="tls",
                        affected_asset=hostname,
                        evidence=payload.error,
                        recommendation="Install a certificate with a subject alternative name matching the requested hostname.",
                        confidence="observed",
                        evidence_ids=[evidence_id],
                    )
                )
            return result
        if name == "osint" and isinstance(payload, OSINTInspectionResult):
            result = ScanResult(scan_type="osint", targets=[target])
            result.metadata["osint"] = {
                "target": payload.target,
                "status": payload.status,
                "providers": [
                    {
                        "provider": provider.provider,
                        "status": provider.status,
                        "errors": provider.errors,
                        "observation_count": len(provider.observations),
                    }
                    for provider in payload.providers
                ],
            }
            asset_id = f"target:{payload.target}"
            result.assets.append(
                Asset(
                    id=asset_id,
                    address=payload.target,
                    hostname=payload.target,
                    asset_type="domain" if "." in payload.target and ":" not in payload.target else "ip",
                )
            )
            for provider in payload.providers:
                for observation in provider.observations:
                    self._add_observation(
                        result,
                        assessment_id,
                        name,
                        asset_id,
                        str(observation.get("kind", "osint.observation")),
                        dict(observation.get("value", {})),
                    )
            return result
        if name == "vuln" and isinstance(payload, VULNInspectionResult):
            result = ScanResult(scan_type="vuln", targets=[target])
            result.metadata["vuln"] = {
                "provider_status": payload.provider_status,
                "status": payload.status,
                "error": payload.error,
                "match_count": len(payload.matches),
            }
            asset_id = f"target:{target}"
            result.assets.append(
                Asset(
                    id=asset_id,
                    address=target,
                    hostname=target,
                    asset_type="domain" if "." in target and ":" not in target else "ip",
                )
            )
            for match in payload.matches:
                evidence_id, _ = self._add_observation(
                    result,
                    assessment_id,
                    name,
                    asset_id,
                    "vuln.cve_match",
                    {
                        "cve": match.cve,
                        "technology": match.technology,
                        "detected_version": match.detected_version,
                        "severity": match.severity,
                        "confidence": match.confidence,
                        "verification_status": match.verification_status,
                        "source": match.source,
                        "cpe": match.cpe,
                        "known_exploited": match.known_exploited,
                        "kev_date": match.kev_date,
                        "epss_score": match.epss_score,
                        "epss_percentile": match.epss_percentile,
                    },
                )
                result.findings.append(
                    Finding(
                        id=f"finding-{hashlib.sha256((match.cve + target).encode()).hexdigest()[:20]}",
                        title=f"{match.cve} potential version match",
                        description=(
                            f"Public intelligence correlates {match.technology} "
                            f"{match.detected_version} with {match.cve}. "
                            "This is not confirmed target vulnerability."
                        ),
                        severity=(
                            Severity(match.severity)
                            if match.severity in {"low", "medium", "high", "critical"}
                            else Severity.INFORMATIONAL
                        ),
                        category="vulnerability_intelligence",
                        affected_asset=asset_id,
                        evidence=f"{match.technology} {match.detected_version}; {match.source}",
                        recommendation="Verify the installed version and whether the affected configuration is present before remediation.",
                        confidence=match.confidence,
                        references=[match.source, *match.references],
                        evidence_ids=[evidence_id],
                    )
                )
            return result
        if name == "map" and isinstance(payload, MAPInspectionResult):
            result = ScanResult(scan_type="map", targets=[target])
            result.metadata["asset_graph"] = {
                "nodes": payload.graph.nodes,
                "relationships": payload.graph.relationships,
            }
            result.status = payload.status
            return result
        raise TypeError(f"Module {name} returned unsupported data: {type(payload).__name__}")

    @staticmethod
    def _add_observation(result, assessment_id, module, asset_id, kind, value):
        serialized = json.dumps(value, sort_keys=True, default=str)
        observed_at = _now()
        digest = hashlib.sha256(
            f"{module}|{kind}|{asset_id}|{serialized}|{observed_at}".encode()
        ).hexdigest()[:20]
        evidence_id = f"evidence-{digest}"
        observation_id = f"observation-{digest}"
        result.evidence.append(
            Evidence(
                id=evidence_id,
                source=module,
                value=serialized,
                collected_at=observed_at,
            )
        )
        result.observations.append(
            Observation(
                id=observation_id,
                asset_id=asset_id,
                kind=kind,
                value=value,
                source=module,
                evidence_ids=[evidence_id],
                observed_at=observed_at,
            )
        )
        return evidence_id, observation_id

    def _add_network_history(self, assessment: ScanResult) -> None:
        previous = self._previous_network_assessment(assessment)
        scan_result = next(
            (item for item in assessment.module_results if item.module == "scan"), None
        )
        if previous is None:
            reason = "No prior completed network assessment with the same normalized scope."
            assessment.metadata["network_comparison"] = {
                "available": False,
                "reason": reason,
            }
            if scan_result is not None:
                scan_result.summary["historical_comparison"] = {
                    "available": False,
                    "reason": reason,
                }
            return
        current_network = ScanResult(
            hosts=assessment.hosts,
            assets=[item for item in assessment.assets if item.asset_type == "host"],
            findings=[],
        )
        previous_network = ScanResult(
            hosts=previous.hosts,
            assets=[item for item in previous.assets if item.asset_type == "host"],
            findings=[],
        )
        comparison = compare_scans(previous_network, current_network)
        assessment.metadata["network_comparison"] = comparison
        if scan_result is not None:
            scan_result.summary["historical_comparison"] = {
                "available": True,
                "first_observed_assets": _collection_length(
                    comparison["first_observed_assets"]
                ),
                "previously_observed_assets": _collection_length(
                    comparison["previously_observed_assets"]
                ),
                "new_hosts": _collection_length(comparison["new_assets"]),
                "new_services": _collection_length(comparison["new_open_services"]),
                "changed_services": _collection_length(
                    comparison["changed_service_metadata"]
                ),
                "hosts_no_longer_observed": _collection_length(
                    comparison["no_longer_observed_assets"]
                ),
            }

    def _previous_network_assessment(
        self, assessment: ScanResult
    ) -> ScanResult | None:
        current_scope = _normalized_scope(assessment.targets)
        if not current_scope:
            return None
        for item in self.database.list_scans():
            if item["scan_id"] == assessment.scan_id:
                continue
            if _normalized_scope(item["targets"]) != current_scope:
                continue
            previous = self.database.get_scan(item["scan_id"])
            if _is_network_assessment(previous):
                return previous
        return None

    def _generate_reports(self, assessment):
        started = _now()
        paths = []
        failures = []
        reports = (
            ("markdown", "md", lambda: generate_report(assessment)),
            ("json", "json", lambda: generate_json_report(assessment)),
        )
        for report_format, extension, renderer in reports:
            try:
                path = write_report(
                    renderer(),
                    self.output_directory,
                    f"reconforge-{assessment.scan_id}.{extension}",
                )
                assessment.report_metadata.append(
                    ReportMetadata(report_format, str(path))
                )
                paths.append(str(path))
            except (OSError, ValueError) as exc:
                logger.error("Unable to generate %s report: %s", report_format, exc)
                failures.append(f"{report_format}: {exc}")
        return ModuleResult(
            module="reporting",
            status="failed" if failures and not paths else "partial" if failures else "completed",
            started_at=started,
            ended_at=_now(),
            error="; ".join(failures),
            summary={
                "generated": paths,
                "duration_ms": _elapsed_ms(started, _now()),
                "observation_count": 0,
            },
        )

    def _refresh_reports(self, assessment: ScanResult) -> list[str]:
        renderers = {
            "markdown": lambda: generate_report(assessment),
            "json": lambda: generate_json_report(assessment),
        }
        errors = []
        for report in assessment.report_metadata:
            try:
                renderer = renderers[report.format]
                write_report(
                    renderer(),
                    self.output_directory,
                    Path(report.path).name,
                    overwrite=True,
                )
            except (OSError, ValueError, KeyError) as exc:
                message = f"{report.format}: final report update failed: {exc}"
                logger.error(message)
                errors.append(message)
        return errors

    def _stamp_assets(self, assessment: ScanResult) -> None:
        scope = _normalized_scope(assessment.targets)
        previous_by_id: dict[tuple[str, str], str] = {}
        for item in self.database.list_scans():
            if item["scan_id"] == assessment.scan_id:
                continue
            if _normalized_scope(item["targets"]) != scope:
                continue
            previous = self.database.get_scan(item["scan_id"])
            if not _is_network_assessment(previous):
                continue
            for asset in previous.assets:
                previous_by_id.setdefault(
                    (asset.asset_type, asset.id),
                    asset.first_seen or previous.start_time,
                )
        assets_by_id = {asset.id: asset for asset in assessment.assets}
        assessment.assets[:] = list(assets_by_id.values())
        for asset in assessment.assets:
            asset.first_seen = (
                asset.first_seen
                or previous_by_id.get((asset.asset_type, asset.id))
                or assessment.start_time
            )
            asset.last_seen = assessment.end_time


def _is_network_assessment(result: ScanResult) -> bool:
    if result.status not in {"completed", "partial"}:
        return False
    if result.scan_type in {"nmap", "nmap-import"}:
        return bool(result.hosts)
    return any(
        module.module == "scan" and module.status in {"completed", "partial"}
        for module in result.module_results
    )


def _collection_length(value: object) -> int:
    return len(value) if isinstance(value, (list, tuple, set, dict)) else 0


def _merge_results(target: ScanResult, source: ScanResult) -> None:
    evidence_by_id = {item.id: item for item in target.evidence}
    for item in source.evidence:
        existing = evidence_by_id.get(item.id)
        if existing is not None and existing != item:
            raise ValueError(f"Evidence ID collision for immutable record {item.id}")
    target.scanner = source.scanner or target.scanner
    target.args = source.args or target.args
    target.input_path = source.input_path or target.input_path
    target.hosts.extend(source.hosts)
    target.assets.extend(source.assets)
    target.observations.extend(source.observations)
    target.evidence.extend(source.evidence)
    target.relationships.extend(source.relationships)
    target.findings.extend(source.findings)
    target.module_results.extend(source.module_results)
    target.metadata.update(source.metadata)
    collections: tuple[MutableSequence[Any], ...] = (
        target.assets,
        target.observations,
        target.evidence,
        target.relationships,
        target.findings,
        target.module_results,
    )
    for collection in collections:
        seen: set[object] = set()
        unique: list[Any] = []
        for item in collection:
            identity = getattr(item, "id", getattr(item, "module", None))
            if identity not in seen:
                seen.add(identity)
                unique.append(item)
        collection[:] = unique


def _payload_error(payload) -> str:
    if isinstance(payload, EndpointBatch):
        return payload.error
    error = getattr(payload, "error", "") or ""
    if isinstance(payload, HttpInspectionResult):
        public_errors = [
            f"{name}: {item['error']}"
            for name, item in payload.public_metadata.items()
            if item.get("error")
        ]
        if public_errors:
            error = "; ".join(filter(None, [error, *public_errors]))
    if isinstance(payload, ScanResult):
        errors = payload.metadata.get("operational_errors", [])
        error = "; ".join(
            [error, *(
                item.get("error", "")
                for item in errors
                if item.get("error")
            )]
        ).strip("; ")
        if payload.status == "failed" and not error:
            return "The module produced no valid scan result."
    return error


def _payload_summary(module, payload):
    if isinstance(payload, EndpointBatch):
        return {
            "endpoints": len(payload.outcomes),
            "successful_endpoints": sum(
                item.payload is not None
                and not item.error
                and not _payload_error(item.payload)
                for item in payload.outcomes
            ),
            "failed_endpoints": sum(
                bool(item.error) or bool(_payload_error(item.payload))
                for item in payload.outcomes
            ),
        }
    if isinstance(payload, ScanResult):
        return {
            "hosts": len(payload.hosts),
            "assets": len({item.id for item in payload.assets}),
            "findings": len(payload.findings),
            "observations": len(payload.observations),
        }
    if isinstance(payload, DNSInspectionResult):
        return {
            "records": len(payload.records),
            "record_types": sorted({item.record_type for item in payload.records}),
            "query_status": payload.query_status,
        }
    if isinstance(payload, list):
        return {"addresses": len(payload)}
    if isinstance(payload, HttpInspectionResult):
        return {
            "status_code": payload.status_code,
            "redirected": payload.redirected,
            "technologies": len(payload.technologies),
        }
    if isinstance(payload, TLSInspectionResult):
        return {"certificate_verified": payload.certificate_verified}
    return {"module": module}


def _safe_target(target: str) -> str:
    parsed = urlsplit(target)
    if not parsed.scheme:
        return target
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


def _discovered_endpoints(target: str, module: str, assessment: ScanResult) -> list[str]:
    authorized_hosts = {target}
    authorized_hosts.update(assessment.targets)
    authorized_hosts.update(
        assessment.metadata.get("resolved_targets", {}).get(target, [])
    )
    evidence_by_id = {item.id: item for item in assessment.evidence}
    observed_ports = {
        (
            item.asset_id,
            item.value.get("protocol"),
            item.value.get("number"),
            item.value.get("service", ""),
        )
        for item in assessment.observations
        if item.kind == "network.port"
        and item.evidence_ids
        and all(identifier in evidence_by_id for identifier in item.evidence_ids)
    }
    endpoints = []
    for host in assessment.hosts:
        if host.address not in authorized_hosts:
            continue
        for port in host.ports:
            if (
                port.state.lower() != "open"
                or port.number is None
                or port.protocol.lower() != "tcp"
            ):
                continue
            service = port.service.lower().replace("_", "-")
            scheme = ""
            is_https = "https" in service or "ssl/http" in service
            if is_https or (
                module == "tls" and ("ssl" in service or "tls" in service)
            ):
                scheme = "https"
            elif "http" in service:
                scheme = "http"
            if not scheme or (module == "tls" and scheme != "https"):
                continue
            if (
                host.address,
                port.protocol,
                port.number,
                port.service,
            ) not in observed_ports:
                continue
            hostname = target if not _is_ip(target) else host.address
            bracketed = (
                f"[{hostname}]"
                if ":" in hostname and not hostname.startswith("[")
                else hostname
            )
            endpoints.append(f"{scheme}://{bracketed}:{port.number}/")
    return list(dict.fromkeys(endpoints))


def _is_ip(value: str) -> bool:
    from ipaddress import ip_address

    try:
        ip_address(value)
    except ValueError:
        return False
    return True


def _normalized_scope(targets: Iterable[str]) -> tuple[str, ...]:
    normalized = []
    for target in targets:
        try:
            identity = str(ip_network(target, strict=True))
        except ValueError:
            try:
                identity = normalize_target(target).canonical
            except ScopeError:
                identity = target.strip().casefold().rstrip(".")
        normalized.append(identity)
    return tuple(sorted(set(normalized)))


def _add_network_observations(result: ScanResult) -> None:
    """Create evidence-backed host-to-service relationships for open ports."""
    assets = {asset.id for asset in result.assets}
    for host in result.hosts:
        if host.address == "unknown":
            continue
        for port in host.ports:
            if port.state.lower() != "open" or port.number is None:
                continue
            service_id = f"service:{host.address}/{port.protocol}/{port.number}"
            if service_id not in assets:
                result.assets.append(
                    Asset(
                        id=service_id,
                        address=host.address,
                        hostname=host.hostnames[0] if host.hostnames else "",
                        asset_type="service",
                        metadata={
                            "port": port.number,
                            "protocol": port.protocol,
                            "service": port.service,
                            "product": port.product,
                            "version": port.version,
                            "confidence": port.confidence,
                        },
                    )
                )
                assets.add(service_id)
            observation = next(
                (
                    item
                    for item in result.observations
                    if item.asset_id == host.address
                    and item.kind == "network.port"
                    and item.value.get("number") == port.number
                    and item.value.get("protocol") == port.protocol
                ),
                None,
            )
            if observation is None or not observation.evidence_ids:
                continue
            relation_id = hashlib.sha256(
                f"{host.address}|{service_id}|exposes".encode()
            ).hexdigest()[:20]
            result.relationships.append(
                Relationship(
                    id=f"relationship-{relation_id}",
                    source_asset_id=host.address,
                    target_asset_id=service_id,
                    relationship_type="exposes",
                    evidence_ids=list(observation.evidence_ids),
                )
            )


def _finding_id(target: str, check: str) -> str:
    digest = hashlib.sha256(f"{target}|{check}".encode()).hexdigest()[:16]
    return f"tls-{digest}"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _elapsed_ms(start: str, end: str) -> float:
    try:
        started = datetime.fromisoformat(start)
        finished = datetime.fromisoformat(end)
    except ValueError:
        return 0.0
    return round(max(0.0, (finished - started).total_seconds() * 1000), 2)

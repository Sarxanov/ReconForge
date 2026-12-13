"""Run independent, explicitly selected assessment modules."""

from __future__ import annotations

import hashlib
import json
import logging
import math
from collections.abc import Callable, Iterable, Mapping, MutableSequence, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from ipaddress import ip_network
from pathlib import Path
from threading import Lock
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ..http_inspector import HttpInspectionResult
from ..integrations.nmap import NmapError, NmapUnavailableError
from ..modules.analysis.comparison import compare_scans
from ..modules.map.module import MAPInspectionResult
from ..modules.osint.module import OSINTInspectionResult
from ..modules.security.checks import attach_http_evidence
from ..modules.vuln.module import VULNInspectionResult
from ..modules.vuln.tools import (
    VulnToolResult,
    extract_product_versions,
    extract_recorded_ports,
    run_vuln_tools,
)
from ..modules.web.dns import DNSInspectionResult, DNSRecord
from ..modules.web.tls import TLSInspectionResult
from ..modules.web.tools import WebToolResult, run_web_tools, split_httpx_technology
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
from .registry import ModuleEntry, ModuleRegistry, built_in_registry
from .scope import ScopeManager, normalize_target

logger = logging.getLogger(__name__)

MAX_ENDPOINTS_PER_MODULE = 20
_BUILTIN_REGISTRY = built_in_registry()
MODULES = _BUILTIN_REGISTRY.aliases()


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


@dataclass
class WebModuleBatch:
    """Combined payload from in-process HTTP inspection and external web tools."""

    endpoint_batch: EndpointBatch | None = None
    tool_results: list[WebToolResult] = field(default_factory=list)
    source_assessment_id: str = ""

    @property
    def error(self) -> str:
        errors: list[str] = []
        if self.endpoint_batch and self.endpoint_batch.error:
            errors.append(self.endpoint_batch.error)
        for item in self.tool_results:
            if item.errors and item.status in {"failed", "partial", "skipped"}:
                errors.append(f"{item.tool}: {'; '.join(item.errors)}")
        return "; ".join(errors)

    @property
    def status(self) -> str:
        statuses: list[str] = []
        if self.endpoint_batch is not None:
            statuses.append(self.endpoint_batch.status)
        statuses.extend(item.status for item in self.tool_results)
        if not statuses:
            return "no_data"
        if all(status == "completed" for status in statuses):
            return "completed"
        if all(status == "failed" for status in statuses):
            return "failed"
        if all(status == "skipped" for status in statuses):
            return "skipped"
        if all(status == "no_data" for status in statuses):
            return "no_data"
        if any(status == "partial" for status in statuses):
            return "partial"
        if any(status in {"failed", "skipped"} for status in statuses):
            return "partial"
        return "completed"


@dataclass
class VulnModuleBatch:
    """Combined payload from CPE intelligence and -vuln external tool adapters."""

    cpe_result: VULNInspectionResult | None = None
    tool_results: list[VulnToolResult] = field(default_factory=list)
    source_assessment_id: str = ""

    @property
    def error(self) -> str:
        errors: list[str] = []
        if self.cpe_result and self.cpe_result.error and self.cpe_result.status in {
            "failed",
            "partial",
            "skipped",
        }:
            errors.append(self.cpe_result.error)
        for item in self.tool_results:
            if item.errors and item.status in {"failed", "partial", "skipped"}:
                errors.append(f"{item.tool}: {'; '.join(item.errors)}")
        return "; ".join(errors)

    @property
    def status(self) -> str:
        statuses: list[str] = []
        if self.cpe_result is not None:
            statuses.append(self.cpe_result.status)
        statuses.extend(item.status for item in self.tool_results)
        if not statuses:
            return "no_data"
        if all(status == "completed" for status in statuses):
            return "completed"
        if all(status == "failed" for status in statuses):
            return "failed"
        if all(status == "skipped" for status in statuses):
            return "skipped"
        if all(status == "not_applicable" for status in statuses):
            return "not_applicable"
        if all(status == "no_data" for status in statuses):
            return "no_data"
        if any(status == "partial" for status in statuses):
            return "partial"
        if any(status in {"failed", "skipped"} for status in statuses):
            return "partial"
        return "completed"


@dataclass
class ModuleTask:
    started_at: str
    entry: ModuleEntry | None = None
    endpoints: list[str] | None = None
    future: Future[object] | None = None
    immediate_result: ModuleResult | None = None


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
        progress_callback: Callable[[str, str, dict[str, Any]], None] | None = None,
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
        self.progress_callback = progress_callback
        self._progress_lock = Lock()

    def run(
        self,
        target: str,
        selected_modules: Iterable[str],
        *,
        confirmed: bool = False,
        scope: ScopeManager | None = None,
        authorized: bool = False,
        dry_run: bool = False,
        web_steps: Iterable[str] | None = None,
        vuln_steps: Iterable[str] | None = None,
        explicit_endpoints: Iterable[str] | None = None,
        source_assessment_id: str = "",
        source_scan: ScanResult | None = None,
        recorded_ports: Mapping[str, Sequence[tuple[str, int]]] | None = None,
        product_versions: Sequence[Mapping[str, Any]] | None = None,
        config_path: str | Path | None = None,
        progress_callback: Callable[[str, str, dict[str, Any]], None] | None = None,
    ) -> ScanResult:
        """Execute selected modules independently for a single authorized target."""
        requested = tuple(dict.fromkeys(selected_modules))
        if not requested:
            raise ValueError("At least one known assessment module must be selected")
        selected: list[str] = []
        unavailable_selected: list[str] = []
        for name in requested:
            try:
                selected.append(
                    self.registry.alias_for(self.registry.canonical_name(name))
                )
            except KeyError:
                try:
                    unavailable_selected.append(
                        _BUILTIN_REGISTRY.alias_for(
                            _BUILTIN_REGISTRY.canonical_name(name)
                        )
                    )
                except KeyError as exc:
                    raise ValueError(
                        "At least one known assessment module must be selected"
                    ) from exc
        scope = scope or ScopeManager([target])
        identity = normalize_target(target)
        if identity.is_url:
            if any(name in selected for name in ("scan", "dns")):
                raise ScopeError("URL targets can only be used with web and TLS modules")
            canonical_target = scope.validate_url(identity.canonical)
        else:
            canonical_target = scope.validate_target(identity.canonical, resolve=False)
        assessment_target = _safe_target(canonical_target)
        normalized_web_steps = (
            tuple(
                dict.fromkeys(
                    str(step).strip().lower()
                    for step in web_steps
                    if str(step).strip()
                )
            )
            if web_steps is not None
            else ("inspect",)
        ) or ("inspect",)
        normalized_vuln_steps = (
            tuple(
                dict.fromkeys(
                    str(step).strip().lower()
                    for step in vuln_steps
                    if str(step).strip()
                )
            )
            if vuln_steps is not None
            else ("cpe",)
        ) or ("cpe",)
        normalized_explicit_endpoints = tuple(
            dict.fromkeys(
                str(endpoint).strip()
                for endpoint in (explicit_endpoints or ())
                if str(endpoint).strip()
            )
        )
        started = _now()
        assessment = ScanResult(
            scan_type="assessment",
            targets=[assessment_target],
            start_time=started,
        )
        bypass_vuln_dependency = (
            "vuln" in selected and "cpe" not in normalized_vuln_steps
        )
        plan_selected = (
            [alias for alias in selected if alias != "vuln"]
            if bypass_vuln_dependency
            else selected
        )
        plan = self.dependency_resolver.plan(
            plan_selected,
            scan=assessment,
            target=assessment_target,
            scope=scope,
        )
        if bypass_vuln_dependency:
            planned_order = list(plan.execution_order)
            if "vuln" not in planned_order:
                if "map" in planned_order:
                    planned_order.insert(planned_order.index("map"), "vuln")
                else:
                    planned_order.append("vuln")
            execution_modules = tuple(planned_order)
        else:
            execution_modules = plan.execution_order
        requested_aliases = tuple(dict.fromkeys((*selected, *unavailable_selected)))
        assessment.metadata["selected_modules"] = list(requested_aliases)
        if source_assessment_id:
            assessment.metadata["source_assessment_id"] = source_assessment_id
        if "web" in selected and (
            web_steps is not None or normalized_web_steps != ("inspect",)
        ):
            assessment.metadata["web_steps"] = list(normalized_web_steps)
        if "vuln" in selected and (
            vuln_steps is not None or normalized_vuln_steps != ("cpe",)
        ):
            assessment.metadata["vuln_steps"] = list(normalized_vuln_steps)
        assessment.metadata["approved_dependency_modules"] = list(
            plan.approved_modules
        )
        assessment.metadata["dependency_decisions"] = [
            decision.to_dict() for decision in plan.decisions
        ]
        assessment.metadata["denied_dependencies"] = [
            decision.to_dict()
            for decision in plan.decisions
            if decision.status == "denied"
        ]
        callback = progress_callback or self.progress_callback

        def emit_progress(event: str, module_name: str, payload_info: dict[str, Any]) -> None:
            if callback is None:
                return
            with self._progress_lock:
                try:
                    callback(event, module_name, payload_info)
                except Exception:  # noqa: BLE001
                    logger.debug("Progress callback error ignored", exc_info=True)

        self._record_dependency_states(assessment, plan)
        for dep_item in assessment.module_results:
            emit_progress(
                "finish",
                dep_item.module,
                {
                    "status": dep_item.status,
                    "duration_ms": 0.0,
                    "observation_count": 0,
                    "error": dep_item.error,
                },
            )
        for alias in unavailable_selected:
            unavail = ModuleResult(
                alias,
                "unavailable",
                started_at=_now(),
                ended_at=_now(),
                error=f"No implementation is registered for module {alias}.",
            )
            assessment.module_results.append(unavail)
            emit_progress(
                "finish",
                alias,
                {
                    "status": "unavailable",
                    "duration_ms": 0.0,
                    "observation_count": 0,
                    "error": unavail.error,
                },
            )

        executor = ThreadPoolExecutor(
            max_workers=min(4, max(1, len(execution_modules)))
        )
        tasks: dict[str, ModuleTask] = {}
        pending = set(execution_modules)
        completed: set[str] = set()
        execution_order = list(execution_modules)
        emit_progress("plan", "", {"modules": execution_order})

        def schedule_ready() -> None:
            ready = self._ready_modules(
                pending,
                completed,
                execution_order,
                plan,
            )
            serial = [
                alias for alias in ready
                if self.registry.get(alias).metadata.execution_mode == "serial"
            ]
            if serial:
                active_tasks = any(
                    task.future is not None and not task.future.done()
                    for task in tasks.values()
                )
                ready = (
                    [alias for alias in ready if alias not in serial]
                    if active_tasks
                    else serial[:1]
                )
            for alias in ready:
                task = self._prepare_module_task(
                    alias,
                    canonical_target,
                    identity,
                    scope,
                    execution_modules,
                    assessment,
                    executor,
                    authorized=authorized,
                    dry_run=dry_run,
                    web_steps=normalized_web_steps,
                    vuln_steps=normalized_vuln_steps,
                    explicit_endpoints=normalized_explicit_endpoints,
                    source_assessment_id=source_assessment_id,
                    source_scan=source_scan,
                    recorded_ports=recorded_ports,
                    product_versions=product_versions,
                    config_path=config_path,
                )
                tasks[alias] = task
                pending.remove(alias)
                if task.immediate_result is None:
                    emit_progress("start", alias, {"started_at": task.started_at})

        schedule_ready()
        remaining_modules = set(execution_modules)
        while remaining_modules:
            module = next(
                (
                    candidate
                    for candidate in execution_modules
                    if candidate in remaining_modules and candidate in tasks
                ),
                None,
            )
            if module is None:
                schedule_ready()
                module = next(
                    (
                        candidate
                        for candidate in execution_modules
                        if candidate in remaining_modules and candidate in tasks
                    ),
                    None,
                )
            if module is None:
                raise RuntimeError("No ready module exists in the execution plan")
            remaining_modules.remove(module)
            task = tasks.get(module)
            if task is None:
                raise RuntimeError(f"No executable task was planned for module {module}")
            module_started = task.started_at
            if task.immediate_result is not None:
                assessment.module_results.append(task.immediate_result)
                emit_progress(
                    "finish",
                    module,
                    {
                        "status": task.immediate_result.status,
                        "duration_ms": _elapsed_ms(
                            task.immediate_result.started_at,
                            task.immediate_result.ended_at,
                        ),
                        "observation_count": 0,
                        "error": task.immediate_result.error,
                    },
                )
                completed.add(self.registry.canonical_name(module))
                schedule_ready()
                continue
            entry = task.entry
            if entry is None:
                raise RuntimeError(f"No executable entry was planned for module {module}")
            future = task.future
            if future is None:
                raise RuntimeError(f"No executable future was planned for module {module}")
            try:
                effective_timeout = min(
                    self.timeout,
                    float(entry.metadata.default_timeout),
                )
                payload = future.result(timeout=effective_timeout)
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
                emit_progress(
                    "finish",
                    module,
                    {
                        "status": module_status,
                        "duration_ms": summary["duration_ms"],
                        "observation_count": summary["observation_count"],
                        "error": error,
                    },
                )
                completed.add(self.registry.canonical_name(module))
                schedule_ready()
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
                emit_progress(
                    "finish",
                    module,
                    {
                        "status": "unavailable",
                        "duration_ms": _elapsed_ms(module_started, _now()),
                        "observation_count": 0,
                        "error": str(exc),
                    },
                )
                completed.add(self.registry.canonical_name(module))
                schedule_ready()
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
                emit_progress(
                    "finish",
                    module,
                    {
                        "status": "failed",
                        "duration_ms": _elapsed_ms(module_started, _now()),
                        "observation_count": 0,
                        "error": str(exc),
                    },
                )
                completed.add(self.registry.canonical_name(module))
                schedule_ready()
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
                emit_progress(
                    "finish",
                    module,
                    {
                        "status": "unavailable",
                        "duration_ms": _elapsed_ms(module_started, _now()),
                        "observation_count": 0,
                        "error": str(exc),
                    },
                )
            except Exception as exc:  # noqa: BLE001
                logger.error("Assessment module %s failed: %s", module, exc)
                err_msg = str(exc) or exc.__class__.__name__
                assessment.module_results.append(
                    ModuleResult(
                        module=module,
                        status="failed",
                        started_at=module_started,
                        ended_at=_now(),
                        error=err_msg,
                    )
                )
                emit_progress(
                    "finish",
                    module,
                    {
                        "status": "failed",
                        "duration_ms": _elapsed_ms(module_started, _now()),
                        "observation_count": 0,
                        "error": err_msg,
                    },
                )
                completed.add(self.registry.canonical_name(module))
                schedule_ready()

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
        return self._finalize_assessment(assessment, requested_aliases, plan)

    def _finalize_assessment(
        self,
        assessment: ScanResult,
        requested_aliases: tuple[str, ...],
        plan,
    ) -> ScanResult:
        selected_results = [
            item
            for item in assessment.module_results
            if item.module in requested_aliases
        ]
        assessment.status = assessment_status(
            selected_results,
            requested_aliases,
            denied_dependencies=[
                decision.to_dict()
                for decision in plan.decisions
                if decision.status in {"denied", "unavailable", "disabled"}
            ],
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

    def _ready_modules(
        self,
        pending: set[str],
        completed: set[str],
        execution_order: list[str],
        plan,
    ) -> list[str]:
        execution_set = set(execution_order)
        completed_aliases = {
            self.registry.alias_for(name) for name in completed
        }
        ready = []
        for alias in execution_order:
            if alias not in pending:
                continue
            metadata = self.registry.get(alias).metadata
            prerequisites = {
                self.registry.alias_for(name)
                for name in (*metadata.dependencies, *metadata.execution_after)
                if name in self.registry.canonical_names()
                and self.registry.alias_for(name) in execution_set
            }
            if not prerequisites <= completed_aliases:
                continue
            if alias == "vuln" and "scan" in execution_set and "scan" not in completed_aliases:
                continue
            if metadata.execution_mode == "analysis" and any(
                self.registry.get(other).metadata.execution_mode != "analysis"
                and other not in completed_aliases
                for other in execution_order
            ):
                continue
            ready.append(alias)
        return ready

    def _prepare_module_task(
        self,
        alias: str,
        target: str,
        identity,
        scope: ScopeManager,
        execution_modules: tuple[str, ...],
        assessment: ScanResult,
        executor: ThreadPoolExecutor,
        *,
        authorized: bool = False,
        dry_run: bool = False,
        web_steps: tuple[str, ...] = ("inspect",),
        vuln_steps: tuple[str, ...] = ("cpe",),
        explicit_endpoints: tuple[str, ...] = (),
        source_assessment_id: str = "",
        source_scan: ScanResult | None = None,
        recorded_ports: Mapping[str, Sequence[tuple[str, int]]] | None = None,
        product_versions: Sequence[Mapping[str, Any]] | None = None,
        config_path: str | Path | None = None,
    ) -> ModuleTask:
        started = _now()
        try:
            entry = self.registry.get(alias)
        except KeyError:
            return ModuleTask(
                started,
                immediate_result=ModuleResult(
                    alias,
                    "unavailable",
                    started_at=started,
                    ended_at=_now(),
                    error=f"No implementation is registered for module {alias}.",
                ),
            )
        if not entry.enabled:
            return ModuleTask(
                started,
                entry=entry,
                immediate_result=ModuleResult(
                    alias,
                    "skipped",
                    started_at=started,
                    ended_at=_now(),
                    error="Module is disabled in general preferences.",
                ),
            )
        target_kind = (
            identity.scheme.lower()
            if identity.is_url
            else "ipv6"
            if identity.is_ip and ":" in identity.hostname
            else "ipv4"
            if identity.is_ip
            else "hostname"
        )
        if target_kind not in entry.metadata.supported_targets:
            return ModuleTask(
                started,
                entry=entry,
                immediate_result=ModuleResult(
                    alias,
                    "not_applicable",
                    started_at=started,
                    ended_at=_now(),
                    error=f"Target type {target_kind} is not supported by this module.",
                ),
            )
        for dependency in entry.metadata.dependencies:
            if alias == "vuln" and "cpe" not in vuln_steps:
                continue
            dependency_entry = self.registry.get(dependency)
            if not any(
                requirement.provided_output
                in dependency_entry.metadata.provided_outputs
                for requirement in entry.metadata.evidence_requirements
            ):
                continue
            evidence = self.dependency_resolver.check_evidence(
                entry.metadata.name,
                dependency,
                assessment,
                target=target,
                scope=scope,
            )
            if evidence.status != "valid":
                return ModuleTask(
                    started,
                    entry=entry,
                    immediate_result=ModuleResult(
                        alias,
                        "skipped",
                        started_at=started,
                        ended_at=_now(),
                        error=(
                            f"Required dependency evidence is {evidence.status}; "
                            f"{alias} was not executed. {evidence.reason}"
                        ),
                    ),
                )
        endpoints = None
        if alias in {"web", "tls"}:
            endpoints, reason, status = self._select_endpoints(
                alias,
                identity.original.strip() if identity.is_url else target,
                identity.is_url,
                execution_modules,
                assessment,
                scope=scope,
                explicit_endpoints=explicit_endpoints if alias == "web" else (),
            )
            if not endpoints:
                return ModuleTask(
                    started,
                    entry=entry,
                    immediate_result=ModuleResult(
                        alias,
                        status,
                        started_at=started,
                        ended_at=_now(),
                        error=reason,
                    ),
                )
        elif alias == "vuln" and explicit_endpoints:
            endpoints = [
                scope.validate_url(endpoint) for endpoint in explicit_endpoints
            ]
        timeout = min(self.timeout, float(entry.metadata.default_timeout))
        if alias == "vuln" and any(
            step in {"nuclei", "searchsploit", "nmap_vuln", "nse_vuln", "nse"}
            for step in vuln_steps
        ):
            timeout = self.timeout
        future = executor.submit(
            self._run_module,
            alias,
            entry.module,
            target,
            scope,
            endpoints,
            assessment=assessment,
            timeout=timeout,
            authorized=authorized,
            dry_run=dry_run,
            web_steps=web_steps,
            vuln_steps=vuln_steps,
            source_assessment_id=source_assessment_id,
            source_scan=source_scan,
            recorded_ports=recorded_ports,
            product_versions=product_versions,
            config_path=config_path,
        )
        return ModuleTask(
            started_at=started,
            entry=entry,
            endpoints=endpoints,
            future=future,
        )

    def _record_dependency_states(self, assessment: ScanResult, plan) -> None:
        planned = {
            self.registry.canonical_name(alias)
            for alias in plan.execution_order
        }
        recorded: set[tuple[str, str]] = set()
        state_map = {
            "denied": ("denied", "Dependency explicitly denied."),
            "disabled": ("skipped", "Dependency is disabled."),
            "unavailable": ("unavailable", "Dependency is not registered."),
        }
        for decision in plan.decisions:
            status = decision.status
            if status not in state_map:
                continue
            canonical = decision.request.required_module
            if canonical in planned:
                continue
            identity = (canonical, status)
            if identity in recorded:
                continue
            recorded.add(identity)
            try:
                module_name = self.registry.alias_for(canonical)
            except KeyError:
                module_name = canonical
            module_status, prefix = state_map[status]
            assessment.module_results.append(
                ModuleResult(
                    module_name,
                    module_status,
                    started_at=_now(),
                    ended_at=_now(),
                    error=f"{prefix} {decision.reason}",
                )
            )
        for alias, status, reason in plan.blocked_results:
            if any(item.module == alias for item in assessment.module_results):
                continue
            assessment.module_results.append(
                ModuleResult(
                    alias,
                    status,
                    started_at=_now(),
                    ended_at=_now(),
                    error=f"Not executed: {reason}",
                )
            )

    def _select_endpoints(
        self,
        name,
        target,
        is_url,
        selected,
        assessment,
        *,
        scope: ScopeManager | None = None,
        explicit_endpoints: Iterable[str] = (),
    ) -> tuple[list[str], str, str]:
        if name == "web" and explicit_endpoints:
            validated: list[str] = []
            for endpoint in explicit_endpoints:
                validated.append(
                    scope.validate_url(endpoint) if scope is not None else endpoint
                )
            return list(dict.fromkeys(validated)), "", ""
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
        timeout: float | None = None,
        authorized: bool = False,
        dry_run: bool = False,
        web_steps: tuple[str, ...] = ("inspect",),
        vuln_steps: tuple[str, ...] = ("cpe",),
        source_assessment_id: str = "",
        source_scan: ScanResult | None = None,
        recorded_ports: Mapping[str, Sequence[tuple[str, int]]] | None = None,
        product_versions: Sequence[Mapping[str, Any]] | None = None,
        config_path: str | Path | None = None,
    ):
        timeout = timeout or self.timeout
        if name == "scan":
            resolved = scope.resolve_target(target)
            scope.validate_resolved(resolved)
            return module.run(
                [resolved],
                scope,
                confirmed=True,
                timeout=max(1.0, min(timeout, 3600.0)),
            )
        if name == "dns":
            if _is_ip(target):
                raise ScopeError("DNS record queries are not applicable to IP targets")
            return module.run(
                target,
                scope,
                confirmed=True,
                timeout=max(1.0, min(timeout, 60.0)),
            )
        if name == "web":
            requested_endpoints = list(endpoints or ())
            endpoint_batch: EndpointBatch | None = None
            if "inspect" in web_steps:
                outcomes = []
                for endpoint in requested_endpoints[:MAX_ENDPOINTS_PER_MODULE]:
                    try:
                        scope.validate_url(endpoint)
                        result = module.run(
                            endpoint,
                            scope,
                            confirmed=True,
                            timeout=max(1.0, min(timeout, 60.0)),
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
                endpoint_batch = EndpointBatch(name, outcomes)
            tool_steps = [
                step for step in web_steps if step in {"httpx", "katana", "ffuf"}
            ]
            if not tool_steps:
                return endpoint_batch
            tool_results = run_web_tools(
                requested_endpoints,
                scope,
                steps=tool_steps,
                authorized=authorized,
                dry_run=dry_run,
                config_path=config_path,
                timeout=max(1.0, min(timeout, 3600.0)),
            )
            return WebModuleBatch(
                endpoint_batch=endpoint_batch,
                tool_results=tool_results,
                source_assessment_id=source_assessment_id,
            )
        if name == "tls":
            outcomes = []
            requested_endpoints = list(endpoints or ())
            for endpoint in requested_endpoints[:MAX_ENDPOINTS_PER_MODULE]:
                try:
                    scope.validate_url(endpoint)
                    result = module.run(
                        endpoint,
                        scope,
                        confirmed=True,
                        timeout=max(1.0, min(timeout, 30.0)),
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
                timeout=max(1.0, min(timeout, 3600.0)),
            )
        if name == "vuln":
            cpe_result: VULNInspectionResult | None = None
            if "cpe" in vuln_steps:
                technologies = [
                    item.value
                    for item in (assessment.observations if assessment else [])
                    if item.kind == "web.technology_hint"
                ]
                if not technologies and source_scan is not None:
                    technologies = [
                        item.value
                        for item in source_scan.observations
                        if item.kind == "web.technology_hint"
                    ]
                cpe_result = module.run(
                    target,
                    technologies=technologies,
                    timeout=max(1.0, min(timeout, 60.0)),
                )
            tool_steps = [
                step
                for step in vuln_steps
                if step in {"nuclei", "searchsploit", "nmap_vuln", "nse_vuln", "nse"}
            ]
            if not tool_steps:
                return cpe_result
            if endpoints:
                nuclei_targets = list(endpoints)
            elif "://" in target:
                nuclei_targets = [target]
            else:
                discovered = (
                    _discovered_endpoints(target, "web", assessment)
                    if assessment is not None
                    else []
                )
                if not discovered and source_scan is not None:
                    discovered = _discovered_endpoints(target, "web", source_scan)
                nuclei_targets = discovered or [target]
            combined_pv = [
                *list(product_versions or ()),
                *extract_product_versions(source_scan, scope=scope),
                *extract_product_versions(assessment, scope=scope),
            ]
            effective_ports = (
                recorded_ports
                if recorded_ports is not None
                else extract_recorded_ports(source_scan, scope=scope)
            )
            tool_results = run_vuln_tools(
                nuclei_targets,
                scope,
                steps=tool_steps,
                product_versions=combined_pv,
                recorded_ports=effective_ports,
                authorized=authorized,
                dry_run=dry_run,
                config_path=config_path,
                timeout=max(1.0, min(timeout, 3600.0)),
            )
            return VulnModuleBatch(
                cpe_result=cpe_result,
                tool_results=tool_results,
                source_assessment_id=source_assessment_id,
            )
        if name == "map":
            return module.run(assessment or ScanResult(targets=[target]))
        if self.registry.get(name).metadata.execution_mode == "analysis":
            return module.run(assessment or ScanResult(targets=[target]))
        return module.run(target, scope, timeout=timeout)

    def _normalize_payload(self, name, payload, target, assessment_id):
        return PayloadNormalizer(self._normalize_payload_legacy).normalize(
            name, payload, target, assessment_id
        )

    def _normalize_payload_legacy(self, name, payload, target, assessment_id):
        if isinstance(payload, WebModuleBatch):
            result = ScanResult(scan_type="web", targets=[target])
            if payload.endpoint_batch is not None:
                normalized_batch = self._normalize_payload_legacy(
                    "web", payload.endpoint_batch, target, assessment_id
                )
                _merge_results(result, normalized_batch)
            self._merge_web_tool_results(
                result,
                payload.tool_results,
                target,
                assessment_id,
                payload.source_assessment_id,
            )
            return result
        if isinstance(payload, VulnModuleBatch):
            result = ScanResult(scan_type="vuln", targets=[target])
            if payload.cpe_result is not None:
                normalized_cpe = self._normalize_payload_legacy(
                    "vuln", payload.cpe_result, target, assessment_id
                )
                _merge_results(result, normalized_cpe)
            self._merge_vuln_tool_results(
                result,
                payload.tool_results,
                target,
                assessment_id,
                payload.source_assessment_id,
            )
            return result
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
                "out_of_scope_names": payload.out_of_scope_names,
                "out_of_scope_addresses": payload.out_of_scope_addresses,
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
            result.assets.extend(payload.assets)
            if not any(item.id == asset_id for item in result.assets):
                result.assets.append(
                    Asset(
                        id=asset_id,
                        address=payload.target,
                        hostname=payload.target,
                        asset_type="domain" if "." in payload.target and ":" not in payload.target else "ip",
                    )
                )
            scoped_asset_ids = {
                item.hostname: item.id
                for item in result.assets
                if item.hostname
            }
            for provider in payload.providers:
                result.evidence.extend(provider.evidence)
                for observation in provider.observations:
                    value = dict(observation.get("value", {}))
                    observed_name = value.get("name") or value.get("hostname")
                    observation_asset_id = (
                        scoped_asset_ids.get(observed_name, asset_id)
                        if value.get("scope_decision") != "out_of_scope"
                        else asset_id
                    )
                    self._add_observation(
                        result,
                        assessment_id,
                        str(observation.get("source") or provider.provider),
                        observation_asset_id,
                        str(observation.get("kind", "osint.observation")),
                        value,
                    )
            result.status = payload.status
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

    def _merge_web_tool_results(
        self,
        result: ScanResult,
        tool_results: list[WebToolResult],
        target: str,
        assessment_id: str,
        source_assessment_id: str,
    ) -> None:
        seen_assets = {asset.id for asset in result.assets}
        seen_evidence = {item.id for item in result.evidence}
        operational = list(result.metadata.get("operational_errors", []))
        web_tools_meta: dict[str, Any] = {
            "steps": [],
            "tools": {},
            "httpx": [],
            "katana": [],
            "ffuf": [],
            "out_of_scope_urls": [],
        }
        if source_assessment_id:
            web_tools_meta["source_assessment_id"] = source_assessment_id

        kind_by_tool = {
            "httpx": "web.httpx_fingerprint",
            "katana": "web.crawled_url",
            "ffuf": "web.discovered_content",
        }
        for tool_result in tool_results:
            web_tools_meta["steps"].append(tool_result.tool)
            web_tools_meta["tools"][tool_result.tool] = {
                "status": tool_result.status,
                "targets": list(tool_result.targets),
                "record_count": len(tool_result.records),
                "errors": list(tool_result.errors),
                "out_of_scope_urls": list(tool_result.out_of_scope_urls),
            }
            web_tools_meta["out_of_scope_urls"].extend(tool_result.out_of_scope_urls)
            for item in tool_result.evidence:
                if item.id not in seen_evidence:
                    result.evidence.append(item)
                    seen_evidence.add(item.id)
            tool_evidence_ids = [item.id for item in tool_result.evidence]
            if tool_result.status in {"failed", "partial"} and tool_result.errors:
                operational.append(
                    {
                        "component": tool_result.tool,
                        "target": _safe_target(", ".join(tool_result.targets) or target),
                        "error": "; ".join(tool_result.errors),
                    }
                )
            kind = kind_by_tool.get(tool_result.tool, f"web.{tool_result.tool}")
            for record in tool_result.records:
                record_url = str(record.get("url") or "")
                parsed_url = urlsplit(record_url)
                hostname = parsed_url.hostname or target
                endpoint_port = parsed_url.port or (
                    443 if parsed_url.scheme.lower() == "https" else 80
                )
                asset_id = f"web:{hostname}:{endpoint_port}"
                if asset_id not in seen_assets:
                    result.assets.append(
                        Asset(
                            id=asset_id,
                            address=hostname,
                            hostname=hostname,
                            asset_type="web",
                            metadata={"url": record_url},
                        )
                    )
                    seen_assets.add(asset_id)
                if tool_result.tool in {"httpx", "katana", "ffuf"}:
                    web_tools_meta[tool_result.tool].append(dict(record))
                self._attach_web_tool_observation(
                    result,
                    assessment_id,
                    tool_result.tool,
                    asset_id,
                    kind,
                    dict(record),
                    tool_evidence_ids,
                )
                if tool_result.tool == "httpx":
                    for tech in record.get("technologies", []):
                        tech_name, tech_version = split_httpx_technology(str(tech))
                        if not tech_name:
                            continue
                        hint = {
                            "name": tech_name,
                            "version": tech_version,
                            "endpoint": record_url,
                            "detection_source": "httpx",
                            "confidence": "observed",
                        }
                        self._attach_web_tool_observation(
                            result,
                            assessment_id,
                            "httpx",
                            asset_id,
                            "web.technology_hint",
                            hint,
                            tool_evidence_ids,
                        )
                    server_banner = str(record.get("server") or "").strip()
                    if server_banner:
                        self._attach_web_tool_observation(
                            result,
                            assessment_id,
                            "httpx",
                            asset_id,
                            "web.technology_hint",
                            {
                                "name": server_banner,
                                "endpoint": record_url,
                                "detection_source": "httpx server header",
                                "confidence": "observed",
                            },
                            tool_evidence_ids,
                        )
        web_tools_meta["out_of_scope_urls"] = sorted(
            set(web_tools_meta["out_of_scope_urls"])
        )
        result.metadata["web_tools"] = web_tools_meta
        if operational:
            result.metadata["operational_errors"] = operational

    def _attach_web_tool_observation(
        self,
        result: ScanResult,
        assessment_id: str,
        source: str,
        asset_id: str,
        kind: str,
        value: dict[str, Any],
        tool_evidence_ids: list[str],
    ) -> None:
        if not tool_evidence_ids:
            self._add_observation(
                result, assessment_id, source, asset_id, kind, value
            )
            return
        serialized = json.dumps(value, sort_keys=True, default=str)
        observed_at = _now()
        digest = hashlib.sha256(
            f"{source}|{kind}|{asset_id}|{serialized}|{len(result.observations)}".encode()
        ).hexdigest()[:20]
        result.observations.append(
            Observation(
                id=f"observation-{digest}",
                asset_id=asset_id,
                kind=kind,
                value=value,
                source=source,
                evidence_ids=list(tool_evidence_ids),
                observed_at=observed_at,
            )
        )

    def _merge_vuln_tool_results(
        self,
        result: ScanResult,
        tool_results: list[VulnToolResult],
        target: str,
        assessment_id: str,
        source_assessment_id: str,
    ) -> None:
        seen_assets = {asset.id for asset in result.assets}
        seen_evidence = {item.id for item in result.evidence}
        seen_findings = {item.id for item in result.findings}
        operational = list(result.metadata.get("operational_errors", []))
        vuln_tools_meta: dict[str, Any] = {
            "steps": [],
            "tools": {},
            "nuclei": [],
            "searchsploit": [],
            "nmap_vuln": [],
            "out_of_scope_targets": [],
            "notes": [],
        }
        if source_assessment_id:
            vuln_tools_meta["source_assessment_id"] = source_assessment_id

        for tool_result in tool_results:
            vuln_tools_meta["steps"].append(tool_result.tool)
            vuln_tools_meta["tools"][tool_result.tool] = {
                "status": tool_result.status,
                "targets": list(tool_result.targets),
                "record_count": len(tool_result.records),
                "finding_count": len(tool_result.findings),
                "errors": list(tool_result.errors),
                "out_of_scope_targets": list(tool_result.out_of_scope_targets),
                "note": tool_result.note,
            }
            if tool_result.note and tool_result.note not in vuln_tools_meta["notes"]:
                vuln_tools_meta["notes"].append(tool_result.note)
            vuln_tools_meta["out_of_scope_targets"].extend(
                tool_result.out_of_scope_targets
            )
            for item in tool_result.evidence:
                if item.id not in seen_evidence:
                    result.evidence.append(item)
                    seen_evidence.add(item.id)
            tool_evidence_ids = [item.id for item in tool_result.evidence]
            if tool_result.status in {"failed", "partial"} and tool_result.errors:
                operational.append(
                    {
                        "component": tool_result.tool,
                        "target": _safe_target(", ".join(tool_result.targets) or target),
                        "error": "; ".join(tool_result.errors),
                    }
                )
            if tool_result.tool in {"nuclei", "searchsploit", "nmap_vuln"}:
                vuln_tools_meta[tool_result.tool].extend(
                    dict(record) for record in tool_result.records
                )
            for obs_entry in tool_result.observations:
                kind = str(obs_entry.get("kind") or f"vuln.{tool_result.tool}")
                val = dict(obs_entry.get("value") or {})
                asset_id = _vuln_observation_asset_id(
                    tool_result.tool, obs_entry, val, target
                )
                if asset_id not in seen_assets:
                    result.assets.append(
                        _build_vuln_asset(asset_id, val, target)
                    )
                    seen_assets.add(asset_id)
                obs_evidence_ids = [
                    eid
                    for eid in (obs_entry.get("evidence_ids") or tool_evidence_ids)
                    if eid in seen_evidence
                ] or tool_evidence_ids
                self._attach_web_tool_observation(
                    result,
                    assessment_id,
                    tool_result.tool,
                    asset_id,
                    kind,
                    val,
                    obs_evidence_ids,
                )
            for finding in tool_result.findings:
                if finding.id in seen_findings:
                    continue
                valid_eids = [
                    eid for eid in finding.evidence_ids if eid in seen_evidence
                ]
                if not valid_eids:
                    valid_eids = list(tool_evidence_ids)
                if not valid_eids:
                    fallback_id, _ = self._add_observation(
                        result,
                        assessment_id,
                        tool_result.tool,
                        finding.affected_asset or target,
                        f"vuln.{tool_result.tool}",
                        {"title": finding.title, "evidence": finding.evidence},
                    )
                    seen_evidence.add(fallback_id)
                    valid_eids = [fallback_id]
                finding.evidence_ids = valid_eids
                seen_findings.add(finding.id)
                result.findings.append(finding)

        vuln_tools_meta["out_of_scope_targets"] = sorted(
            set(vuln_tools_meta["out_of_scope_targets"])
        )
        result.metadata["vuln_tools"] = vuln_tools_meta
        if operational:
            result.metadata["operational_errors"] = operational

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
    if isinstance(payload, (EndpointBatch, WebModuleBatch, VulnModuleBatch)):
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
    if isinstance(payload, VulnModuleBatch):
        summary: dict[str, Any] = {}
        if payload.cpe_result is not None:
            summary["cpe_matches"] = len(payload.cpe_result.matches)
        summary["vuln_tools"] = {
            item.tool: {
                "status": item.status,
                "records": len(item.records),
                "findings": len(item.findings),
            }
            for item in payload.tool_results
        }
        return summary
    if isinstance(payload, WebModuleBatch):
        summary: dict[str, Any] = {}
        if payload.endpoint_batch is not None:
            summary.update(_payload_summary(module, payload.endpoint_batch))
        summary["web_tools"] = {
            item.tool: {"status": item.status, "records": len(item.records)}
            for item in payload.tool_results
        }
        return summary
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


def _vuln_observation_asset_id(
    tool_name: str,
    obs_entry: dict[str, Any],
    val: dict[str, Any],
    default_target: str,
) -> str:
    if obs_entry.get("asset_id"):
        return str(obs_entry["asset_id"])
    if tool_name == "nuclei":
        matched = str(val.get("matched_url") or "")
        if "://" in matched:
            parsed = urlsplit(matched)
            host = parsed.hostname or default_target
            port = parsed.port or (
                443 if parsed.scheme.lower() == "https" else 80
            )
            return f"web:{host}:{port}"
    if tool_name == "searchsploit":
        affected = str(val.get("affected_asset") or "").strip()
        if affected:
            return affected
    return default_target


def _build_vuln_asset(asset_id: str, val: dict[str, Any], default_target: str) -> Asset:
    if asset_id.startswith("web:"):
        parts = asset_id.split(":", 2)
        host = parts[1] if len(parts) > 1 else default_target
        return Asset(
            id=asset_id,
            address=host,
            hostname=host,
            asset_type="web",
            metadata={"url": str(val.get("matched_url") or "")},
        )
    if "://" in asset_id:
        host = urlsplit(asset_id).hostname or default_target
        return Asset(
            id=asset_id,
            address=host,
            hostname=host,
            asset_type="web",
            metadata={"url": asset_id},
        )
    addr = asset_id
    return Asset(
        id=asset_id,
        address=addr,
        hostname=addr if "." in addr and not _is_ip(addr) else "",
        asset_type="ip" if _is_ip(addr) else "host",
    )


def _elapsed_ms(start: str, end: str) -> float:
    try:
        started = datetime.fromisoformat(start)
        finished = datetime.fromisoformat(end)
    except ValueError:
        return 0.0
    return round(max(0.0, (finished - started).total_seconds() * 1000), 2)

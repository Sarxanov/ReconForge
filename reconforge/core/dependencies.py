"""Registry-driven dependency planning and evidence validation."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass

from .exceptions import ScopeError
from .models import Asset, ScanResult
from .registry import EvidenceRequirement, ModuleEntry, ModuleRegistry
from .scope import ScopeManager, normalize_target


@dataclass(frozen=True)
class DependencyRequest:
    requesting_module: str
    required_module: str
    reason: str
    evidence_status: str = "missing"


@dataclass(frozen=True)
class ApprovalResponse:
    approved: bool
    source: str

    def __post_init__(self) -> None:
        if self.source not in {
            "interactive",
            "explicit_approval",
            "explicit_decision",
            "non_interactive_default",
        }:
            raise ValueError(f"Unsupported approval source: {self.source}")


@dataclass(frozen=True)
class DependencyDecision:
    request: DependencyRequest
    status: str
    source: str
    reason: str
    evidence_ids: tuple[str, ...] = ()
    assessment_id: str = ""
    target: str = ""

    @property
    def approved(self) -> bool:
        """Compatibility property retained for the original resolver API."""
        return self.status == "approved"

    def to_dict(self) -> dict[str, object]:
        return {
            "requesting_module": self.request.requesting_module,
            "required_module": self.request.required_module,
            "status": self.status,
            "source": self.source,
            "reason": self.reason,
            "evidence_status": self.request.evidence_status,
            "evidence_ids": list(self.evidence_ids),
            "assessment_id": self.assessment_id,
            "target": self.target,
        }


@dataclass(frozen=True)
class EvidenceCheck:
    status: str
    reason: str
    evidence_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class DependencyPlan:
    selected_modules: tuple[str, ...]
    execution_order: tuple[str, ...]
    approved_modules: tuple[str, ...]
    decisions: tuple[DependencyDecision, ...]
    blocked_modules: tuple[str, ...] = ()
    blocked_results: tuple[tuple[str, str, str], ...] = ()


class DependencyResolver:
    """Resolve canonical metadata dependencies; never silently add a module."""

    def __init__(
        self,
        registry: ModuleRegistry,
        *,
        approver: Callable[[DependencyRequest], bool | ApprovalResponse] | None = None,
    ) -> None:
        self.registry = registry
        self.approver = approver

    def requests(
        self,
        selected: Iterable[str],
        observations: Iterable[object] = (),
        *,
        scan: ScanResult | None = None,
        target: str = "",
        scope: ScopeManager | None = None,
    ) -> list[DependencyRequest]:
        """Return unresolved dependency edges for compatibility and inspection."""
        requests: list[DependencyRequest] = []

        def record_request(request: DependencyRequest) -> bool:
            requests.append(request)
            return False

        inspector = DependencyResolver(
            self.registry,
            approver=record_request,
        )
        inspector.plan(
            selected,
            observations=observations,
            scan=scan,
            target=target,
            scope=scope,
        )
        return requests

    def resolve(
        self,
        selected: Iterable[str],
        observations: Iterable[object] = (),
        *,
        scan: ScanResult | None = None,
        target: str = "",
        scope: ScopeManager | None = None,
    ) -> tuple[tuple[str, ...], tuple[DependencyDecision, ...]]:
        """Return approved public aliases and full decision records."""
        plan = self.plan(
            selected,
            observations=observations,
            scan=scan,
            target=target,
            scope=scope,
        )
        return plan.approved_modules, plan.decisions

    def plan(
        self,
        selected: Iterable[str],
        *,
        observations: Iterable[object] = (),
        scan: ScanResult | None = None,
        target: str = "",
        scope: ScopeManager | None = None,
    ) -> DependencyPlan:
        """Build a deterministic dependency-first execution order."""
        self.registry.validate(allow_missing_dependencies=True)
        selected_aliases = tuple(
            sorted(
                {self.registry.alias_for(self.registry.canonical_name(name)) for name in selected},
                key=self._registry_order,
            )
        )
        selected_canonical = {
            self.registry.canonical_name(alias) for alias in selected_aliases
        }
        evidence_observations = tuple(
            observations if scan is None else scan.observations
        )
        decisions: list[DependencyDecision] = []
        order: list[str] = []
        approved_canonical: set[str] = set()
        approval_by_dependency: dict[str, DependencyDecision] = {}
        blocked_canonical: set[str] = set()
        blocked_states: dict[str, tuple[str, str]] = {}
        visited: set[str] = set()
        visiting: set[str] = set()
        evidence_ids = {item.id for item in (scan.evidence if scan else ())}
        asset_by_id = {item.id: item for item in (scan.assets if scan else ())}

        def append_decision(
            requester: str,
            dependency: str,
            status: str,
            source: str,
            reason: str,
            *,
            evidence: tuple[str, ...] = (),
            evidence_status: str = "missing",
        ) -> DependencyDecision:
            decision = DependencyDecision(
                request=DependencyRequest(
                    requester, dependency, reason, evidence_status
                ),
                status=status,
                source=source,
                reason=reason,
                evidence_ids=evidence,
                assessment_id=scan.scan_id if scan else "",
                target=target,
            )
            decisions.append(decision)
            return decision

        def visit(canonical: str) -> None:
            if canonical in visited:
                return
            if canonical in visiting:
                raise ValueError(
                    f"Circular dependency chain detected at module {canonical}"
                )
            visiting.add(canonical)
            entry = self.registry.get(canonical)
            for dependency in entry.metadata.dependencies:
                dependency_entry = self._get_dependency(
                    dependency, canonical, scan, target, append_decision
                )
                if dependency_entry is None:
                    blocked_canonical.add(canonical)
                    blocked_states[canonical] = (
                        "unavailable",
                        f"Required module {dependency} is not registered.",
                    )
                    continue
                explicitly_selected = dependency in selected_canonical
                if explicitly_selected and dependency_entry.enabled:
                    append_decision(
                        canonical,
                        dependency,
                        "selected",
                        "explicit_selection",
                        "Dependency was explicitly selected.",
                    )
                    visit(dependency)
                    continue

                evidence_check = self._dependency_evidence(
                    entry,
                    dependency_entry,
                    evidence_observations,
                    evidence_ids,
                    asset_by_id,
                    target,
                    scope,
                )
                if evidence_check.status == "valid":
                    append_decision(
                        canonical,
                        dependency,
                        "satisfied",
                        "existing_evidence",
                        evidence_check.reason,
                        evidence=evidence_check.evidence_ids,
                        evidence_status=evidence_check.status,
                    )
                    continue

                if not dependency_entry.enabled:
                    blocked_canonical.add(canonical)
                    blocked_states[canonical] = (
                        "skipped",
                        f"Required module {dependency} is disabled.",
                    )
                    append_decision(
                        canonical,
                        dependency,
                        "disabled",
                        "registry",
                        f"Required module {dependency} is disabled.",
                        evidence_status=evidence_check.status,
                    )
                    continue

                prior = approval_by_dependency.get(dependency)
                if prior is not None:
                    append_decision(
                        canonical,
                        dependency,
                        prior.status,
                        prior.source,
                        f"Dependency decision was already {prior.status}.",
                        evidence=evidence_check.evidence_ids,
                        evidence_status=evidence_check.status,
                    )
                    if prior.status == "approved":
                        approved_canonical.add(dependency)
                        visit(dependency)
                    else:
                        blocked_canonical.add(canonical)
                        blocked_states[canonical] = (
                            "denied",
                            f"Required module {dependency} was not approved.",
                        )
                    continue

                request = DependencyRequest(
                    canonical,
                    dependency,
                    evidence_check.reason,
                    evidence_check.status,
                )
                response = self._ask(request)
                if response.approved:
                    approval_by_dependency[dependency] = append_decision(
                        canonical,
                        dependency,
                        "approved",
                        response.source,
                        "Additional module approved by the operator. "
                        + evidence_check.reason,
                        evidence=evidence_check.evidence_ids,
                        evidence_status=evidence_check.status,
                    )
                    approved_canonical.add(dependency)
                    visit(dependency)
                else:
                    approval_by_dependency[dependency] = append_decision(
                        canonical,
                        dependency,
                        "denied",
                        response.source,
                        "Additional module was not approved; it will not execute. "
                        + evidence_check.reason,
                        evidence=evidence_check.evidence_ids,
                        evidence_status=evidence_check.status,
                    )
                    blocked_canonical.add(canonical)
                    blocked_states[canonical] = (
                        "denied",
                        f"Required module {dependency} was not approved.",
                    )
            for prerequisite in entry.metadata.execution_after:
                if prerequisite in selected_canonical | approved_canonical:
                    visit(prerequisite)
            visiting.remove(canonical)
            visited.add(canonical)
            if canonical in blocked_canonical or any(
                dependency in blocked_canonical
                for dependency in entry.metadata.dependencies
            ):
                blocked_canonical.add(canonical)
                if canonical not in blocked_states:
                    blocker = next(
                        dependency
                        for dependency in entry.metadata.dependencies
                        if dependency in blocked_canonical
                    )
                    blocked_states[canonical] = blocked_states[blocker]
            else:
                order.append(canonical)

        for alias in selected_aliases:
            visit(self.registry.canonical_name(alias))
        planned = set(order)
        ordered: list[str] = []
        while planned:
            ready = [
                name
                for name in order
                if name in planned
                and not (
                    {
                        *self.registry.get(name).metadata.dependencies,
                        *self.registry.get(name).metadata.execution_after,
                    }
                    & planned
                )
            ]
            if not ready:
                raise ValueError("Circular dependency chain detected in execution plan")
            ordered.extend(ready)
            planned.difference_update(ready)
        execution_aliases = tuple(self.registry.alias_for(name) for name in ordered)
        approved_aliases = tuple(
            self.registry.alias_for(name)
            for name in ordered
            if name in approved_canonical
        )
        return DependencyPlan(
            selected_modules=selected_aliases,
            execution_order=execution_aliases,
            approved_modules=approved_aliases,
            decisions=tuple(decisions),
            blocked_modules=tuple(
                self.registry.alias_for(name)
                for name in self.registry.canonical_names()
                if name in blocked_canonical
            ),
            blocked_results=tuple(
                (
                    self.registry.alias_for(name),
                    blocked_states[name][0],
                    blocked_states[name][1],
                )
                for name in self.registry.canonical_names()
                if name in blocked_states
            ),
        )

    def check_evidence(
        self,
        requesting_module: str,
        required_module: str,
        scan: ScanResult,
        *,
        target: str,
        scope: ScopeManager | None = None,
    ) -> EvidenceCheck:
        """Validate one dependency's evidence contract against current results."""
        requester = self.registry.get(requesting_module)
        dependency = self.registry.get(required_module)
        return self._dependency_evidence(
            requester,
            dependency,
            scan.observations,
            {item.id for item in scan.evidence},
            {item.id: item for item in scan.assets},
            target,
            scope,
        )

    def _ask(self, request: DependencyRequest) -> ApprovalResponse:
        if self.approver is None:
            return ApprovalResponse(False, "non_interactive_default")
        response = self.approver(request)
        if isinstance(response, ApprovalResponse):
            return response
        return ApprovalResponse(
            bool(response),
            "explicit_approval" if response else "explicit_decision",
        )

    def _get_dependency(
        self,
        dependency: str,
        requester: str,
        scan: ScanResult | None,
        target: str,
        append_decision,
    ) -> ModuleEntry | None:
        try:
            return self.registry.get(dependency)
        except KeyError:
            append_decision(
                requester,
                dependency,
                "unavailable",
                "registry",
                f"Required module {dependency} is not registered.",
            )
            return None

    def _dependency_evidence(
        self,
        requester: ModuleEntry,
        dependency: ModuleEntry,
        observations: Iterable[object],
        evidence_ids: set[str],
        assets: Mapping[str, Asset],
        target: str,
        scope: ScopeManager | None,
    ) -> EvidenceCheck:
        outputs = set(dependency.metadata.provided_outputs)
        requirements = tuple(
            requirement
            for requirement in requester.metadata.evidence_requirements
            if requirement.provided_output in outputs
        )
        if not requirements:
            return EvidenceCheck(
                "missing",
                f"{requester.metadata.name} requires {dependency.metadata.name}; "
                "no declared evidence contract can satisfy this dependency.",
            )
        checks = [
            self._check_requirement(
                requirement,
                observations,
                evidence_ids,
                assets,
                target,
                scope,
            )
            for requirement in requirements
        ]
        if all(check.status == "valid" for check in checks):
            ids = tuple(dict.fromkeys(
                evidence_id for check in checks for evidence_id in check.evidence_ids
            ))
            return EvidenceCheck("valid", "Required input is satisfied by current-assessment evidence.", ids)
        order = {"invalid": 0, "incomplete": 1, "missing": 2}
        selected = min(checks, key=lambda check: order.get(check.status, 3))
        return EvidenceCheck(
            selected.status,
            f"{selected.reason} Required module: {dependency.metadata.name}.",
            selected.evidence_ids,
        )

    def _check_requirement(
        self,
        requirement: EvidenceRequirement,
        observations: Iterable[object],
        evidence_ids: set[str],
        assets: Mapping[str, Asset],
        target: str,
        scope: ScopeManager | None,
    ) -> EvidenceCheck:
        candidates = [
            observation
            for observation in observations
            if getattr(observation, "kind", "") in requirement.observation_kinds
        ]
        if not candidates:
            return EvidenceCheck(
                "missing",
                f"Technology identification evidence {requirement.name} is missing.",
            )
        target_host = _target_host(target)
        invalid_seen = False
        incomplete_seen = False
        for observation in candidates:
            asset = assets.get(getattr(observation, "asset_id", ""))
            if asset is None:
                invalid_seen = True
                continue
            if not _asset_matches_target(asset, target_host, scope):
                invalid_seen = True
                continue
            refs = tuple(getattr(observation, "evidence_ids", ()))
            if not refs or any(identifier not in evidence_ids for identifier in refs):
                invalid_seen = True
                continue
            values = getattr(observation, "value", {})
            missing = [
                field_name
                for field_name in requirement.required_fields
                if not _has_value(values.get(field_name))
            ]
            if missing:
                incomplete_seen = True
                continue
            if any(
                not isinstance(values.get(field_name), str)
                for field_name in requirement.text_fields
            ):
                invalid_seen = True
                continue
            malformed = any(
                re.fullmatch(pattern, str(values.get(field_name, ""))) is None
                for field_name, pattern in requirement.field_patterns
            )
            if malformed:
                invalid_seen = True
                continue
            return EvidenceCheck("valid", "Required input evidence is complete and in scope.", refs)
        if incomplete_seen:
            return EvidenceCheck(
                "incomplete",
                f"Evidence {requirement.name} lacks required values.",
            )
        if invalid_seen:
            return EvidenceCheck(
                "invalid",
                f"Evidence {requirement.name} is not tied to valid in-scope asset evidence.",
            )
        return EvidenceCheck("missing", f"Required evidence {requirement.name} is missing.")

    def _registry_order(self, alias: str) -> int:
        return self.registry.aliases().index(alias)


def _has_value(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip()) or (
        isinstance(value, (int, float)) and not isinstance(value, bool)
    )


def _target_host(target: str) -> str:
    if not target:
        return ""
    return normalize_target(target).hostname


def _asset_matches_target(
    asset: Asset,
    target_host: str,
    scope: ScopeManager | None,
) -> bool:
    identity = asset.address or asset.hostname
    try:
        asset_host = normalize_target(identity).hostname
    except ValueError:
        return False
    if not target_host or asset_host != target_host:
        return False
    if scope is None:
        return True
    asset_url = asset.metadata.get("url")
    try:
        if isinstance(asset_url, str) and asset_url.startswith(("http://", "https://")):
            scope.validate_url(asset_url)
        else:
            scope.validate_target(identity, resolve=False)
    except (ScopeError, ValueError):
        return False
    return True

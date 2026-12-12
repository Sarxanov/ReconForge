"""ASK-style dependency resolution for additional built-in modules."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from .registry import ModuleRegistry


@dataclass(frozen=True)
class DependencyRequest:
    requesting_module: str
    required_module: str
    reason: str


@dataclass(frozen=True)
class DependencyDecision:
    request: DependencyRequest
    approved: bool
    source: str = "non_interactive"


class DependencyResolver:
    """Resolve missing evidence dependencies without silently selecting modules."""

    def __init__(
        self,
        registry: ModuleRegistry,
        *,
        approver: Callable[[DependencyRequest], bool] | None = None,
    ) -> None:
        self.registry = registry
        self.approver = approver

    def requests(
        self,
        selected: Iterable[str],
        observations: Iterable[object],
    ) -> list[DependencyRequest]:
        selected_names = set(selected)
        observations = list(observations)
        requests: list[DependencyRequest] = []
        if "vuln" in selected_names:
            technology_evidence = any(
                getattr(item, "kind", "") == "web.technology_hint"
                for item in observations
            )
            if "web" not in selected_names and not technology_evidence:
                requests.append(
                    DependencyRequest(
                        requesting_module="vuln",
                        required_module="web",
                        reason="Technology identification evidence is unavailable.",
                    )
                )
        return requests

    def resolve(
        self,
        selected: Iterable[str],
        observations: Iterable[object],
    ) -> tuple[tuple[str, ...], tuple[DependencyDecision, ...]]:
        selected = tuple(dict.fromkeys(selected))
        approved: list[str] = []
        decisions: list[DependencyDecision] = []
        for request in self.requests(selected, observations):
            decision = bool(
                self.approver(request)
            ) if self.approver is not None else False
            decisions.append(
                DependencyDecision(request=request, approved=decision)
            )
            if decision:
                short_name = request.required_module
                if short_name not in selected and short_name not in approved:
                    approved.append(short_name)
        return tuple(approved), tuple(decisions)

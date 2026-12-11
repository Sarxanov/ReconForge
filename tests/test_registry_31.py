import threading
import time

import pytest

from reconforge.core.dependencies import ApprovalResponse, DependencyResolver
from reconforge.core.models import Asset, Evidence, Observation, ScanResult
from reconforge.core.registry import (
    EvidenceRequirement,
    ModuleMetadata,
    ModuleRegistry,
    built_in_registry,
)
from reconforge.core.scope import ScopeManager


def test_builtin_registry_exposes_all_modules_with_metadata():
    registry = built_in_registry()
    assert {entry.metadata.name for entry in registry.entries()} == {
        "network.scan",
        "web.inspect",
        "web.dns",
        "web.tls",
        "osint.public",
        "vuln.intelligence",
        "map.graph",
    }
    assert all(entry.metadata.description for entry in registry.entries())
    registry.validate()


def test_registry_rejects_duplicate_missing_and_circular_dependencies():
    registry = ModuleRegistry()

    class A:
        name = "a"
        version = "1"
        description = "A"

    class B:
        name = "b"
        version = "1"
        description = "B"

    registry.register(A(), metadata=ModuleMetadata("a", "1", "A", dependencies=("missing",)))
    with pytest.raises(ValueError, match="missing module"):
        registry.validate()

    registry = ModuleRegistry()
    registry.register(A(), metadata=ModuleMetadata("a", "1", "A", dependencies=("b",)))
    registry.register(B(), metadata=ModuleMetadata("b", "1", "B", dependencies=("a",)))
    with pytest.raises(ValueError, match="Circular"):
        registry.validate()


def test_registry_validates_evidence_contract_against_dependency_outputs():
    class Provider:
        name = "fixture.provider"
        version = "1"
        description = "provider"

    class Consumer:
        name = "fixture.consumer"
        version = "1"
        description = "consumer"

    registry = ModuleRegistry()
    registry.register(
        Provider(),
        metadata=ModuleMetadata(
            "fixture.provider", "1", "provider", provided_outputs=("facts",)
        ),
    )
    registry.register(
        Consumer(),
        metadata=ModuleMetadata(
            "fixture.consumer",
            "1",
            "consumer",
            dependencies=("fixture.provider",),
            evidence_requirements=(
                EvidenceRequirement(
                    "facts_present", "facts", ("fixture.fact",), ("name",)
                ),
            ),
        ),
    )
    registry.validate()

    invalid = ModuleRegistry()
    invalid.register(Provider(), metadata=ModuleMetadata("fixture.provider", "1", "provider"))
    invalid.register(
        Consumer(),
        metadata=ModuleMetadata(
            "fixture.consumer",
            "1",
            "consumer",
            dependencies=("fixture.provider",),
            evidence_requirements=(
                EvidenceRequirement(
                    "facts_present", "undeclared", ("fixture.fact",), ("name",)
                ),
            ),
        ),
    )
    with pytest.raises(ValueError, match="undeclared output"):
        invalid.validate()


def test_dependency_resolver_requires_vuln_web_approval_and_records_denial():
    resolver = DependencyResolver(built_in_registry(), approver=None)
    approved, decisions = resolver.resolve(["vuln"], [])
    assert approved == ()
    assert len(decisions) == 1
    assert decisions[0].approved is False
    assert "Technology identification" in decisions[0].request.reason

    approved, decisions = DependencyResolver(
        built_in_registry(), approver=lambda _request: True
    ).resolve(["vuln"], [])
    assert approved == ("web",)
    assert decisions[0].approved is True


def test_existing_technology_evidence_removes_dependency_request():
    observation = Observation(
        id="observation-tech",
        asset_id="example.test",
        kind="web.technology_hint",
        value={"name": "nginx", "version": "1.25"},
        source="web",
        evidence_ids=["evidence-tech"],
    )
    scan = ScanResult(
        scan_id="assessment-evidence",
        assets=[Asset("example.test", "", "example.test")],
        observations=[observation],
        evidence=[Evidence("evidence-tech", "web", "Server: nginx/1.25")],
    )
    approved, decisions = DependencyResolver(
        built_in_registry(), approver=lambda _request: True
    ).resolve(["vuln"], scan=scan, target="example.test")
    assert approved == ()
    assert decisions[0].status == "satisfied"
    assert decisions[0].source == "existing_evidence"


def test_observation_without_scan_asset_and_evidence_does_not_satisfy_dependency():
    observation = Observation(
        id="observation-tech",
        asset_id="example.test",
        kind="web.technology_hint",
        value={"name": "nginx", "version": "1.25"},
        source="web",
    )
    approved, decisions = DependencyResolver(
        built_in_registry(), approver=lambda _request: True
    ).resolve(["vuln"], [observation])
    assert approved == ("web",)
    assert decisions[0].request.evidence_status == "invalid"


def _generic_module(name, calls):
    class GenericModule:
        version = "test"
        description = f"fixture {name}"
        category = "fixture"

        def __init__(self):
            self.name = name

        def run(self, _target, _scope, *, timeout):
            calls.append((name, timeout))
            return ScanResult()

    return GenericModule()


def test_new_module_transitive_dependencies_are_registry_driven_and_unique():
    calls = []
    registry = ModuleRegistry()
    leaf = _generic_module("fixture.leaf", calls)
    middle = _generic_module("fixture.middle", calls)
    root = _generic_module("fixture.root", calls)
    registry.register(leaf, aliases=("leaf",))
    registry.register(
        middle,
        metadata=ModuleMetadata(
            middle.name, middle.version, middle.description,
            dependencies=("fixture.leaf",),
        ),
        aliases=("middle",),
    )
    registry.register(
        root,
        metadata=ModuleMetadata(
            root.name, root.version, root.description,
            dependencies=("fixture.middle",),
        ),
        aliases=("root",),
    )
    approvals = []
    plan = DependencyResolver(
        registry,
        approver=lambda request: approvals.append(request.required_module) or True,
    ).plan(["root"])

    assert plan.execution_order == ("leaf", "middle", "root")
    assert approvals == ["fixture.middle", "fixture.leaf"]
    assert len(set(plan.execution_order)) == len(plan.execution_order)


def test_selected_dependency_is_not_requested_again_and_shared_dependency_is_unique():
    calls = []
    registry = ModuleRegistry()
    shared = _generic_module("fixture.shared", calls)
    left = _generic_module("fixture.left", calls)
    right = _generic_module("fixture.right", calls)
    registry.register(shared, aliases=("shared",))
    for module in (left, right):
        registry.register(
            module,
            metadata=ModuleMetadata(
                module.name,
                module.version,
                module.description,
                dependencies=("fixture.shared",),
            ),
            aliases=(module.name.rsplit(".", 1)[-1],),
        )
    asked = []
    plan = DependencyResolver(
        registry,
        approver=lambda request: asked.append(request.required_module) or True,
    ).plan(["left", "right", "shared"])

    assert plan.execution_order == ("shared", "left", "right")
    assert asked == []
    assert sum(alias == "shared" for alias in plan.execution_order) == 1

    asked.clear()
    unselected = DependencyResolver(
        registry,
        approver=lambda request: asked.append(request.required_module) or True,
    ).plan(["left", "right"])
    assert unselected.execution_order == ("shared", "left", "right")
    assert asked == ["fixture.shared"]


def test_dependency_decision_sources_and_blocked_module_plan():
    registry = built_in_registry()
    denied = DependencyResolver(registry).plan(["vuln"])
    assert denied.decisions[0].source == "non_interactive_default"
    assert denied.blocked_modules == ("vuln",)
    assert "vuln" not in denied.execution_order

    explicitly_approved = DependencyResolver(
        registry, approver=lambda _request: True
    ).plan(["vuln"])
    assert explicitly_approved.decisions[0].source == "explicit_approval"
    assert explicitly_approved.execution_order == ("web", "vuln")

    interactive = DependencyResolver(
        registry,
        approver=lambda _request: ApprovalResponse(True, "interactive"),
    ).plan(["vuln"])
    assert interactive.decisions[0].source == "interactive"


def test_evidence_satisfaction_is_evaluated_per_requesting_module():
    class Provider:
        name = "fixture.provider"
        version = "test"
        description = "provider"

    class Consumer:
        version = "test"
        description = "consumer"
        category = "fixture"

        def __init__(self, name):
            self.name = name

    registry = ModuleRegistry()
    registry.register(
        Provider(),
        metadata=ModuleMetadata(
            "fixture.provider",
            "test",
            "provider",
            provided_outputs=("one", "two"),
        ),
        aliases=("provider",),
    )
    requirements = {
        "fixture.left": ("one", "fixture.left_fact"),
        "fixture.right": ("two", "fixture.right_fact"),
    }
    for name, (output, kind) in requirements.items():
        module = Consumer(name)
        registry.register(
            module,
            metadata=ModuleMetadata(
                name,
                module.version,
                module.description,
                dependencies=("fixture.provider",),
                evidence_requirements=(
                    EvidenceRequirement(
                        name=output,
                        provided_output=output,
                        observation_kinds=(kind,),
                        required_fields=("name",),
                    ),
                ),
            ),
            aliases=(name.rsplit(".", 1)[-1],),
        )
    evidence = Evidence("evidence-left", "fixture", "left fact")
    scan = ScanResult(
        assets=[Asset("example.test", "", "example.test")],
        observations=[
            Observation(
                "observation-left",
                "example.test",
                "fixture.left_fact",
                {"name": "left"},
                "fixture",
                evidence_ids=[evidence.id],
            )
        ],
        evidence=[evidence],
    )
    approved = []
    plan = DependencyResolver(
        registry,
        approver=lambda request: approved.append(request.required_module) or True,
    ).plan(["left", "right"], scan=scan, target="example.test")

    assert approved == ["fixture.provider"]
    assert [item.status for item in plan.decisions] == ["satisfied", "approved"]
    assert plan.execution_order == ("provider", "left", "right")


@pytest.mark.parametrize(
    ("value", "expected_status"),
    [
        ({"name": "", "version": "1.25"}, "incomplete"),
        ({"name": "nginx"}, "incomplete"),
        ({"name": 123, "version": "1.25"}, "invalid"),
        ({"name": "nginx", "version": "latest"}, "invalid"),
    ],
)
def test_incomplete_or_invalid_technology_evidence_does_not_satisfy_dependency(
    value, expected_status
):
    observation = Observation(
        id="observation-tech",
        asset_id="example.test",
        kind="web.technology_hint",
        value=value,
        source="web",
        evidence_ids=["evidence-tech"],
    )
    scan = ScanResult(
        assets=[Asset("example.test", "", "example.test")],
        observations=[observation],
        evidence=[Evidence("evidence-tech", "web", "fixture")],
    )
    plan = DependencyResolver(
        built_in_registry(), approver=lambda _request: False
    ).plan(["vuln"], scan=scan, target="example.test")
    assert plan.decisions[0].request.evidence_status == expected_status


@pytest.mark.parametrize(
    ("asset_id", "scope_entries"),
    [
        ("other.test", ["example.test"]),
        ("example.test", ["192.0.2.0/24"]),
    ],
)
def test_evidence_from_another_asset_or_outside_scope_is_rejected(
    asset_id, scope_entries
):
    observation = Observation(
        id="observation-tech",
        asset_id=asset_id,
        kind="web.technology_hint",
        value={"name": "nginx", "version": "1.25"},
        source="web",
        evidence_ids=["evidence-tech"],
    )
    scan = ScanResult(
        assets=[Asset(asset_id, "", asset_id)],
        observations=[observation],
        evidence=[Evidence("evidence-tech", "web", "fixture")],
    )
    plan = DependencyResolver(
        built_in_registry(), approver=lambda _request: False
    ).plan(
        ["vuln"],
        scan=scan,
        target="example.test",
        scope=ScopeManager(scope_entries),
    )
    assert plan.decisions[0].request.evidence_status == "invalid"


def test_orchestrator_executes_newly_registered_dependency_modules_once(tmp_path):
    from reconforge.core.orchestrator import AssessmentOrchestrator
    from reconforge.storage.database import Database

    calls = []
    registry = ModuleRegistry()
    dependency = _generic_module("fixture.dependency", calls)
    requester = _generic_module("fixture.requester", calls)
    registry.register(dependency, aliases=("dependency",))
    registry.register(
        requester,
        metadata=ModuleMetadata(
            requester.name,
            requester.version,
            requester.description,
            dependencies=("fixture.dependency",),
        ),
        aliases=("requester",),
    )
    result = AssessmentOrchestrator(
        Database(tmp_path / "generic.sqlite"),
        tmp_path / "reports",
        registry=registry,
        dependency_approver=lambda _request: True,
    ).run("example.test", ["requester"])

    assert [name for name, _timeout in calls] == [
        "fixture.dependency",
        "fixture.requester",
    ]
    assert result.metadata["approved_dependency_modules"] == ["dependency"]


@pytest.mark.parametrize("provide_evidence", [True, False])
def test_requesting_module_runs_only_after_its_evidence_contract_is_met(
    tmp_path, provide_evidence
):
    from reconforge.core.orchestrator import AssessmentOrchestrator
    from reconforge.storage.database import Database

    calls = []

    class Provider:
        name = "fixture.provider"
        version = "test"
        description = "evidence provider"

        def run(self, _target, _scope, *, timeout):
            calls.append("provider")
            if not provide_evidence:
                return ScanResult()
            evidence = Evidence("evidence-fact", "fixture", "observed fixture")
            return ScanResult(
                assets=[Asset("example.test", "", "example.test")],
                observations=[
                    Observation(
                        "observation-fact",
                        "example.test",
                        "fixture.fact",
                        {"name": "fixture"},
                        "fixture",
                        evidence_ids=[evidence.id],
                    )
                ],
                evidence=[evidence],
            )

    class Requester:
        name = "fixture.requester"
        version = "test"
        description = "evidence consumer"

        def run(self, _target, _scope, *, timeout):
            calls.append("requester")
            return ScanResult()

    registry = ModuleRegistry()
    registry.register(
        Provider(),
        metadata=ModuleMetadata(
            "fixture.provider",
            "test",
            "evidence provider",
            provided_outputs=("facts",),
        ),
        aliases=("provider",),
    )
    registry.register(
        Requester(),
        metadata=ModuleMetadata(
            "fixture.requester",
            "test",
            "evidence consumer",
            dependencies=("fixture.provider",),
            evidence_requirements=(
                EvidenceRequirement(
                    "fact_name",
                    "facts",
                    ("fixture.fact",),
                    ("name",),
                    text_fields=("name",),
                ),
            ),
        ),
        aliases=("requester",),
    )
    result = AssessmentOrchestrator(
        Database(tmp_path / f"evidence-{provide_evidence}.sqlite"),
        tmp_path / "reports",
        registry=registry,
        dependency_approver=lambda _request: True,
    ).run("example.test", ["requester"])

    requester_result = next(
        item for item in result.module_results if item.module == "requester"
    )
    assert calls == (
        ["provider", "requester"] if provide_evidence else ["provider"]
    )
    assert requester_result.status == (
        "completed" if provide_evidence else "skipped"
    )
    if not provide_evidence:
        from reconforge.reporter import generate_report
        from reconforge.reporting.html import generate_html_report

        assert "Required dependency evidence is missing" in generate_report(result)
        assert "Required dependency evidence is missing" in generate_html_report(result)


def test_missing_and_disabled_dependencies_are_not_approved_or_executed():
    class Requester:
        name = "fixture.requester"
        version = "test"
        description = "requester"

    missing_registry = ModuleRegistry()
    missing_registry.register(
        Requester(),
        metadata=ModuleMetadata(
            "fixture.requester",
            "test",
            "requester",
            dependencies=("fixture.missing",),
        ),
        aliases=("requester",),
    )
    missing = DependencyResolver(missing_registry).plan(["requester"])
    assert missing.decisions[0].status == "unavailable"
    assert missing.decisions[0].source == "registry"
    assert missing.execution_order == ()

    registry = ModuleRegistry()
    dependency = _generic_module("fixture.dependency", [])
    requester = _generic_module("fixture.requester", [])
    registry.register(dependency, enabled=False, aliases=("dependency",))
    registry.register(
        requester,
        metadata=ModuleMetadata(
            requester.name,
            requester.version,
            requester.description,
            dependencies=("fixture.dependency",),
        ),
        aliases=("requester",),
    )
    disabled = DependencyResolver(registry).plan(["requester"])
    assert disabled.decisions[0].status == "disabled"
    assert disabled.decisions[0].source == "registry"
    assert disabled.execution_order == ()


def test_multiple_dependencies_resolve_in_registration_order():
    calls = []
    registry = ModuleRegistry()
    dependencies = [
        _generic_module("fixture.first", calls),
        _generic_module("fixture.second", calls),
    ]
    for module in dependencies:
        registry.register(module, aliases=(module.name.rsplit(".", 1)[-1],))
    root = _generic_module("fixture.root", calls)
    registry.register(
        root,
        metadata=ModuleMetadata(
            root.name,
            root.version,
            root.description,
            dependencies=("fixture.first", "fixture.second"),
        ),
        aliases=("root",),
    )
    plan = DependencyResolver(
        registry, approver=lambda _request: True
    ).plan(["root"])
    assert plan.execution_order == ("first", "second", "root")


def test_execution_scheduler_bounds_concurrency_and_serializes_serial_modules(
    tmp_path,
):
    from reconforge.core.orchestrator import AssessmentOrchestrator
    from reconforge.storage.database import Database

    lock = threading.Lock()
    state = {"active": 0, "max_active": 0, "calls": {}, "serial_overlap": 0}
    registry = ModuleRegistry()

    class ConcurrentModule:
        version = "test"
        description = "concurrency fixture"
        category = "fixture"

        def __init__(self, name):
            self.name = name

        def run(self, _target, _scope, *, timeout):
            with lock:
                state["active"] += 1
                state["max_active"] = max(state["max_active"], state["active"])
                state["calls"][self.name] = state["calls"].get(self.name, 0) + 1
                if self.name == "fixture.serial" and state["active"] != 1:
                    state["serial_overlap"] += 1
            time.sleep(min(timeout / 1000, 0.04))
            with lock:
                state["active"] -= 1
            return ScanResult()

    names = (
        "fixture.first",
        "fixture.second",
        "fixture.serial",
        "fixture.fourth",
        "fixture.fifth",
        "fixture.sixth",
    )
    for name in names:
        module = ConcurrentModule(name)
        metadata = ModuleMetadata(
            name,
            module.version,
            module.description,
            execution_mode="serial" if name.endswith(".serial") else "active",
        )
        registry.register(
            module,
            metadata=metadata,
            aliases=(name.rsplit(".", 1)[-1],),
        )

    result = AssessmentOrchestrator(
        Database(tmp_path / "concurrency.sqlite"),
        tmp_path / "reports",
        registry=registry,
    ).run("example.test", [name.rsplit(".", 1)[-1] for name in names])

    assert result.status == "completed"
    assert state["calls"] == {name: 1 for name in names}
    assert 1 < state["max_active"] <= 4
    assert state["serial_overlap"] == 0

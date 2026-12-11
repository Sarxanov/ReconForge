import pytest

from reconforge.core.dependencies import DependencyResolver
from reconforge.core.models import Observation
from reconforge.core.registry import ModuleMetadata, ModuleRegistry, built_in_registry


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
        asset_id="web:example.test:443",
        kind="web.technology_hint",
        value={"name": "nginx", "version": "1.25"},
        source="web",
    )
    approved, decisions = DependencyResolver(
        built_in_registry(), approver=lambda _request: True
    ).resolve(["vuln"], [observation])
    assert approved == ()
    assert decisions == ()

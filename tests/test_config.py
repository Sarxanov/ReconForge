from pathlib import Path

import pytest

from reconforge.config import Config
from reconforge.core.exceptions import ConfigurationError, ScopeError
from reconforge.core.scope import ScopeManager


def test_defaults_and_private_non_overwriting_init(tmp_path: Path):
    config_path = tmp_path / "config.ini"
    config = Config.load(config_path)
    assert config.targets == ("127.0.0.1",)
    assert config.require_confirmation
    assert config.network_scan_timeout == 600
    config.initialize_file()
    assert config_path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        config.initialize_file()
    loaded = Config.load(config_path)
    assert loaded.targets == ("127.0.0.1",)
    assert loaded.network_scan_timeout == 600


def test_network_scan_timeout_is_configurable_and_bounded(tmp_path: Path):
    config_path = tmp_path / "config.ini"
    config_path.write_text("[network.scan]\ntimeout = 900\n")

    assert Config.load(config_path).network_scan_timeout == 900

    config_path.write_text("[network.scan]\ntimeout = 3601\n")
    with pytest.raises(ConfigurationError, match="network.scan timeout"):
        Config.load(config_path)


def test_rejects_invalid_scope_and_disabled_confirmation(tmp_path: Path):
    invalid = tmp_path / "bad.ini"
    invalid.write_text("[scope]\ntargets = not a valid target ???\n")
    with pytest.raises(ConfigurationError):
        Config.load(invalid)
    config = tmp_path / "no-confirm.ini"
    config.write_text("[scope]\ntargets = 127.0.0.1\nrequire_confirmation = false\n")
    with pytest.raises(ConfigurationError, match="require_confirmation"):
        Config.load(config)


def test_scope_manager_is_persistent_and_validates_its_resolved_targets(tmp_path: Path):
    config = Config(path=tmp_path / "config.ini", targets=("127.0.0.1",))

    assert config.scope is config.scope
    resolved = config.scope.resolve_target("127.0.0.1")
    config.scope.validate_resolved(resolved)


def test_persistent_scope_still_rejects_unauthorized_targets(tmp_path: Path):
    config = Config(path=tmp_path / "config.ini", targets=("127.0.0.1",))

    with pytest.raises(ScopeError, match="outside configured scope"):
        config.scope.resolve_target("198.51.100.10")


def test_persistent_scope_rejects_out_of_scope_dns_answers(
    tmp_path: Path, monkeypatch
):
    config = Config(path=tmp_path / "config.ini", targets=("192.0.2.0/24",))
    monkeypatch.setattr(
        ScopeManager,
        "resolve",
        staticmethod(lambda _hostname: {"198.51.100.10"}),
    )

    with pytest.raises(ScopeError, match="outside configured scope"):
        config.scope.resolve_target("service.example.test")

from pathlib import Path

import pytest

from reconforge.config import Config
from reconforge.core.exceptions import ConfigurationError


def test_defaults_and_private_non_overwriting_init(tmp_path: Path):
    config_path = tmp_path / "config.ini"
    config = Config.load(config_path)
    assert config.targets == ("127.0.0.1",)
    assert config.require_confirmation
    config.initialize_file()
    assert config_path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        config.initialize_file()
    assert Config.load(config_path).targets == ("127.0.0.1",)


def test_rejects_invalid_scope_and_disabled_confirmation(tmp_path: Path):
    invalid = tmp_path / "bad.ini"
    invalid.write_text("[scope]\ntargets = not a valid target ???\n")
    with pytest.raises(ConfigurationError):
        Config.load(invalid)
    config = tmp_path / "no-confirm.ini"
    config.write_text("[scope]\ntargets = 127.0.0.1\nrequire_confirmation = false\n")
    with pytest.raises(ConfigurationError, match="require_confirmation"):
        Config.load(config)

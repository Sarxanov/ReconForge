"""Validated INI configuration with safe, non-overwriting initialization."""

from __future__ import annotations

import configparser
import os
from pathlib import Path

from .core.exceptions import ConfigurationError
from .core.scope import ScopeManager


DEFAULT_CONFIG_PATH = Path.home() / ".config" / "reconforge" / "config.ini"
DEFAULT_TARGETS = ("127.0.0.1",)


class Config:
    """Application configuration values."""

    def __init__(
        self,
        *,
        path: Path,
        targets: tuple[str, ...] = DEFAULT_TARGETS,
        require_confirmation: bool = True,
        output_directory: str = "reports",
        database_path: Path | None = None,
        network_enabled: bool = True,
        web_enabled: bool = True,
    ) -> None:
        self.path = path
        self.targets = targets
        self.require_confirmation = require_confirmation
        self.output_directory = output_directory
        self.database_path = database_path or (
            Path.home() / ".local" / "share" / "reconforge" / "history.sqlite3"
        )
        self.network_enabled = network_enabled
        self.web_enabled = web_enabled
        ScopeManager(list(targets), require_confirmation=require_confirmation)
        if not require_confirmation:
            raise ConfigurationError("require_confirmation must remain enabled for active operations")
        if not output_directory.strip():
            raise ConfigurationError("output_directory must not be empty")

    @property
    def scope(self) -> ScopeManager:
        return ScopeManager(list(self.targets), self.require_confirmation)

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Config":
        config_path = Path(path).expanduser() if path else DEFAULT_CONFIG_PATH
        parser = configparser.ConfigParser()
        if not config_path.exists():
            return cls(path=config_path)
        for section in ("general", "scope", "network", "web"):
            parser.add_section(section)
        try:
            with config_path.open(encoding="utf-8") as file:
                parser.read_file(file)
            general = parser["general"]
            scope = parser["scope"]
            network = parser["network"]
            web = parser["web"]
            targets = tuple(
                item.strip() for item in scope.get("targets", "127.0.0.1").split(",")
                if item.strip()
            )
            db_value = general.get("database_path", "").strip()
            return cls(
                path=config_path,
                targets=targets,
                require_confirmation=scope.getboolean("require_confirmation", True),
                output_directory=general.get("output_directory", "reports").strip(),
                database_path=Path(db_value).expanduser() if db_value else None,
                network_enabled=network.getboolean("enabled", True),
                web_enabled=web.getboolean("enabled", True),
            )
        except (OSError, configparser.Error, ValueError, KeyError) as exc:
            raise ConfigurationError(f"Unable to load configuration {config_path}: {exc}") from exc

    @staticmethod
    def template() -> str:
        return (
            "[general]\n"
            "output_directory = reports\n"
            "# Optional; defaults to ~/.local/share/reconforge/history.sqlite3\n"
            "# database_path = ~/.local/share/reconforge/history.sqlite3\n\n"
            "[scope]\n"
            "targets = 127.0.0.1\n"
            "require_confirmation = true\n\n"
            "[network]\n"
            "enabled = true\n\n"
            "[web]\n"
            "enabled = true\n"
        )

    def initialize_file(self) -> Path:
        """Create a private config file without replacing existing content."""
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise FileExistsError(f"Configuration already exists: {self.path}") from None
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            file.write(self.template())
        return self.path

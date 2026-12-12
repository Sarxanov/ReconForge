"""Validated INI configuration with safe, non-overwriting initialization."""

from __future__ import annotations

import configparser
import math
import os
from dataclasses import dataclass
from pathlib import Path

from .core.exceptions import ConfigurationError
from .core.scope import ScopeManager

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "reconforge" / "config.ini"
DEFAULT_TARGETS = ("127.0.0.1",)


@dataclass(frozen=True)
class ToolSettings:
    timeout: float = 60.0
    threads: int = 5
    rate_limit: int = 10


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
        network_scan_timeout: int = 600,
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
        self.network_scan_timeout = network_scan_timeout
        self._scope = ScopeManager(
            list(targets), require_confirmation=require_confirmation
        )
        if not require_confirmation:
            raise ConfigurationError("require_confirmation must remain enabled for active operations")
        if not output_directory.strip():
            raise ConfigurationError("output_directory must not be empty")
        if not 0 < network_scan_timeout <= 3600:
            raise ConfigurationError(
                "network.scan timeout must be greater than zero and at most 3600 seconds"
            )

    @property
    def scope(self) -> ScopeManager:
        return self._scope

    @classmethod
    def load(cls, path: str | Path | None = None) -> Config:
        config_path = Path(path).expanduser() if path else DEFAULT_CONFIG_PATH
        parser = configparser.ConfigParser()
        if not config_path.exists():
            return cls(path=config_path)
        try:
            with config_path.open(encoding="utf-8") as file:
                parser.read_file(file)
            targets = tuple(
                item.strip()
                for item in parser.get("scope", "targets", fallback="127.0.0.1").split(",")
                if item.strip()
            )
            db_value = parser.get("general", "database_path", fallback="").strip()
            return cls(
                path=config_path,
                targets=targets,
                require_confirmation=parser.getboolean(
                    "scope", "require_confirmation", fallback=True
                ),
                output_directory=parser.get(
                    "general", "output_directory", fallback="reports"
                ).strip(),
                database_path=Path(db_value).expanduser() if db_value else None,
                network_enabled=parser.getboolean(
                    "network", "enabled", fallback=True
                ),
                web_enabled=parser.getboolean("web", "enabled", fallback=True),
                network_scan_timeout=parser.getint(
                    "network.scan", "timeout", fallback=600
                ),
            )
        except (OSError, configparser.Error, ValueError, KeyError) as exc:
            raise ConfigurationError(f"Unable to load configuration {config_path}: {exc}") from exc

    @classmethod
    def load_network_scan_timeout(cls, path: str | Path | None = None) -> int:
        """Read only the Nmap module timeout, ignoring legacy scope settings."""
        config_path = Path(path).expanduser() if path else DEFAULT_CONFIG_PATH
        if not config_path.exists():
            return 600
        parser = configparser.ConfigParser()
        try:
            with config_path.open(encoding="utf-8") as file:
                parser.read_file(file)
            timeout = parser.getint("network.scan", "timeout", fallback=600)
        except (OSError, configparser.Error, ValueError) as exc:
            raise ConfigurationError(
                f"Unable to load Nmap timeout from {config_path}: {exc}"
            ) from exc
        if not 0 < timeout <= 3600:
            raise ConfigurationError(
                "network.scan timeout must be greater than zero and at most 3600 seconds"
            )
        return timeout

    @staticmethod
    def load_tool_settings(
        name: str, path: str | Path | None = None
    ) -> ToolSettings:
        """Load bounded defaults for one optional external tool."""
        if not name or not all(char.isalnum() or char in "-_" for char in name):
            raise ConfigurationError("Tool name contains unsupported characters")
        config_path = Path(path).expanduser() if path else DEFAULT_CONFIG_PATH
        parser = configparser.ConfigParser()
        if config_path.exists():
            try:
                with config_path.open(encoding="utf-8") as file:
                    parser.read_file(file)
            except (OSError, configparser.Error) as exc:
                raise ConfigurationError(
                    f"Unable to load tool settings from {config_path}: {exc}"
                ) from exc
        section = f"tool.{name.lower()}"
        defaults = {
            "crtsh": ToolSettings(timeout=10.0),
            "subfinder": ToolSettings(timeout=60.0),
            "theharvester": ToolSettings(timeout=120.0, threads=2),
            "dnsx": ToolSettings(timeout=30.0),
        }.get(name.lower(), ToolSettings())
        try:
            settings = ToolSettings(
                timeout=parser.getfloat(section, "timeout", fallback=defaults.timeout),
                threads=parser.getint(section, "threads", fallback=defaults.threads),
                rate_limit=parser.getint(
                    section, "rate_limit", fallback=defaults.rate_limit
                ),
            )
        except (configparser.Error, ValueError) as exc:
            raise ConfigurationError(
                f"Invalid settings in [{section}]: {exc}"
            ) from exc
        if not math.isfinite(settings.timeout) or not 0 < settings.timeout <= 3600:
            raise ConfigurationError(
                f"[{section}] timeout must be greater than zero and at most 3600 seconds"
            )
        if not 1 <= settings.threads <= 100:
            raise ConfigurationError(f"[{section}] threads must be between 1 and 100")
        if not 1 <= settings.rate_limit <= 1000:
            raise ConfigurationError(
                f"[{section}] rate_limit must be between 1 and 1000"
            )
        return settings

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
            "enabled = true\n\n"
            "[network.scan]\n"
            "timeout = 600\n\n"
            "[tool.crtsh]\n"
            "timeout = 10\n\n"
            "[tool.subfinder]\n"
            "timeout = 60\n"
            "rate_limit = 10\n\n"
            "[tool.theharvester]\n"
            "timeout = 120\n"
            "threads = 2\n\n"
            "[tool.dnsx]\n"
            "timeout = 30\n"
            "threads = 5\n"
            "rate_limit = 10\n"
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

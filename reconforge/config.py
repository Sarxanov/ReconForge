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


@dataclass(frozen=True)
class KatanaSettings:
    timeout: float = 60.0
    threads: int = 5
    rate_limit: int = 10
    depth: int = 2
    time_limit: int = 30


@dataclass(frozen=True)
class FfufSettings:
    timeout: float = 60.0
    threads: int = 5
    rate_limit: int = 10
    wordlist: str = ""
    filter_codes: str = "404"
    filter_size: str = ""
    filter_words: str = ""
    filter_lines: str = ""
    auto_calibrate: bool = False


_NUCLEI_ALLOWED_SEVERITIES = frozenset(
    {"info", "low", "medium", "high", "critical", "unknown"}
)
_NUCLEI_FORCED_EXCLUDE_TAGS = ("dos", "fuzz", "intrusive")


@dataclass(frozen=True)
class NucleiSettings:
    timeout: float = 120.0
    threads: int = 5
    rate_limit: int = 10
    severity: str = "medium,high,critical"
    exclude_tags: str = "dos,fuzz,intrusive"
    disable_update_check: bool = True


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
    def _read_ini(path: str | Path | None = None) -> configparser.ConfigParser:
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
        return parser

    @staticmethod
    def load_tool_settings(
        name: str, path: str | Path | None = None
    ) -> ToolSettings:
        """Load bounded defaults for one optional external tool."""
        if not name or not all(char.isalnum() or char in "-_" for char in name):
            raise ConfigurationError("Tool name contains unsupported characters")
        parser = Config._read_ini(path)
        section = f"tool.{name.lower()}"
        defaults = {
            "crtsh": ToolSettings(timeout=10.0),
            "subfinder": ToolSettings(timeout=60.0),
            "theharvester": ToolSettings(timeout=120.0, threads=2),
            "dnsx": ToolSettings(timeout=30.0),
            "httpx": ToolSettings(timeout=30.0, threads=5, rate_limit=10),
            "katana": ToolSettings(timeout=60.0, threads=5, rate_limit=10),
            "ffuf": ToolSettings(timeout=60.0, threads=5, rate_limit=10),
            "nuclei": ToolSettings(timeout=120.0, threads=5, rate_limit=10),
            "searchsploit": ToolSettings(timeout=30.0, threads=1, rate_limit=10),
            "nmap_vuln": ToolSettings(
                timeout=float(Config.load_network_scan_timeout(path)),
                threads=1,
                rate_limit=10,
            ),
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
    def load_katana_settings(path: str | Path | None = None) -> KatanaSettings:
        """Load bounded settings for ProjectDiscovery katana from [tool.katana]."""
        base = Config.load_tool_settings("katana", path)
        parser = Config._read_ini(path)
        section = "tool.katana"
        try:
            depth = parser.getint(section, "depth", fallback=2)
            if parser.has_option(section, "time_limit"):
                time_limit = parser.getint(section, "time_limit")
            elif parser.has_option(section, "crawl_duration"):
                time_limit = parser.getint(section, "crawl_duration")
            else:
                time_limit = min(30, max(1, round(base.timeout)))
        except (configparser.Error, ValueError) as exc:
            raise ConfigurationError(
                f"Invalid settings in [{section}]: {exc}"
            ) from exc
        if not 1 <= depth <= 10:
            raise ConfigurationError(f"[{section}] depth must be between 1 and 10")
        if not 1 <= time_limit <= 3600:
            raise ConfigurationError(
                f"[{section}] time_limit must be between 1 and 3600 seconds"
            )
        return KatanaSettings(
            timeout=base.timeout,
            threads=base.threads,
            rate_limit=base.rate_limit,
            depth=depth,
            time_limit=time_limit,
        )

    @staticmethod
    def load_ffuf_settings(path: str | Path | None = None) -> FfufSettings:
        """Load bounded settings for ffuf from [tool.ffuf]."""
        base = Config.load_tool_settings("ffuf", path)
        parser = Config._read_ini(path)
        section = "tool.ffuf"
        try:
            raw_wordlist = parser.get(section, "wordlist", fallback="").strip()
            filter_codes = _normalize_int_csv(
                parser.get(section, "filter_codes", fallback="404"),
                section=section,
                option="filter_codes",
                minimum=100,
                maximum=599,
            )
            filter_size = _normalize_int_csv(
                parser.get(section, "filter_size", fallback=""),
                section=section,
                option="filter_size",
                minimum=0,
                maximum=100_000_000,
            )
            filter_words = _normalize_int_csv(
                parser.get(section, "filter_words", fallback=""),
                section=section,
                option="filter_words",
                minimum=0,
                maximum=10_000_000,
            )
            filter_lines = _normalize_int_csv(
                parser.get(section, "filter_lines", fallback=""),
                section=section,
                option="filter_lines",
                minimum=0,
                maximum=10_000_000,
            )
            auto_calibrate = parser.getboolean(
                section, "auto_calibrate", fallback=False
            )
        except (configparser.Error, ValueError) as exc:
            raise ConfigurationError(
                f"Invalid settings in [{section}]: {exc}"
            ) from exc
        wordlist = ""
        if raw_wordlist:
            if "\0" in raw_wordlist or raw_wordlist.startswith("-"):
                raise ConfigurationError(
                    f"[{section}] wordlist must be a valid file path"
                )
            wordlist = str(Path(raw_wordlist).expanduser())
        return FfufSettings(
            timeout=base.timeout,
            threads=base.threads,
            rate_limit=base.rate_limit,
            wordlist=wordlist,
            filter_codes=filter_codes,
            filter_size=filter_size,
            filter_words=filter_words,
            filter_lines=filter_lines,
            auto_calibrate=auto_calibrate,
        )

    @staticmethod
    def load_nuclei_settings(path: str | Path | None = None) -> NucleiSettings:
        """Load bounded safe defaults for ProjectDiscovery nuclei from [tool.nuclei]."""
        base = Config.load_tool_settings("nuclei", path)
        parser = Config._read_ini(path)
        section = "tool.nuclei"
        try:
            raw_severity = parser.get(
                section, "severity", fallback="medium,high,critical"
            )
            raw_exclude = parser.get(
                section, "exclude_tags", fallback="dos,fuzz,intrusive"
            )
            disable_update_check = parser.getboolean(
                section, "disable_update_check", fallback=True
            )
        except (configparser.Error, ValueError) as exc:
            raise ConfigurationError(
                f"Invalid settings in [{section}]: {exc}"
            ) from exc

        severity_tokens = [
            item.strip().lower() for item in raw_severity.split(",") if item.strip()
        ]
        if not severity_tokens:
            raise ConfigurationError(
                f"[{section}] severity must specify at least one severity level"
            )
        invalid_severities = [
            item for item in severity_tokens if item not in _NUCLEI_ALLOWED_SEVERITIES
        ]
        if invalid_severities:
            raise ConfigurationError(
                f"[{section}] unsupported nuclei severity value(s): "
                + ", ".join(invalid_severities)
            )
        severity = ",".join(dict.fromkeys(severity_tokens))

        user_tags = [
            item.strip().lower() for item in raw_exclude.split(",") if item.strip()
        ]
        for tag in user_tags:
            if tag.startswith("-") or not all(
                char.isalnum() or char in "-_" for char in tag
            ):
                raise ConfigurationError(
                    f"[{section}] exclude_tags contains invalid tag: {tag}"
                )
        exclude_tags = ",".join(
            dict.fromkeys([*_NUCLEI_FORCED_EXCLUDE_TAGS, *user_tags])
        )
        if not disable_update_check:
            raise ConfigurationError(
                f"[{section}] disable_update_check must remain enabled (no automatic template updates)"
            )
        return NucleiSettings(
            timeout=base.timeout,
            threads=base.threads,
            rate_limit=base.rate_limit,
            severity=severity,
            exclude_tags=exclude_tags,
            disable_update_check=True,
        )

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
            "rate_limit = 10\n\n"
            "[tool.httpx]\n"
            "timeout = 30\n"
            "threads = 5\n"
            "rate_limit = 10\n\n"
            "[tool.katana]\n"
            "timeout = 60\n"
            "threads = 5\n"
            "rate_limit = 10\n"
            "depth = 2\n"
            "time_limit = 30\n\n"
            "[tool.ffuf]\n"
            "timeout = 60\n"
            "threads = 5\n"
            "rate_limit = 10\n"
            "# wordlist = /usr/share/wordlists/dirb/common.txt\n"
            "filter_codes = 404\n\n"
            "[tool.nuclei]\n"
            "timeout = 120\n"
            "threads = 5\n"
            "rate_limit = 10\n"
            "severity = medium,high,critical\n"
            "exclude_tags = dos,fuzz,intrusive\n"
            "disable_update_check = true\n\n"
            "[tool.searchsploit]\n"
            "timeout = 30\n\n"
            "[tool.nmap_vuln]\n"
            "timeout = 600\n"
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


def _normalize_int_csv(
    raw: str,
    *,
    section: str,
    option: str,
    minimum: int,
    maximum: int,
) -> str:
    items = [part.strip() for part in raw.split(",") if part.strip()]
    if not items:
        return ""
    validated: list[str] = []
    for item in items:
        try:
            value = int(item)
        except ValueError as exc:
            raise ConfigurationError(
                f"[{section}] {option} must contain comma-separated integers"
            ) from exc
        if not minimum <= value <= maximum:
            raise ConfigurationError(
                f"[{section}] {option} values must be between {minimum} and {maximum}"
            )
        validated.append(str(value))
    return ",".join(dict.fromkeys(validated))

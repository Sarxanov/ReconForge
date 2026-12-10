"""Safe subprocess adapter for conservative Nmap service scans."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_network
from pathlib import Path
import shutil
import subprocess

from ..core.scope import ScopeManager
from ..nmap_parser import ScanResult, parse_nmap_xml_content


class NmapError(RuntimeError):
    """Nmap is missing or did not complete successfully."""


@dataclass(frozen=True)
class NmapVersion:
    executable: str
    version: str


class NmapIntegration:
    """Invoke Nmap with a fixed, conservative argument profile."""

    def __init__(self, executable: str = "nmap") -> None:
        self.executable = shutil.which(executable) or ""

    def detect(self) -> NmapVersion:
        if not self.executable:
            raise NmapError("Nmap was not found. Install Nmap separately and retry.")
        try:
            result = subprocess.run(
                [self.executable, "--version"],
                check=True,
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise NmapError(f"Unable to detect Nmap version: {exc}") from exc
        first_line = result.stdout.splitlines()[0] if result.stdout else "Nmap version unknown"
        return NmapVersion(self.executable, first_line.strip())

    def scan(
        self,
        targets: list[str],
        scope: ScopeManager,
        *,
        confirmed: bool = False,
        timeout: float = 600.0,
    ) -> ScanResult:
        """Run service/version detection only for targets validated by scope."""
        if scope.require_confirmation and not confirmed:
            raise NmapError("Explicit confirmation is required before an active Nmap scan")
        if not targets:
            raise NmapError("At least one explicitly scoped target is required")
        if timeout <= 0 or timeout > 3600:
            raise NmapError("Scan timeout must be greater than zero and at most 3600 seconds")
        if len(targets) > 256:
            raise NmapError("A scan is limited to 256 explicit targets")
        checked = [scope.validate_target(target) for target in targets]
        address_count = 0
        for target in checked:
            try:
                network = ip_network(target, strict=False)
            except ValueError:
                address_count += 1
                continue
            if network.num_addresses > 256:
                raise NmapError(
                    f"Refusing to scan {target}: a single scan is limited to 256 addresses"
                )
            address_count += network.num_addresses
        if address_count > 256:
            raise NmapError("A scan is limited to 256 total target addresses")
        version = self.detect()
        command = [
            version.executable,
            "-sV",
            "--version-light",
            "-T3",
            "-oX",
            "-",
            *checked,
        ]
        started = datetime.now(timezone.utc).isoformat()
        try:
            completed = subprocess.run(
                command,
                check=True,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise NmapError(f"Nmap scan exceeded its {timeout:g}s timeout") from exc
        except subprocess.CalledProcessError as exc:
            detail = (exc.stderr or exc.stdout or "no diagnostic output").strip()
            raise NmapError(f"Nmap failed: {detail}") from exc
        except OSError as exc:
            raise NmapError(f"Unable to execute Nmap: {exc}") from exc
        result = parse_nmap_xml_content(completed.stdout)
        result.targets = checked
        result.start_time = started
        result.end_time = datetime.now(timezone.utc).isoformat()
        result.metadata.update({"nmap_version": version.version, "profile": "service-light"})
        return result

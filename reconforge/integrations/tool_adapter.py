"""Scope-checked, audited subprocess support for optional external tools."""

from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import subprocess
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import NoReturn

from ..config import Config, ToolSettings
from ..core.exceptions import ScopeError
from ..core.models import Evidence
from ..core.scope import ScopeManager

_SHELL_METACHARACTERS = frozenset(";|&`$><\\\"'(){}!*?[]~")
_MAX_AUDIT_OUTPUT = 32_768


class ToolAdapterError(RuntimeError):
    """Base error for invalid adapter use."""


class ToolScopeError(ToolAdapterError):
    """The requested target was not authorized by the configured scope."""


class ToolBinaryMismatchError(ToolAdapterError):
    """The discovered executable does not match the expected tool binary."""


@dataclass(frozen=True)
class ToolExecution:
    status: str
    command: tuple[str, ...]
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    error: str = ""
    evidence: Evidence | None = None
    dry_run: bool = False


@dataclass(frozen=True)
class ToolStatus:
    name: str
    installed: bool
    path: str = ""
    version: str = ""
    mode: str = "passive"
    install_hint: str = ""


class ToolAdapter:
    """Build and execute argument-list commands only for scope-authorized targets."""

    def __init__(
        self,
        name: str,
        *,
        install_hint: str,
        scope: ScopeManager,
        active: bool = False,
        authorized: bool = False,
        dry_run: bool = False,
        executable: str | None = None,
        version_args: Sequence[str] = ("--version",),
        settings: ToolSettings | None = None,
        config_path: str | Path | None = None,
    ) -> None:
        if not name or not all(char.isalnum() or char in "-_" for char in name):
            raise ValueError("Tool name contains unsupported characters")
        if not isinstance(scope, ScopeManager):
            raise TypeError("ToolAdapter requires a ScopeManager")
        self.name = name.lower()
        self.install_hint = install_hint
        self.scope = scope
        self.active = active
        self.authorized = authorized
        self.dry_run = dry_run
        self.executable_name = executable or self.name
        self.executable = shutil.which(self.executable_name) or ""
        self.version_args = tuple(version_args)
        self.settings = settings or Config.load_tool_settings(self.name, config_path)
        self.audit_evidence: list[Evidence] = []
        self._built_commands: dict[
            tuple[str, ...], tuple[str, str, bool, bool, str | None]
        ] = {}

    def is_installed(self) -> bool:
        """Return whether the configured executable is available on PATH."""
        self.executable = shutil.which(self.executable_name) or ""
        return bool(self.executable)

    def get_version(self) -> str:
        """Return the first useful version line, or raise a clear adapter error."""
        if not self.is_installed():
            raise ToolAdapterError(f"tool not installed: {self.name}")
        try:
            result = subprocess.run(
                [self.executable, *self.version_args],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
                shell=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ToolAdapterError(
                f"unable to detect {self.name} version: {exc}"
            ) from exc
        combined = "\n".join(
            part for part in (result.stdout or "", result.stderr or "") if part
        )
        first_line = next(
            (line.strip() for line in combined.splitlines() if line.strip()), ""
        )
        if result.returncode:
            raise ToolAdapterError(
                f"{self.name} version command exited with code {result.returncode}"
            )
        return first_line or "version unknown"

    def status(self) -> ToolStatus:
        """Describe installation state without failing a caller's status table."""
        if not self.is_installed():
            return ToolStatus(
                self.name,
                False,
                mode="active" if self.active else "passive",
                install_hint=self.install_hint,
            )
        try:
            version = self.get_version()
        except ToolBinaryMismatchError as exc:
            return ToolStatus(
                self.name,
                False,
                path=self.executable,
                version=f"wrong binary ({exc})",
                mode="active" if self.active else "passive",
                install_hint=self.install_hint,
            )
        except ToolAdapterError as exc:
            version = f"unknown ({exc})"
        return ToolStatus(
            self.name,
            True,
            path=self.executable,
            version=version,
            mode="active" if self.active else "passive",
            install_hint=self.install_hint,
        )

    def validate_target(self, target: str) -> tuple[str, str]:
        """Validate target syntax and scope before it can enter an argv list."""

        def reject(reason: str) -> NoReturn:
            self._record_audit(
                target=target if isinstance(target, str) else "",
                command=(),
                version="",
                decision=f"rejected: {reason}",
                status="skipped",
                error=reason,
            )
            raise ToolScopeError(reason)

        if not isinstance(target, str) or not target or target != target.strip():
            reject("target must be a non-empty, whitespace-free value")
        if target.startswith("-"):
            reject("target must not start with '-'")
        if any(
            char.isspace() or char in _SHELL_METACHARACTERS or char == "\0"
            for char in target
        ):
            reject("target contains whitespace or a shell metacharacter")
        try:
            if self.dry_run and "://" in target:
                self.scope.validate_url(target)
                validated_target = target
                addresses = []
            elif self.dry_run:
                validated_target = self.scope.validate_target(target, resolve=False)
                addresses = []
            elif self.active and "://" in target:
                self.scope.validate_url(target)
                resolved = self.scope.resolve_url(target)
                self.scope.validate_resolved(resolved)
                validated_target = target
                addresses = list(resolved.addresses)
            elif self.active:
                resolved = self.scope.resolve_target(target)
                self.scope.validate_resolved(resolved)
                validated_target = resolved.requested
                addresses = list(resolved.addresses)
            elif "://" in target:
                self.scope.validate_url(target)
                validated_target = target
                addresses = []
            else:
                validated_target = self.scope.validate_target(target, resolve=False)
                addresses = []
        except ScopeError as exc:
            self._record_audit(
                target=target,
                command=(),
                version="",
                decision=f"rejected: {exc}",
                status="skipped",
                error=str(exc),
            )
            raise ToolScopeError(f"target skipped by scope: {exc}") from exc
        if self.active and not self.authorized:
            self._record_audit(
                target=target,
                command=(),
                version="",
                decision="in_scope; active confirmation missing",
                status="skipped",
                error="--authorized confirmation is required for active tools",
            )
            raise ToolScopeError(
                "--authorized confirmation is required for active tools"
            )
        decision = json.dumps(
            {
                "decision": "authorized",
                "requested": validated_target,
                "addresses": addresses,
            },
            sort_keys=True,
        )
        return validated_target, decision

    def build_command(
        self,
        target: str | Sequence[str],
        options: Sequence[str] = (),
        *,
        stdin_targets: bool = False,
        target_flag: str | None = None,
        target_suffix: str = "",
    ) -> list[str]:
        """Build a command after validating its target and confirmation state."""
        if isinstance(target, str):
            targets = (target,)
        elif stdin_targets:
            targets = tuple(target)
        else:
            raise ToolAdapterError("multiple targets require stdin_targets=True")
        if not targets or len(targets) > 256:
            raise ToolAdapterError("target list must contain between 1 and 256 items")
        if target_flag is not None and (
            not isinstance(target_flag, str)
            or not target_flag
            or any(char.isspace() or char == "\0" for char in target_flag)
        ):
            raise ToolAdapterError("target_flag must be a non-empty option token")
        if not isinstance(target_suffix, str) or any(
            char.isspace() or char in _SHELL_METACHARACTERS or char == "\0"
            for char in target_suffix
        ):
            raise ToolAdapterError("target_suffix contains unsafe characters")
        validated_targets: list[str] = []
        decisions: list[dict[str, str]] = []
        for item in targets:
            validated, decision = self.validate_target(item)
            validated_targets.append(validated)
            decisions.append({"target": validated, "decision": decision})
        if isinstance(options, (str, bytes)):
            raise ToolAdapterError("options must be a sequence of NUL-free strings")
        option_items = tuple(options)
        if not all(
            isinstance(option, str) and "\0" not in option for option in option_items
        ):
            raise ToolAdapterError("options must be a sequence of NUL-free strings")
        executable = self.executable or self.executable_name
        command = [executable, *option_items]
        if not stdin_targets:
            formatted_target = f"{validated_targets[0]}{target_suffix}"
            if target_flag is not None:
                command.extend([target_flag, formatted_target])
            else:
                command.append(formatted_target)
        target_context = ", ".join(validated_targets)
        decision_context = json.dumps(decisions, sort_keys=True)
        expected_input = (
            "\n".join(validated_targets) + "\n" if stdin_targets else None
        )
        self._built_commands[tuple(command)] = (
            target_context,
            decision_context,
            self.dry_run,
            self.authorized,
            expected_input,
        )
        return command

    def parse(self, output: str) -> str:
        """Default parser: return captured text for tool-specific subclasses."""
        return output

    def run(
        self,
        command: Sequence[str],
        timeout: float | None = None,
        *,
        input_text: str | None = None,
    ) -> ToolExecution:
        """Run only a command produced by this adapter, without invoking a shell."""
        command_tuple = tuple(command)
        context = self._built_commands.pop(command_tuple, None)
        if context is None:
            raise ToolAdapterError("command was not built by this adapter")
        target, decision, dry_run, authorized, expected_input = context
        if input_text != expected_input:
            raise ToolAdapterError(
                "stdin targets must exactly match the targets checked by build_command"
            )
        if self.active and not authorized:
            raise ToolAdapterError(
                "--authorized confirmation is required for active tools"
            )
        effective_timeout = self.settings.timeout if timeout is None else timeout
        if (
            not isinstance(effective_timeout, (int, float))
            or not math.isfinite(effective_timeout)
            or not 0 < effective_timeout <= 3600
        ):
            raise ToolAdapterError(
                "timeout must be finite and between 0 and 3600 seconds"
            )
        if dry_run:
            evidence = self._record_audit(
                target=target,
                command=command_tuple,
                version="not queried",
                decision=decision,
                status="dry-run",
            )
            print(json.dumps(list(command_tuple), ensure_ascii=True))
            return ToolExecution(
                "skipped",
                command_tuple,
                error="dry-run requested; command not executed",
                evidence=evidence,
                dry_run=True,
            )
        if not self.is_installed():
            error = f"tool not installed: {self.name}"
            evidence = self._record_audit(
                target=target,
                command=command_tuple,
                version="",
                decision=decision,
                status="skipped",
                error=error,
            )
            return ToolExecution(
                "skipped", command_tuple, error=error, evidence=evidence
            )
        try:
            version = self.get_version()
        except ToolBinaryMismatchError as exc:
            error = str(exc)
            evidence = self._record_audit(
                target=target,
                command=command_tuple,
                version="",
                decision=decision,
                status="skipped",
                error=error,
            )
            return ToolExecution(
                "skipped", command_tuple, error=error, evidence=evidence
            )
        except ToolAdapterError:
            version = "unknown"
        try:
            result = subprocess.run(
                list(command_tuple),
                check=False,
                capture_output=True,
                text=True,
                timeout=effective_timeout,
                shell=False,
                input=input_text,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = _as_text(exc.stdout)
            stderr = _as_text(exc.stderr)
            error = f"{self.name} exceeded {effective_timeout:g}s timeout"
            evidence = self._record_audit(
                target=target,
                command=command_tuple,
                version=version,
                decision=decision,
                status="failed",
                stdout=stdout,
                stderr=stderr,
                error=error,
            )
            return ToolExecution(
                "failed",
                command_tuple,
                stdout=stdout,
                stderr=stderr,
                error=error,
                evidence=evidence,
            )
        except OSError as exc:
            error = f"unable to execute {self.name}: {exc}"
            evidence = self._record_audit(
                target=target,
                command=command_tuple,
                version=version,
                decision=decision,
                status="failed",
                error=error,
            )
            return ToolExecution(
                "failed", command_tuple, error=error, evidence=evidence
            )
        stdout = result.stdout or ""
        stderr = result.stderr or ""
        status = "completed" if result.returncode == 0 else "failed"
        error = ""
        if result.returncode:
            tail = stderr.strip()[-2048:]
            error = f"{self.name} exited with code {result.returncode}"
            if tail:
                error += f": {tail}"
        evidence = self._record_audit(
            target=target,
            command=command_tuple,
            version=version,
            decision=decision,
            status=status,
            stdout=stdout,
            stderr=stderr,
            returncode=result.returncode,
            error=error,
        )
        return ToolExecution(
            status,
            command_tuple,
            returncode=result.returncode,
            stdout=stdout,
            stderr=stderr,
            error=error,
            evidence=evidence,
        )

    def _record_audit(
        self,
        *,
        target: str,
        command: Sequence[str],
        version: str,
        decision: str,
        status: str,
        stdout: str = "",
        stderr: str = "",
        returncode: int | None = None,
        error: str = "",
    ) -> Evidence:
        timestamp = datetime.now(timezone.utc).isoformat()
        raw_output = json.dumps({"stdout": stdout, "stderr": stderr}, ensure_ascii=True)
        output_bytes = raw_output.encode("utf-8")
        output_sha256 = hashlib.sha256(output_bytes).hexdigest()
        if len(output_bytes) > _MAX_AUDIT_OUTPUT:
            raw_output = json.dumps(
                {
                    "truncated": True,
                    "sha256": output_sha256,
                    "bytes": len(output_bytes),
                },
                sort_keys=True,
            )
        payload = {
            "tool": self.name,
            "version": version,
            "arguments": list(command),
            "timestamp": timestamp,
            "scope_decision": decision,
            "status": status,
            "returncode": returncode,
            "output": raw_output,
            "output_sha256": output_sha256,
            "error": error,
        }
        evidence = Evidence(
            id=f"tool-{self.name}-{uuid.uuid4().hex[:16]}",
            source=f"tool.{self.name}",
            value=json.dumps(payload, sort_keys=True),
            collected_at=timestamp,
            evidence_type="tool_audit",
            engine=self.name,
            target=target,
            collection_method="subprocess" if command else "scope-check",
            provenance={
                "tool": self.name,
                "version": version,
                "arguments": list(command),
                "scope_decision": decision,
                "status": status,
                "output_sha256": output_sha256,
            },
        )
        self.audit_evidence.append(evidence)
        return evidence


def _as_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    return (
        value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value
    )


def _is_projectdiscovery_httpx_output(output: str, returncode: int) -> bool:
    if returncode != 0:
        return False
    cleaned = output.strip()
    if not cleaned:
        return False
    lowered = cleaned.lower()
    python_markers = (
        "no such option",
        "usage: httpx",
        "httpx, version",
        "python-httpx",
        "try 'httpx --help'",
    )
    return not any(marker in lowered for marker in python_markers)


class HttpxToolAdapter(ToolAdapter):
    """ToolAdapter that verifies ProjectDiscovery httpx via `httpx -version`."""

    def __init__(
        self,
        *,
        install_hint: str = (
            "Install with: go install github.com/projectdiscovery/httpx/cmd/httpx@latest"
        ),
        scope: ScopeManager,
        active: bool = True,
        authorized: bool = False,
        dry_run: bool = False,
        executable: str | None = None,
        settings: ToolSettings | None = None,
        config_path: str | Path | None = None,
    ) -> None:
        super().__init__(
            "httpx",
            install_hint=install_hint,
            scope=scope,
            active=active,
            authorized=authorized,
            dry_run=dry_run,
            executable=executable or "httpx",
            version_args=("-version",),
            settings=settings,
            config_path=config_path,
        )

    def _probe_version(self, executable_path: str) -> tuple[bool, str]:
        try:
            result = subprocess.run(
                [executable_path, *self.version_args],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
                shell=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ToolAdapterError(
                f"unable to detect {self.name} version: {exc}"
            ) from exc
        combined = "\n".join(
            part for part in (result.stdout or "", result.stderr or "") if part
        )
        first_line = next(
            (line.strip() for line in combined.splitlines() if line.strip()), ""
        )
        return _is_projectdiscovery_httpx_output(combined, result.returncode), first_line

    def get_version(self) -> str:
        if not self.is_installed():
            raise ToolAdapterError(f"tool not installed: {self.name}")
        ok, line = self._probe_version(self.executable)
        if ok:
            return line or "version unknown"
        for candidate in _path_executables(self.executable_name):
            if candidate == self.executable:
                continue
            cand_ok, cand_line = self._probe_version(candidate)
            if cand_ok:
                self.executable = candidate
                return cand_line or "version unknown"
        raise ToolBinaryMismatchError(
            "detected httpx binary is not ProjectDiscovery httpx (verified via `httpx -version`)"
        )


def _path_executables(executable_name: str) -> list[str]:
    if os.path.sep in executable_name or (os.path.altsep and os.path.altsep in executable_name):
        return []
    candidates: list[str] = []
    seen: set[str] = set()
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        if not directory:
            continue
        candidate = os.path.join(directory, executable_name)
        if candidate in seen:
            continue
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            seen.add(candidate)
            candidates.append(candidate)
    return candidates


def format_tool_status_table(adapters: Sequence[ToolAdapter]) -> str:
    """Render a compact, stable status table for doctor and modules commands."""
    header = f"{'Tool':<14} {'Status':<10} {'Mode':<8} {'Path':<28} {'Version':<30} Install hint"
    rows = [header, "-" * len(header)]
    for adapter in adapters:
        state = adapter.status()
        rows.append(
            f"{state.name:<14} "
            f"{'installed' if state.installed else 'missing':<10} "
            f"{state.mode:<8} "
            f"{(state.path or '-'): <28.28} "
            f"{(state.version or '-'): <30.30} "
            f"{state.install_hint}"
        )
    return "\n".join(rows)

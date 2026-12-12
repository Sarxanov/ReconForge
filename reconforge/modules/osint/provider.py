"""Passive public OSINT provider adapters and fixture-friendly parsers."""

from __future__ import annotations

import hashlib
import json
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote
from urllib.request import Request, urlopen

from ...config import Config
from ...core.exceptions import ScopeError
from ...core.models import Evidence
from ...core.scope import ScopeManager, normalize_target
from ...integrations.tool_adapter import ToolAdapter, ToolExecution

MAX_PROVIDER_OUTPUT_BYTES = 2_000_000
MAX_DISCOVERED_NAMES = 256


@dataclass
class OSINTProviderResult:
    provider: str
    status: str
    observations: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)


class PublicDNSProvider:
    """Deprecated no-op provider retained for compatibility."""

    name = "public_dns"

    def run(
        self, target: str, scope: ScopeManager, *, timeout: float | None = None
    ) -> OSINTProviderResult:
        scope.validate_target(target, resolve=False)
        return OSINTProviderResult(
            provider=self.name,
            status="skipped",
            errors=["No public DNS provider is configured."],
        )


class CrtShProvider:
    """Collect certificate transparency names from the public crt.sh JSON API."""

    name = "crt_sh"
    url = "https://crt.sh/"

    def __init__(
        self, config_path: str | Path | None = None, *, dry_run: bool = False
    ) -> None:
        self.config_path = config_path
        self.dry_run = dry_run

    def run(
        self, target: str, scope: ScopeManager, *, timeout: float | None = None
    ) -> OSINTProviderResult:
        try:
            canonical = scope.validate_target(target, resolve=False)
        except ScopeError as exc:
            return OSINTProviderResult(self.name, "skipped", errors=[str(exc)])
        configured = Config.load_tool_settings("crtsh", self.config_path).timeout
        effective_timeout = min(configured, timeout) if timeout is not None else configured
        query = quote(f"%.{canonical}", safe="")
        request = Request(
            f"{self.url}?q={query}&output=json",
            headers={"User-Agent": "ReconForge/3.1 (authorized assessment)"},
        )
        if self.dry_run:
            arguments = ["GET", request.full_url]
            print(json.dumps(arguments, ensure_ascii=True))
            return OSINTProviderResult(
                self.name,
                "skipped",
                errors=["dry-run requested; HTTP request not sent"],
                evidence=[
                    _crtsh_audit_evidence(
                        canonical, request.full_url, b"", status="dry-run"
                    )
                ],
            )
        raw_output = b""
        try:
            with urlopen(request, timeout=effective_timeout) as response:  # nosec B310
                raw_output = response.read(MAX_PROVIDER_OUTPUT_BYTES + 1)
            if len(raw_output) > MAX_PROVIDER_OUTPUT_BYTES:
                raise ValueError("crt.sh response exceeded the 2 MB limit")
            text = raw_output.decode("utf-8")
        except (OSError, ValueError, UnicodeError) as exc:
            error = str(exc) or exc.__class__.__name__
            return OSINTProviderResult(
                self.name,
                "failed",
                errors=[error],
                evidence=[
                    _crtsh_audit_evidence(
                        canonical,
                        request.full_url,
                        raw_output,
                        status="failed",
                        error=error,
                    )
                ],
            )
        parsed = parse_crtsh_json(text, canonical)
        parsed.evidence.append(
            _crtsh_audit_evidence(canonical, request.full_url, raw_output)
        )
        return parsed


class SubfinderProvider:
    """Run ProjectDiscovery subfinder in passive JSONL mode."""

    name = "subfinder"
    install_hint = (
        "Install with: go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    )

    def __init__(
        self, config_path: str | Path | None = None, *, dry_run: bool = False
    ) -> None:
        self.config_path = config_path
        self.dry_run = dry_run

    def run(
        self, target: str, scope: ScopeManager, *, timeout: float | None = None
    ) -> OSINTProviderResult:
        adapter = ToolAdapter(
            self.name,
            install_hint=self.install_hint,
            scope=scope,
            version_args=("-version",),
            config_path=self.config_path,
            dry_run=self.dry_run,
        )
        command = adapter.build_command(
            target,
            [
                "-silent",
                "-json",
                "-rl",
                str(adapter.settings.rate_limit),
                "-timeout",
                str(max(1, round(adapter.settings.timeout))),
                "-d",
            ],
        )
        execution = adapter.run(command, _effective_timeout(adapter, timeout))
        return _parse_execution(
            execution,
            adapter,
            lambda output: parse_subfinder_jsonl(output, target),
        )


class TheHarvesterProvider:
    """Run theHarvester with one passive source and parse its JSON export."""

    name = "theHarvester"
    install_hint = "Install with: pipx install theHarvester"

    def __init__(
        self, config_path: str | Path | None = None, *, dry_run: bool = False
    ) -> None:
        self.config_path = config_path
        self.dry_run = dry_run

    def run(
        self, target: str, scope: ScopeManager, *, timeout: float | None = None
    ) -> OSINTProviderResult:
        adapter = ToolAdapter(
            self.name,
            install_hint=self.install_hint,
            scope=scope,
            executable="theHarvester",
            version_args=("-h",),
            config_path=self.config_path,
            dry_run=self.dry_run,
        )
        with tempfile.TemporaryDirectory(prefix="reconforge-harvest-") as directory:
            prefix = str(Path(directory) / "harvest")
            command = adapter.build_command(
                target,
                [
                    "-b",
                    "crtsh",
                    "-f",
                    prefix,
                    "--source-workers",
                    str(adapter.settings.threads),
                    "-d",
                ],
            )
            execution = adapter.run(command, _effective_timeout(adapter, timeout))
            if execution.status in {"failed", "skipped"}:
                result = _execution_error(execution, self.name)
                if execution.evidence is not None:
                    result.evidence.append(execution.evidence)
                return result
            json_path = Path(prefix + ".json")
            jsonl_path = Path(prefix + ".jsonl")
            output_path = json_path if json_path.exists() else jsonl_path
            file_evidence = None
            if output_path.exists():
                try:
                    with output_path.open("rb") as output_file:
                        raw = output_file.read(MAX_PROVIDER_OUTPUT_BYTES + 1)
                    if len(raw) > MAX_PROVIDER_OUTPUT_BYTES:
                        raise ValueError("theHarvester JSON exceeded the 2 MB limit")
                    output = raw.decode("utf-8")
                except (OSError, UnicodeError, ValueError) as exc:
                    result = OSINTProviderResult(
                        self.name,
                        "failed",
                        errors=[str(exc) or exc.__class__.__name__],
                    )
                    if execution.evidence is not None:
                        result.evidence.append(execution.evidence)
                    return result
                digest = hashlib.sha256(raw).hexdigest()
                file_evidence = Evidence(
                    id=f"tool-theharvester-file-{digest[:20]}",
                    source="tool.theharvester.output",
                    value=output if len(raw) <= 32_768 else f"sha256:{digest}",
                    collected_at=datetime.now(timezone.utc).isoformat(),
                    evidence_type="tool_output",
                    engine=self.name,
                    target=target,
                    collection_method="json-file",
                    provenance={
                        "path": output_path.name,
                        "output_sha256": digest,
                        "output_bytes": len(raw),
                    },
                )
            else:
                output = execution.stdout
        parsed = parse_theharvester_json(output, target)
        if execution.evidence is not None:
            parsed.evidence.append(execution.evidence)
        if file_evidence is not None:
            parsed.evidence.append(file_evidence)
        if execution.returncode not in (0, None):
            parsed.status = "partial" if parsed.observations else "failed"
            parsed.errors.append(execution.error)
        return parsed


class DnsxProvider:
    """Resolve only a previously scope-approved, bounded list via dnsx JSONL."""

    name = "dnsx"
    install_hint = (
        "Install with: go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    )

    def __init__(
        self, config_path: str | Path | None = None, *, dry_run: bool = False
    ) -> None:
        self.config_path = config_path
        self.dry_run = dry_run

    def run(
        self,
        targets: list[str],
        scope: ScopeManager,
        *,
        timeout: float | None = None,
    ) -> OSINTProviderResult:
        if not targets:
            return OSINTProviderResult(self.name, "no_data")
        if len(targets) > MAX_DISCOVERED_NAMES:
            return OSINTProviderResult(
                self.name,
                "failed",
                errors=[
                    f"Refusing to resolve more than {MAX_DISCOVERED_NAMES} in-scope names."
                ],
            )
        adapter = ToolAdapter(
            self.name,
            install_hint=self.install_hint,
            scope=scope,
            version_args=("-version",),
            config_path=self.config_path,
            dry_run=self.dry_run,
        )
        settings = adapter.settings
        command = adapter.build_command(
            targets,
            [
                "-silent",
                "-json",
                "-a",
                "-aaaa",
                "-cname",
                "-t",
                str(settings.threads),
                "-rl",
                str(settings.rate_limit),
                "-timeout",
                f"{settings.timeout:g}s",
            ],
            stdin_targets=True,
        )
        input_text = "\n".join(targets) + "\n"
        execution = adapter.run(
            command, _effective_timeout(adapter, timeout), input_text=input_text
        )
        return _parse_execution(
            execution, adapter, lambda output: parse_dnsx_jsonl(output)
        )


def parse_subfinder_jsonl(output: str, target: str) -> OSINTProviderResult:
    """Parse subfinder's `-json` JSON Lines output without failing on bad rows."""
    observations: list[dict[str, Any]] = []
    errors: list[str] = []
    seen: set[str] = set()
    for line_number, line in enumerate(output.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            errors.append(f"line {line_number}: malformed JSON")
            continue
        if not isinstance(record, dict):
            errors.append(f"line {line_number}: expected a JSON object")
            continue
        name = _normalise_name(record.get("host"))
        if not name or name in seen:
            continue
        seen.add(name)
        observations.append(
            {
                "kind": "osint.discovered_name",
                "value": {"name": name, "source": "subfinder", "scope": "pending"},
            }
        )
    return OSINTProviderResult(
        "subfinder",
        "completed" if observations else "no_data",
        observations,
        errors,
    )


def parse_crtsh_json(output: str, target: str) -> OSINTProviderResult:
    """Parse crt.sh's documented JSON response and deduplicate certificate names."""
    try:
        payload = json.loads(output)
    except json.JSONDecodeError as exc:
        return OSINTProviderResult("crt_sh", "failed", errors=[f"malformed JSON: {exc}"])
    if not isinstance(payload, list):
        return OSINTProviderResult(
            "crt_sh", "failed", errors=["expected a JSON array from crt.sh"]
        )
    observations: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    issuers: set[str] = set()
    errors: list[str] = []
    for row_number, item in enumerate(payload, start=1):
        if not isinstance(item, dict):
            errors.append(f"row {row_number}: expected a JSON object")
            continue
        raw_names = item.get("name_value") or item.get("common_name") or ""
        if not isinstance(raw_names, str):
            errors.append(f"row {row_number}: name_value must be text")
            continue
        for raw_name in raw_names.splitlines():
            name = _normalise_name(raw_name)
            if name and name not in seen_names:
                seen_names.add(name)
                observations.append(
                    {
                        "kind": "osint.certificate_name",
                        "value": {
                            "name": name,
                            "source": "crt.sh",
                            "scope": "pending",
                        },
                    }
                )
        issuer = item.get("issuer_name")
        if isinstance(issuer, str) and issuer.strip():
            issuers.add(issuer.strip())
    observations.extend(
        {
            "kind": "osint.certificate_issuer",
            "value": {"issuer": issuer, "source": "crt.sh"},
        }
        for issuer in sorted(issuers)
    )
    return OSINTProviderResult(
        "crt_sh",
        "completed" if observations else "no_data",
        observations,
        errors,
    )


def parse_theharvester_json(output: str, target: str) -> OSINTProviderResult:
    """Parse theHarvester JSON/JSONL `emails` and `hosts` outputs."""
    payload: Any
    errors: list[str] = []
    try:
        payload = json.loads(output) if output.strip() else {}
    except json.JSONDecodeError:
        payload = []
        for line_number, line in enumerate(output.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                payload.append(json.loads(line))
            except json.JSONDecodeError:
                errors.append(f"line {line_number}: malformed JSON")
    if isinstance(payload, list):
        merged: dict[str, list[Any]] = {"emails": [], "hosts": []}
        for item in payload:
            if isinstance(item, dict):
                merged["emails"].extend(_items(item.get("emails")))
                merged["hosts"].extend(
                    _items(item.get("hosts") or item.get("hostnames"))
                )
        payload = merged
    if not isinstance(payload, dict):
        return OSINTProviderResult(
            "theHarvester", "failed", errors=["expected a JSON object or JSONL"]
        )
    observations: list[dict[str, Any]] = []
    seen_emails: set[str] = set()
    seen_hosts: set[str] = set()
    for item in _items(payload.get("emails")):
        email = _text_value(item, "email").strip().lower()
        if "@" in email and email not in seen_emails:
            seen_emails.add(email)
            observations.append(
                {
                    "kind": "osint.email",
                    "value": {"email": email, "source": "theHarvester"},
                }
            )
    for item in _items(payload.get("hosts") or payload.get("hostnames")):
        raw_host = _text_value(item, "host").strip()
        if raw_host and ":" in raw_host and not raw_host.startswith("["):
            raw_host = raw_host.split(":", 1)[0].strip()
        name = _normalise_name(raw_host)
        if name and name not in seen_hosts:
            seen_hosts.add(name)
            observations.append(
                {
                    "kind": "osint.discovered_name",
                    "value": {
                        "name": name,
                        "source": "theHarvester",
                        "scope": "pending",
                    },
                }
            )
    return OSINTProviderResult(
        "theHarvester",
        "completed" if observations else "no_data",
        observations,
        errors,
    )


def parse_dnsx_jsonl(output: str) -> OSINTProviderResult:
    """Parse dnsx `-json` JSON Lines A/AAAA/CNAME records."""
    observations: list[dict[str, Any]] = []
    errors: list[str] = []
    seen: set[tuple[str, str, str]] = set()
    for line_number, line in enumerate(output.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            errors.append(f"line {line_number}: malformed JSON")
            continue
        if not isinstance(row, dict):
            errors.append(f"line {line_number}: expected a JSON object")
            continue
        host = _normalise_name(row.get("host"))
        if not host:
            errors.append(f"line {line_number}: missing host")
            continue
        for key, record_type in (("a", "A"), ("aaaa", "AAAA"), ("cname", "CNAME")):
            for record in _items(row.get(key)):
                value = _text_value(record, "value").strip().strip("[]")
                if not value:
                    continue
                identity = (host, record_type, value.lower().rstrip("."))
                if identity in seen:
                    continue
                seen.add(identity)
                observations.append(
                    {
                        "kind": "osint.dns_record",
                        "value": {
                            "hostname": host,
                            "record_type": record_type,
                            "value": value,
                            "source": "dnsx",
                        },
                    }
                )
    return OSINTProviderResult(
        "dnsx", "completed" if observations else "no_data", observations, errors
    )


def _parse_execution(
    execution: ToolExecution,
    adapter: ToolAdapter,
    parser,
) -> OSINTProviderResult:
    if execution.status in {"failed", "skipped"}:
        result = _execution_error(execution, adapter.name)
        if execution.evidence is not None:
            result.evidence.append(execution.evidence)
        return result
    parsed = parser(adapter.parse(execution.stdout))
    if execution.evidence is not None:
        parsed.evidence.append(execution.evidence)
    if execution.error:
        parsed.errors.append(execution.error)
    return parsed


def _execution_error(
    execution: ToolExecution, provider: str
) -> OSINTProviderResult:
    status = execution.status
    error = execution.error or f"tool returned {status}"
    return OSINTProviderResult(
        provider=provider,
        status=status,
        errors=[error],
    )


def _effective_timeout(adapter: ToolAdapter, timeout: float | None) -> float:
    return min(adapter.settings.timeout, timeout) if timeout is not None else adapter.settings.timeout


def _crtsh_audit_evidence(
    target: str,
    url: str,
    raw_output: bytes,
    *,
    status: str = "completed",
    error: str = "",
) -> Evidence:
    timestamp = datetime.now(timezone.utc).isoformat()
    digest = hashlib.sha256(raw_output).hexdigest()
    output = (
        raw_output.decode("utf-8", errors="replace")
        if len(raw_output) <= 32_768
        else f"sha256:{digest}"
    )
    arguments = ["GET", url]
    return Evidence(
        id=f"tool-crtsh-{uuid.uuid4().hex[:16]}",
        source="tool.crtsh",
        value=json.dumps(
            {
                "tool": "crt.sh JSON API",
                "version": "public HTTPS JSON endpoint",
                "arguments": arguments,
                "timestamp": timestamp,
                "scope_decision": "in_scope",
                "status": status,
                "output": output,
                "output_sha256": digest,
                "output_bytes": len(raw_output),
                "error": error,
            },
            sort_keys=True,
        ),
        collected_at=timestamp,
        evidence_type="tool_audit",
        engine="crt.sh",
        target=target,
        collection_method="https-json",
        provenance={
            "arguments": arguments,
            "scope_decision": "in_scope",
            "status": status,
            "output_sha256": digest,
            "output_bytes": len(raw_output),
        },
    )


def _normalise_name(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    candidate = value.strip().lower().rstrip(".")
    candidate = candidate.removeprefix("*.")
    if not candidate:
        return ""
    try:
        identity = normalize_target(candidate)
    except ScopeError:
        return ""
    if identity.is_url or identity.is_ip:
        return ""
    return identity.canonical


def _items(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _text_value(value: Any, key: str) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        item = value.get(key)
        return item if isinstance(item, str) else ""
    return ""

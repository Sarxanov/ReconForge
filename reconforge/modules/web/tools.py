"""Scoped web fingerprinting, crawling, and content-discovery tool adapters."""

from __future__ import annotations

import hashlib
import json
import tempfile
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ...config import Config
from ...core.exceptions import ScopeError
from ...core.models import Evidence
from ...core.scope import ScopeManager
from ...integrations.tool_adapter import (
    HttpxToolAdapter,
    ToolAdapter,
    ToolAdapterError,
    ToolExecution,
    ToolScopeError,
)

MAX_WEB_OUTPUT_BYTES = 2_000_000
MAX_WEB_TOOL_RECORDS = 500
MAX_WEB_TARGETS = 256

_SENSITIVE_QUERY_KEYS = (
    "token",
    "secret",
    "password",
    "passwd",
    "auth",
    "api_key",
    "apikey",
    "session",
    "sid",
    "sig",
    "signature",
)


@dataclass
class WebToolResult:
    """Structured outcome from one scoped external web tool."""

    tool: str
    status: str
    targets: list[str] = field(default_factory=list)
    records: list[dict[str, Any]] = field(default_factory=list)
    observations: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    out_of_scope_urls: list[str] = field(default_factory=list)


class HttpxAdapter:
    """Run ProjectDiscovery httpx (-json) for scoped web endpoints."""

    name = "httpx"
    install_hint = (
        "Install with: go install github.com/projectdiscovery/httpx/cmd/httpx@latest"
    )

    def __init__(
        self,
        config_path: str | Path | None = None,
        *,
        authorized: bool = False,
        dry_run: bool = False,
    ) -> None:
        self.config_path = config_path
        self.authorized = authorized
        self.dry_run = dry_run

    def run(
        self,
        targets: Sequence[str],
        scope: ScopeManager,
        *,
        timeout: float | None = None,
    ) -> WebToolResult:
        normalized_targets, error_result = _prepare_web_targets(
            self.name, targets, scope
        )
        if error_result is not None:
            return error_result

        adapter = HttpxToolAdapter(
            install_hint=self.install_hint,
            scope=scope,
            active=True,
            authorized=self.authorized,
            dry_run=self.dry_run,
            config_path=self.config_path,
        )
        settings = adapter.settings
        effective_timeout = _effective_timeout(settings.timeout, timeout)
        options = [
            "-silent",
            "-json",
            "-status-code",
            "-title",
            "-web-server",
            "-tech-detect",
            "-t",
            str(settings.threads),
            "-rl",
            str(settings.rate_limit),
            "-timeout",
            str(max(1, round(effective_timeout))),
        ]
        try:
            command = adapter.build_command(
                normalized_targets, options, stdin_targets=True
            )
        except (ToolScopeError, ToolAdapterError) as exc:
            return WebToolResult(
                self.name,
                "skipped",
                targets=normalized_targets,
                errors=[str(exc)],
                evidence=list(adapter.audit_evidence),
            )
        input_text = "\n".join(normalized_targets) + "\n"
        execution = adapter.run(command, effective_timeout, input_text=input_text)
        if execution.status in {"failed", "skipped"}:
            return _execution_error(execution, self.name, normalized_targets)

        parsed = parse_httpx_jsonl(execution.stdout)
        parsed.targets = normalized_targets
        _apply_scope_to_result(parsed, scope)
        if execution.evidence is not None:
            parsed.evidence.append(execution.evidence)
        if execution.error:
            parsed.errors.append(execution.error)
        return parsed


class KatanaAdapter:
    """Run ProjectDiscovery katana (-jsonl) with bounded depth and time limit."""

    name = "katana"
    install_hint = (
        "Install with: go install github.com/projectdiscovery/katana/cmd/katana@latest"
    )

    def __init__(
        self,
        config_path: str | Path | None = None,
        *,
        authorized: bool = False,
        dry_run: bool = False,
    ) -> None:
        self.config_path = config_path
        self.authorized = authorized
        self.dry_run = dry_run

    def run(
        self,
        targets: Sequence[str],
        scope: ScopeManager,
        *,
        timeout: float | None = None,
    ) -> WebToolResult:
        normalized_targets, error_result = _prepare_web_targets(
            self.name, targets, scope
        )
        if error_result is not None:
            return error_result

        settings = Config.load_katana_settings(self.config_path)
        effective_timeout = _effective_timeout(settings.timeout, timeout)
        effective_time_limit = min(
            settings.time_limit, max(1, int(effective_timeout))
        )
        adapter = ToolAdapter(
            self.name,
            install_hint=self.install_hint,
            scope=scope,
            active=True,
            authorized=self.authorized,
            dry_run=self.dry_run,
            version_args=("-version",),
            config_path=self.config_path,
        )
        options = [
            "-silent",
            "-jsonl",
            "-d",
            str(settings.depth),
            "-ct",
            f"{effective_time_limit}s",
            "-rl",
            str(settings.rate_limit),
            "-c",
            str(settings.threads),
            "-fs",
            "fqdn",
        ]
        try:
            command = adapter.build_command(
                normalized_targets, options, stdin_targets=True
            )
        except (ToolScopeError, ToolAdapterError) as exc:
            return WebToolResult(
                self.name,
                "skipped",
                targets=normalized_targets,
                errors=[str(exc)],
                evidence=list(adapter.audit_evidence),
            )
        input_text = "\n".join(normalized_targets) + "\n"
        execution = adapter.run(command, effective_timeout, input_text=input_text)
        if execution.status in {"failed", "skipped"}:
            return _execution_error(execution, self.name, normalized_targets)

        parsed = parse_katana_jsonl(execution.stdout)
        parsed.targets = normalized_targets
        _apply_scope_to_result(parsed, scope)
        if execution.evidence is not None:
            parsed.evidence.append(execution.evidence)
        if execution.error:
            parsed.errors.append(execution.error)
        return parsed


class FfufAdapter:
    """Run ffuf (-of json) content discovery using a configured wordlist and rate cap."""

    name = "ffuf"
    install_hint = "Install with: go install github.com/ffuf/ffuf/v2@latest"

    def __init__(
        self,
        config_path: str | Path | None = None,
        *,
        authorized: bool = False,
        dry_run: bool = False,
    ) -> None:
        self.config_path = config_path
        self.authorized = authorized
        self.dry_run = dry_run

    def run(
        self,
        targets: Sequence[str],
        scope: ScopeManager,
        *,
        timeout: float | None = None,
    ) -> WebToolResult:
        normalized_targets, error_result = _prepare_web_targets(
            self.name, targets, scope
        )
        if error_result is not None:
            return error_result

        if not self.authorized:
            message = "--authorized confirmation is required for active tools"
            return WebToolResult(
                self.name,
                "skipped",
                targets=normalized_targets,
                errors=[message],
                evidence=[
                    _tool_audit_evidence(
                        self.name,
                        ", ".join(normalized_targets),
                        decision="in_scope; active confirmation missing",
                        status="skipped",
                        error=message,
                    )
                ],
            )

        settings = Config.load_ffuf_settings(self.config_path)
        if not settings.wordlist:
            message = "ffuf requires a configured wordlist path in [tool.ffuf]"
            return WebToolResult(
                self.name,
                "skipped",
                targets=normalized_targets,
                errors=[message],
                evidence=[
                    _tool_audit_evidence(
                        self.name,
                        ", ".join(normalized_targets),
                        decision="in_scope; missing wordlist",
                        status="skipped",
                        error=message,
                    )
                ],
            )
        if not self.dry_run and not Path(settings.wordlist).is_file():
            message = f"ffuf wordlist not found: {settings.wordlist}"
            return WebToolResult(
                self.name,
                "skipped",
                targets=normalized_targets,
                errors=[message],
                evidence=[
                    _tool_audit_evidence(
                        self.name,
                        ", ".join(normalized_targets),
                        decision="in_scope; wordlist missing on disk",
                        status="skipped",
                        error=message,
                    )
                ],
            )

        effective_timeout = _effective_timeout(settings.timeout, timeout)
        adapter = ToolAdapter(
            self.name,
            install_hint=self.install_hint,
            scope=scope,
            active=True,
            authorized=self.authorized,
            dry_run=self.dry_run,
            version_args=("-V",),
            config_path=self.config_path,
        )

        combined_records: list[dict[str, Any]] = []
        combined_observations: list[dict[str, Any]] = []
        combined_errors: list[str] = []
        combined_evidence: list[Evidence] = []
        out_of_scope_urls: list[str] = []
        seen_keys: set[tuple[str, Any]] = set()
        executed_count = 0
        failed_count = 0
        skipped_count = 0

        for target_url in normalized_targets:
            base_url = _ffuf_base_url(target_url)
            with tempfile.TemporaryDirectory(prefix="reconforge-ffuf-") as directory:
                output_path = Path(directory) / "ffuf.json"
                options = [
                    "-s",
                    "-of",
                    "json",
                    "-o",
                    str(output_path),
                    "-w",
                    settings.wordlist,
                    "-t",
                    str(settings.threads),
                    "-rate",
                    str(settings.rate_limit),
                    "-maxtime",
                    str(max(1, round(effective_timeout))),
                ]
                if settings.filter_codes:
                    options.extend(["-fc", settings.filter_codes])
                if settings.filter_size:
                    options.extend(["-fs", settings.filter_size])
                if settings.filter_words:
                    options.extend(["-fw", settings.filter_words])
                if settings.filter_lines:
                    options.extend(["-fl", settings.filter_lines])
                if settings.auto_calibrate:
                    options.append("-ac")
                try:
                    command = adapter.build_command(
                        base_url,
                        options,
                        target_flag="-u",
                        target_suffix="/FUZZ",
                    )
                except (ToolScopeError, ToolAdapterError) as exc:
                    skipped_count += 1
                    combined_errors.append(str(exc))
                    combined_evidence.extend(adapter.audit_evidence)
                    adapter.audit_evidence.clear()
                    continue
                execution = adapter.run(command, effective_timeout)
                if execution.evidence is not None:
                    combined_evidence.append(execution.evidence)
                if execution.status == "skipped":
                    skipped_count += 1
                    if execution.error:
                        combined_errors.append(execution.error)
                    continue
                if execution.status == "failed":
                    failed_count += 1
                    if execution.error:
                        combined_errors.append(execution.error)
                    continue
                executed_count += 1
                if output_path.exists():
                    try:
                        with output_path.open("rb") as output_file:
                            raw = output_file.read(MAX_WEB_OUTPUT_BYTES + 1)
                        if len(raw) > MAX_WEB_OUTPUT_BYTES:
                            raise ValueError("ffuf JSON output exceeded the 2 MB limit")
                        output_text = raw.decode("utf-8")
                    except (OSError, UnicodeError, ValueError) as exc:
                        failed_count += 1
                        combined_errors.append(str(exc) or exc.__class__.__name__)
                        continue
                    digest = hashlib.sha256(raw).hexdigest()
                    combined_evidence.append(
                        Evidence(
                            id=f"tool-ffuf-file-{digest[:16]}-{uuid.uuid4().hex[:6]}",
                            source="tool.ffuf.output",
                            value=output_text if len(raw) <= 32_768 else f"sha256:{digest}",
                            collected_at=datetime.now(timezone.utc).isoformat(),
                            evidence_type="tool_output",
                            engine=self.name,
                            target=base_url,
                            collection_method="json-file",
                            provenance={
                                "path": output_path.name,
                                "output_sha256": digest,
                                "output_bytes": len(raw),
                            },
                        )
                    )
                else:
                    output_text = execution.stdout
                parsed = parse_ffuf_json(output_text)
                _apply_scope_to_result(parsed, scope)
                combined_errors.extend(parsed.errors)
                out_of_scope_urls.extend(parsed.out_of_scope_urls)
                for record, observation in zip(parsed.records, parsed.observations):
                    key = (str(record.get("url", "")), record.get("status_code"))
                    if key in seen_keys or len(combined_records) >= MAX_WEB_TOOL_RECORDS:
                        continue
                    seen_keys.add(key)
                    combined_records.append(record)
                    combined_observations.append(observation)

        if skipped_count == len(normalized_targets):
            status = "skipped"
        elif failed_count and not executed_count and not combined_records:
            status = "failed"
        elif (failed_count or skipped_count) and (executed_count or combined_records):
            status = "partial"
        elif combined_records:
            status = "completed"
        else:
            status = "no_data"

        return WebToolResult(
            tool=self.name,
            status=status,
            targets=normalized_targets,
            records=combined_records,
            observations=combined_observations,
            errors=list(dict.fromkeys(combined_errors)),
            evidence=combined_evidence,
            out_of_scope_urls=sorted(set(out_of_scope_urls)),
        )


def run_web_tools(
    targets: Sequence[str],
    scope: ScopeManager,
    *,
    steps: Iterable[str],
    authorized: bool = False,
    dry_run: bool = False,
    config_path: str | Path | None = None,
    timeout: float | None = None,
) -> list[WebToolResult]:
    """Execute only the explicitly requested web adapter steps."""
    selected_steps = tuple(dict.fromkeys(step.lower() for step in steps))
    adapters = {
        "httpx": lambda: HttpxAdapter(
            config_path, authorized=authorized, dry_run=dry_run
        ),
        "katana": lambda: KatanaAdapter(
            config_path, authorized=authorized, dry_run=dry_run
        ),
        "ffuf": lambda: FfufAdapter(
            config_path, authorized=authorized, dry_run=dry_run
        ),
    }
    results: list[WebToolResult] = []
    for step in selected_steps:
        factory = adapters.get(step)
        if factory is None:
            continue
        results.append(factory().run(targets, scope, timeout=timeout))
    return results


def parse_httpx_jsonl(output: str) -> WebToolResult:
    """Parse ProjectDiscovery httpx `-json` JSON Lines output."""
    records: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    errors: list[str] = []
    seen_urls: set[str] = set()

    rows = _parse_json_or_jsonl(output, errors)
    for row_number, row in rows:
        if not isinstance(row, dict):
            errors.append(f"line {row_number}: expected a JSON object")
            continue
        if row.get("failed") is True:
            continue
        raw_url = row.get("url") or row.get("final_url") or row.get("input") or ""
        if not isinstance(raw_url, str) or not raw_url.strip():
            errors.append(f"line {row_number}: missing URL")
            continue
        clean_url = _sanitize_url(raw_url.strip())
        if not clean_url or clean_url in seen_urls:
            continue
        seen_urls.add(clean_url)

        status_code = _as_int(
            row.get("status_code")
            if row.get("status_code") is not None
            else row.get("status-code")
        )
        title = _clean_text(row.get("title"), max_len=200)
        server = _clean_text(
            row.get("webserver") if row.get("webserver") is not None else row.get("server"),
            max_len=200,
        )
        raw_tech = row.get("tech") if row.get("tech") is not None else row.get("technologies")
        technologies: list[str] = []
        if isinstance(raw_tech, list):
            for item in raw_tech:
                if isinstance(item, str) and item.strip():
                    technologies.append(item.strip()[:120])
                elif isinstance(item, dict) and isinstance(item.get("name"), str):
                    name = item["name"].strip()
                    version = str(item.get("version") or "").strip()
                    technologies.append(f"{name}:{version}" if version else name)
        technologies = list(dict.fromkeys(technologies))
        content_type = _clean_text(
            row.get("content_type")
            if row.get("content_type") is not None
            else row.get("content-type"),
            max_len=120,
        )
        content_length = _as_int(
            row.get("content_length")
            if row.get("content_length") is not None
            else row.get("content-length")
        )

        record = {
            "url": clean_url,
            "status_code": status_code,
            "title": title,
            "server": server,
            "technologies": technologies,
            "content_type": content_type,
            "content_length": content_length,
            "source": "httpx",
        }
        records.append(record)
        observations.append({"kind": "web.httpx_fingerprint", "value": dict(record)})
        if len(records) >= MAX_WEB_TOOL_RECORDS:
            break

    return WebToolResult(
        tool="httpx",
        status="completed" if records else "no_data",
        records=records,
        observations=observations,
        errors=errors,
    )


def parse_katana_jsonl(output: str) -> WebToolResult:
    """Parse ProjectDiscovery katana `-jsonl` output."""
    records: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    errors: list[str] = []
    seen: set[tuple[str, str]] = set()

    rows = _parse_json_or_jsonl(output, errors)
    for row_number, row in rows:
        if not isinstance(row, dict):
            errors.append(f"line {row_number}: expected a JSON object")
            continue
        request = row.get("request") if isinstance(row.get("request"), dict) else {}
        response = row.get("response") if isinstance(row.get("response"), dict) else {}
        raw_url = (
            request.get("endpoint")
            or request.get("url")
            or row.get("endpoint")
            or row.get("url")
            or ""
        )
        if not isinstance(raw_url, str) or not raw_url.strip():
            errors.append(f"line {row_number}: missing crawled URL")
            continue
        clean_url = _sanitize_url(raw_url.strip())
        if not clean_url:
            continue
        method = _clean_text(request.get("method") or row.get("method") or "GET", max_len=16).upper() or "GET"
        key = (method, clean_url)
        if key in seen:
            continue
        seen.add(key)

        status_code = _as_int(
            response.get("status_code")
            if response.get("status_code") is not None
            else row.get("status_code")
        )
        source_url = _sanitize_url(
            str(request.get("source") or row.get("source") or "").strip()
        )
        tag = _clean_text(request.get("tag") or row.get("tag"), max_len=32)
        headers = response.get("headers") if isinstance(response.get("headers"), dict) else {}
        content_type = _clean_text(
            headers.get("content-type") or headers.get("Content-Type") or row.get("content_type"),
            max_len=120,
        )

        record = {
            "url": clean_url,
            "method": method,
            "status_code": status_code,
            "source_url": source_url,
            "tag": tag,
            "content_type": content_type,
            "source": "katana",
        }
        records.append(record)
        observations.append({"kind": "web.crawled_url", "value": dict(record)})
        if len(records) >= MAX_WEB_TOOL_RECORDS:
            break

    return WebToolResult(
        tool="katana",
        status="completed" if records else "no_data",
        records=records,
        observations=observations,
        errors=errors,
    )


def parse_ffuf_json(output: str) -> WebToolResult:
    """Parse ffuf `-of json` output."""
    if not output.strip():
        return WebToolResult(tool="ffuf", status="no_data")
    try:
        payload = json.loads(output)
    except json.JSONDecodeError as exc:
        return WebToolResult(
            tool="ffuf",
            status="failed",
            errors=[f"malformed JSON: {exc}"],
        )
    if not isinstance(payload, dict):
        return WebToolResult(
            tool="ffuf",
            status="failed",
            errors=["expected a JSON object from ffuf"],
        )
    raw_results = payload.get("results")
    if raw_results is None:
        return WebToolResult(tool="ffuf", status="no_data")
    if not isinstance(raw_results, list):
        return WebToolResult(
            tool="ffuf",
            status="failed",
            errors=["ffuf results field must be a list"],
        )

    records: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    errors: list[str] = []
    seen: set[tuple[str, int | None]] = set()

    for index, item in enumerate(raw_results, start=1):
        if not isinstance(item, dict):
            errors.append(f"result {index}: expected a JSON object")
            continue
        raw_url = item.get("url") or ""
        if not isinstance(raw_url, str) or not raw_url.strip():
            errors.append(f"result {index}: missing URL")
            continue
        clean_url = _sanitize_url(raw_url.strip())
        if not clean_url:
            continue
        status_code = _as_int(
            item.get("status") if item.get("status") is not None else item.get("status_code")
        )
        key = (clean_url, status_code)
        if key in seen:
            continue
        seen.add(key)

        fuzz_input = ""
        raw_input = item.get("input")
        if isinstance(raw_input, dict):
            fuzz_input = _clean_text(raw_input.get("FUZZ"), max_len=200)
        elif isinstance(raw_input, str):
            fuzz_input = _clean_text(raw_input, max_len=200)

        record = {
            "url": clean_url,
            "input": fuzz_input,
            "status_code": status_code,
            "length": _as_int(item.get("length")),
            "words": _as_int(item.get("words")),
            "lines": _as_int(item.get("lines")),
            "content_type": _clean_text(
                item.get("content-type")
                if item.get("content-type") is not None
                else item.get("content_type"),
                max_len=120,
            ),
            "redirect_location": _sanitize_url(
                str(item.get("redirectlocation") or item.get("redirect_location") or "").strip()
            ),
            "source": "ffuf",
        }
        records.append(record)
        observations.append({"kind": "web.discovered_content", "value": dict(record)})
        if len(records) >= MAX_WEB_TOOL_RECORDS:
            break

    return WebToolResult(
        tool="ffuf",
        status="completed" if records else "no_data",
        records=records,
        observations=observations,
        errors=errors,
    )


def split_httpx_technology(tech: str) -> tuple[str, str]:
    """Split httpx technology labels such as 'Nginx:1.25.4' into (name, version)."""
    text = tech.strip()
    if ":" in text:
        name, version = text.split(":", 1)
        return name.strip(), version.strip()
    return text, ""


def _prepare_web_targets(
    tool_name: str,
    targets: Sequence[str],
    scope: ScopeManager,
) -> tuple[list[str], WebToolResult | None]:
    if not targets:
        return [], WebToolResult(tool_name, "no_data")
    if len(targets) > MAX_WEB_TARGETS:
        return [], WebToolResult(
            tool_name,
            "failed",
            errors=[f"Refusing to probe more than {MAX_WEB_TARGETS} web targets."],
        )
    validated: list[str] = []
    for target in targets:
        candidate = target.strip()
        if not candidate:
            continue
        try:
            validated.append(scope.validate_url(candidate))
        except ScopeError as exc:
            return [], WebToolResult(
                tool_name,
                "skipped",
                targets=[candidate],
                errors=[str(exc)],
                evidence=[
                    _tool_audit_evidence(
                        tool_name,
                        candidate,
                        decision=f"rejected: {exc}",
                        status="skipped",
                        error=str(exc),
                    )
                ],
            )
    if not validated:
        return [], WebToolResult(tool_name, "no_data")
    return list(dict.fromkeys(validated)), None


def _apply_scope_to_result(result: WebToolResult, scope: ScopeManager) -> None:
    in_scope_records: list[dict[str, Any]] = []
    in_scope_observations: list[dict[str, Any]] = []
    rejected: set[str] = set()
    for record, observation in zip(result.records, result.observations):
        url = str(record.get("url") or "")
        try:
            scope.validate_url(url)
        except ScopeError:
            if url:
                rejected.add(url)
            continue
        record["scope_decision"] = "in_scope"
        value = observation.get("value")
        if isinstance(value, dict):
            value["scope_decision"] = "in_scope"
        in_scope_records.append(record)
        in_scope_observations.append(observation)

    result.records = in_scope_records
    result.observations = in_scope_observations
    result.out_of_scope_urls = sorted(set(result.out_of_scope_urls) | rejected)
    if result.status == "completed" and not result.records:
        result.status = "no_data"


def _execution_error(
    execution: ToolExecution,
    tool_name: str,
    targets: list[str],
) -> WebToolResult:
    evidence = [execution.evidence] if execution.evidence is not None else []
    return WebToolResult(
        tool=tool_name,
        status=execution.status,
        targets=targets,
        errors=[execution.error or f"tool returned {execution.status}"],
        evidence=evidence,
    )


def _tool_audit_evidence(
    tool_name: str,
    target: str,
    *,
    decision: str,
    status: str,
    error: str = "",
) -> Evidence:
    timestamp = datetime.now(timezone.utc).isoformat()
    digest = hashlib.sha256(b"").hexdigest()
    payload = {
        "tool": tool_name,
        "version": "",
        "arguments": [],
        "timestamp": timestamp,
        "scope_decision": decision,
        "status": status,
        "returncode": None,
        "output": "",
        "output_sha256": digest,
        "error": error,
    }
    return Evidence(
        id=f"tool-{tool_name}-{uuid.uuid4().hex[:16]}",
        source=f"tool.{tool_name}",
        value=json.dumps(payload, sort_keys=True),
        collected_at=timestamp,
        evidence_type="tool_audit",
        engine=tool_name,
        target=target,
        collection_method="scope-check",
        provenance={
            "tool": tool_name,
            "version": "",
            "arguments": [],
            "scope_decision": decision,
            "status": status,
            "output_sha256": digest,
        },
    )


def _effective_timeout(configured: float, override: float | None) -> float:
    return min(configured, override) if override is not None else configured


def _ffuf_base_url(url: str) -> str:
    parsed = urlsplit(url)
    path = parsed.path.rstrip("/")
    return urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def _sanitize_url(raw_url: str) -> str:
    if not raw_url:
        return ""
    try:
        parsed = urlsplit(raw_url)
    except ValueError:
        return ""
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return ""
    if parsed.username is not None or parsed.password is not None:
        return ""
    query = ""
    if parsed.query:
        safe_pairs = [
            (
                key,
                "[redacted]"
                if any(marker in key.lower() for marker in _SENSITIVE_QUERY_KEYS)
                else value,
            )
            for key, value in parse_qsl(parsed.query, keep_blank_values=True)
        ]
        query = urlencode(safe_pairs)
    return urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path, query, ""))


def _parse_json_or_jsonl(
    output: str, errors: list[str]
) -> list[tuple[int, Any]]:
    stripped = output.strip()
    if not stripped:
        return []
    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
            if isinstance(data, list):
                return list(enumerate(data, start=1))
        except json.JSONDecodeError:
            pass
    rows: list[tuple[int, Any]] = []
    for line_number, line in enumerate(output.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            rows.append((line_number, json.loads(line)))
        except json.JSONDecodeError:
            errors.append(f"line {line_number}: malformed JSON")
    return rows


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _clean_text(value: Any, *, max_len: int) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(value.split())[:max_len]

"""Scoped vulnerability-check tool adapters for nuclei, searchsploit, and Nmap NSE."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ...config import Config
from ...core.exceptions import ScopeError
from ...core.models import Evidence, Finding, ScanResult, Severity
from ...core.scope import ScopeManager, normalize_target
from ...integrations.nmap import NmapError, NmapIntegration, NmapUnavailableError
from ...integrations.tool_adapter import (
    ToolAdapter,
    ToolAdapterError,
    ToolExecution,
    ToolScopeError,
)

MAX_VULN_TOOL_RECORDS = 500
MAX_VULN_TARGETS = 256
MAX_SEARCHSPLOIT_QUERIES = 50

SEARCHSPLOIT_DISCLAIMER = (
    "Potentially relevant exploits from local Exploit-DB lookup; "
    "a version match is not proof of exploitability."
)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_VERSION_DIGIT_RE = re.compile(r"\d")
_SAFE_TERM_RE = re.compile(r"^[A-Za-z0-9._+:/-]+$")
_BENIGN_NSE_MARKERS = (
    "not vulnerable",
    "likely not vulnerable",
    "couldn't find",
    "no vulnerabilities found",
    "not affected",
    "error:",
    "false",
)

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
class VulnToolResult:
    """Structured outcome from one scoped vulnerability tool adapter."""

    tool: str
    status: str
    targets: list[str] = field(default_factory=list)
    records: list[dict[str, Any]] = field(default_factory=list)
    observations: list[dict[str, Any]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    out_of_scope_targets: list[str] = field(default_factory=list)
    note: str = ""


class NucleiAdapter:
    """Run ProjectDiscovery nuclei (-jsonl) with safe config defaults and rate limits."""

    name = "nuclei"
    install_hint = (
        "Install with: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    )

    def __init__(
        self,
        config_path: str | Path | None = None,
        *,
        authorized: bool = False,
        dry_run: bool = False,
        executable: str | None = None,
    ) -> None:
        self.config_path = config_path
        self.authorized = authorized
        self.dry_run = dry_run
        self.executable = executable

    def run(
        self,
        targets: Sequence[str],
        scope: ScopeManager,
        *,
        timeout: float | None = None,
    ) -> VulnToolResult:
        normalized_targets, error_result = _prepare_nuclei_targets(targets, scope)
        if error_result is not None:
            return error_result
        if scope.require_confirmation and not self.authorized:
            message = "--authorized confirmation is required for active tools"
            return VulnToolResult(
                tool=self.name,
                status="skipped",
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

        settings = Config.load_nuclei_settings(self.config_path)
        effective_timeout = _effective_timeout(settings.timeout, timeout)
        adapter = ToolAdapter(
            self.name,
            install_hint=self.install_hint,
            scope=scope,
            active=True,
            authorized=self.authorized,
            dry_run=self.dry_run,
            executable=self.executable,
            version_args=("-version",),
            settings=Config.load_tool_settings("nuclei", self.config_path),
            config_path=self.config_path,
        )
        options = [
            "-silent",
            "-jsonl",
            "-duc",
            "-severity",
            settings.severity,
            "-exclude-tags",
            settings.exclude_tags,
            "-rl",
            str(settings.rate_limit),
            "-c",
            str(settings.threads),
            "-timeout",
            str(max(1, round(min(effective_timeout, 30.0)))),
        ]
        try:
            command = adapter.build_command(
                normalized_targets, options, stdin_targets=True
            )
        except (ToolScopeError, ToolAdapterError) as exc:
            return VulnToolResult(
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

        parsed = parse_nuclei_jsonl(execution.stdout)
        parsed.targets = normalized_targets
        _apply_scope_to_nuclei_result(parsed, scope)
        if execution.evidence is not None:
            parsed.evidence.append(execution.evidence)
        evidence_ids = [item.id for item in parsed.evidence]
        for finding in parsed.findings:
            if not finding.evidence_ids and evidence_ids:
                finding.evidence_ids = list(evidence_ids)
        if execution.error:
            parsed.errors.append(execution.error)
        return parsed


class SearchsploitAdapter:
    """Local offline Exploit-DB lookup (`searchsploit --json`) for observed software."""

    name = "searchsploit"
    install_hint = (
        "Install Exploit-DB / searchsploit with your operating system package manager."
    )

    def __init__(
        self,
        config_path: str | Path | None = None,
        *,
        authorized: bool = False,
        dry_run: bool = False,
        executable: str | None = None,
    ) -> None:
        self.config_path = config_path
        self.authorized = authorized
        self.dry_run = dry_run
        self.executable = executable or "searchsploit"

    def run(
        self,
        product_versions: Sequence[Mapping[str, Any]],
        scope: ScopeManager,
        *,
        timeout: float | None = None,
    ) -> VulnToolResult:
        settings = Config.load_tool_settings("searchsploit", self.config_path)
        effective_timeout = _effective_timeout(settings.timeout, timeout)
        queries = _prepare_searchsploit_queries(product_versions, scope)
        if not queries:
            message = (
                "No product and version strings from prior observations were available "
                "for local Exploit-DB lookup."
            )
            return VulnToolResult(
                tool=self.name,
                status="not_applicable",
                errors=[message],
                evidence=[
                    _tool_audit_evidence(
                        self.name,
                        "local-exploitdb",
                        decision="local_exploitdb_lookup; no product_version pairs",
                        status="not_applicable",
                        error=message,
                    )
                ],
                note=SEARCHSPLOIT_DISCLAIMER,
            )

        executable_path = shutil.which(self.executable) or ""
        if not self.dry_run and not executable_path:
            error = f"tool not installed: {self.name}"
            return VulnToolResult(
                tool=self.name,
                status="skipped",
                targets=[f"{item['product']} {item['version']}" for item in queries],
                errors=[error],
                evidence=[
                    _tool_audit_evidence(
                        self.name,
                        "local-exploitdb",
                        decision="local_exploitdb_lookup; missing executable",
                        status="skipped",
                        error=error,
                    )
                ],
                note=SEARCHSPLOIT_DISCLAIMER,
            )

        exe_for_cmd = executable_path or self.executable
        combined_records: list[dict[str, Any]] = []
        combined_observations: list[dict[str, Any]] = []
        combined_findings: list[Finding] = []
        combined_errors: list[str] = []
        combined_evidence: list[Evidence] = []
        seen_keys: set[tuple[str, str, str]] = set()
        executed_count = 0
        failed_count = 0
        skipped_count = 0
        query_labels: list[str] = []

        for query in queries[:MAX_SEARCHSPLOIT_QUERIES]:
            product = query["product"]
            version = query["version"]
            asset = query["asset"]
            tokens = query["tokens"]
            label = f"{product} {version}"
            query_labels.append(label)
            command = [exe_for_cmd, "--json", *tokens]

            if self.dry_run:
                print(json.dumps(command, ensure_ascii=True))
                skipped_count += 1
                combined_errors.append("dry-run requested; command not executed")
                combined_evidence.append(
                    _tool_audit_evidence(
                        self.name,
                        asset or label,
                        command=command,
                        decision="local_exploitdb_lookup; no target interaction",
                        status="dry-run",
                    )
                )
                continue

            try:
                completed = subprocess.run(
                    command,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=effective_timeout,
                    shell=False,
                )
            except subprocess.TimeoutExpired as exc:
                failed_count += 1
                err = f"searchsploit exceeded {effective_timeout:g}s timeout"
                combined_errors.append(err)
                combined_evidence.append(
                    _tool_audit_evidence(
                        self.name,
                        asset or label,
                        command=command,
                        decision="local_exploitdb_lookup; no target interaction",
                        status="failed",
                        stdout=_as_text(exc.stdout),
                        stderr=_as_text(exc.stderr),
                        error=err,
                    )
                )
                continue
            except OSError as exc:
                failed_count += 1
                err = f"unable to execute searchsploit: {exc}"
                combined_errors.append(err)
                combined_evidence.append(
                    _tool_audit_evidence(
                        self.name,
                        asset or label,
                        command=command,
                        decision="local_exploitdb_lookup; no target interaction",
                        status="failed",
                        error=err,
                    )
                )
                continue

            returncode = getattr(completed, "returncode", 0)
            stdout = completed.stdout or ""
            stderr = completed.stderr or ""
            err_text = ""
            if returncode:
                tail = stderr.strip()[-2048:]
                err_text = f"searchsploit exited with code {returncode}" + (
                    f": {tail}" if tail else ""
                )
                failed_count += 1
                combined_errors.append(err_text)
            else:
                executed_count += 1

            audit = _tool_audit_evidence(
                self.name,
                asset or label,
                command=command,
                decision="local_exploitdb_lookup; no target interaction",
                status="completed" if returncode == 0 else "failed",
                stdout=stdout,
                stderr=stderr,
                returncode=returncode,
                error=err_text,
            )
            combined_evidence.append(audit)
            if returncode:
                continue

            parsed = parse_searchsploit_json(
                stdout,
                product=product,
                version=version,
                affected_asset=asset,
            )
            combined_errors.extend(parsed.errors)
            for record, observation, finding in zip(
                parsed.records, parsed.observations, parsed.findings
            ):
                key = (
                    str(record.get("edb_id") or ""),
                    str(record.get("affected_asset") or ""),
                    label.lower(),
                )
                if key in seen_keys or len(combined_records) >= MAX_VULN_TOOL_RECORDS:
                    continue
                seen_keys.add(key)
                finding.evidence_ids = [audit.id]
                combined_records.append(record)
                combined_observations.append(observation)
                combined_findings.append(finding)

        if skipped_count == len(queries[:MAX_SEARCHSPLOIT_QUERIES]):
            status = "skipped"
        elif failed_count and not executed_count and not combined_records:
            status = "failed"
        elif failed_count and (executed_count or combined_records):
            status = "partial"
        elif combined_records:
            status = "completed"
        else:
            status = "no_data"

        return VulnToolResult(
            tool=self.name,
            status=status,
            targets=query_labels,
            records=combined_records,
            observations=combined_observations,
            findings=combined_findings,
            errors=list(dict.fromkeys(combined_errors)),
            evidence=combined_evidence,
            note=SEARCHSPLOIT_DISCLAIMER,
        )


class NmapVulnAdapter:
    """Run Nmap `--script vuln` strictly on open ports recorded in a saved assessment."""

    name = "nmap_vuln"
    install_hint = "Install Nmap with your operating system package manager."

    def __init__(
        self,
        config_path: str | Path | None = None,
        *,
        authorized: bool = False,
        dry_run: bool = False,
        nmap: NmapIntegration | None = None,
    ) -> None:
        self.config_path = config_path
        self.authorized = authorized
        self.dry_run = dry_run
        self.nmap = nmap or NmapIntegration()

    def run(
        self,
        ports_by_target: Mapping[str, Sequence[tuple[str, int]]],
        scope: ScopeManager,
        *,
        timeout: float | None = None,
    ) -> VulnToolResult:
        if not ports_by_target:
            message = (
                "Nmap NSE --script vuln requires open ports already recorded in a "
                "saved assessment (--from-assessment <id>)."
            )
            return VulnToolResult(
                tool=self.name,
                status="not_applicable",
                errors=[message],
                evidence=[
                    _tool_audit_evidence(
                        self.name,
                        "saved-assessment-ports",
                        decision="not_applicable; no recorded open ports",
                        status="not_applicable",
                        error=message,
                    )
                ],
            )
        if scope.require_confirmation and not self.authorized:
            message = "--authorized confirmation is required for active Nmap NSE scans"
            return VulnToolResult(
                tool=self.name,
                status="skipped",
                targets=list(ports_by_target),
                errors=[message],
                evidence=[
                    _tool_audit_evidence(
                        self.name,
                        ", ".join(ports_by_target),
                        decision="in_scope; active confirmation missing",
                        status="skipped",
                        error=message,
                    )
                ],
            )

        settings = Config.load_tool_settings("nmap_vuln", self.config_path)
        effective_timeout = _effective_timeout(settings.timeout, timeout)
        try:
            scan = self.nmap.scan_vuln_ports(
                ports_by_target,
                scope,
                confirmed=self.authorized,
                timeout=effective_timeout,
                dry_run=self.dry_run,
            )
        except NmapUnavailableError as exc:
            return VulnToolResult(
                tool=self.name,
                status="skipped",
                targets=list(ports_by_target),
                errors=[str(exc)],
                evidence=[
                    _tool_audit_evidence(
                        self.name,
                        ", ".join(ports_by_target),
                        decision="in_scope; tool missing",
                        status="skipped",
                        error=str(exc),
                    )
                ],
            )
        except (NmapError, ScopeError) as exc:
            return VulnToolResult(
                tool=self.name,
                status="failed",
                targets=list(ports_by_target),
                errors=[str(exc)],
                evidence=[
                    _tool_audit_evidence(
                        self.name,
                        ", ".join(ports_by_target),
                        decision=f"error: {exc}",
                        status="failed",
                        error=str(exc),
                    )
                ],
            )

        if self.dry_run:
            return VulnToolResult(
                tool=self.name,
                status="skipped",
                targets=scan.targets,
                errors=["dry-run requested; command not executed"],
                evidence=list(scan.evidence),
            )

        records = list(scan.metadata.get("nse_scripts", []))
        observations = [
            {"kind": obs.kind, "value": dict(obs.value), "asset_id": obs.asset_id, "evidence_ids": list(obs.evidence_ids)}
            for obs in scan.observations
            if obs.kind == "vuln.nmap_nse"
        ]
        findings = list(scan.findings)
        existing_finding_keys = {
            (item.affected_asset, item.evidence) for item in findings
        }
        evidence_ids = [item.id for item in scan.evidence]
        for obs in scan.observations:
            if obs.kind != "vuln.nmap_nse":
                continue
            val = obs.value
            script_id = str(val.get("script_id") or "")
            output = str(val.get("output") or "")
            port = val.get("port")
            proto = str(val.get("protocol") or "")
            port_label = f"{port}/{proto}" if port is not None else "host"
            ev_text = f"port={port_label}; script={script_id}; output={output[:240]}"
            if (obs.asset_id, ev_text) in existing_finding_keys:
                continue
            if _is_non_benign_nse_output(output):
                cves = list(val.get("cves") or [])
                refs = list(val.get("references") or [])
                findings.append(
                    Finding(
                        id=_stable_id(
                            "finding",
                            f"nmap-nse-extra|{obs.asset_id}|{port_label}|{script_id}",
                        ),
                        title=f"Nmap NSE ({script_id}): {val.get('title') or script_id}",
                        description=(
                            f"Nmap NSE `--script vuln` check '{script_id}' reported output on "
                            f"{obs.asset_id} ({port_label}). Verify script output before remediation."
                        ),
                        severity=Severity.MEDIUM if cves else Severity.LOW,
                        category="nmap_nse",
                        affected_asset=obs.asset_id,
                        evidence=ev_text,
                        recommendation=(
                            "Review the Nmap NSE script output and verify whether the target "
                            "service is affected."
                        ),
                        confidence="potential",
                        references=refs or cves,
                        evidence_ids=list(obs.evidence_ids or evidence_ids),
                        verification_status="not_verified",
                    )
                )
        for finding in findings:
            if not finding.evidence_ids and evidence_ids:
                finding.evidence_ids = list(evidence_ids)

        op_errors = [
            str(item.get("error") or "")
            for item in scan.metadata.get("operational_errors", [])
            if item.get("error")
        ]
        status = scan.status
        if status == "completed" and not records:
            status = "no_data"
        return VulnToolResult(
            tool=self.name,
            status=status,
            targets=list(scan.targets),
            records=records,
            observations=observations,
            findings=findings,
            errors=op_errors,
            evidence=list(scan.evidence),
        )


def parse_nuclei_jsonl(output: str) -> VulnToolResult:
    """Parse ProjectDiscovery nuclei `-jsonl` output into structured findings."""
    records: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    findings: list[Finding] = []
    errors: list[str] = []
    seen: set[tuple[str, str, str]] = set()

    rows = _parse_json_or_jsonl(output, errors)
    for row_number, row in rows:
        if not isinstance(row, dict):
            errors.append(f"line {row_number}: expected a JSON object")
            continue
        template_id = _clean_text(
            row.get("template-id") or row.get("templateID") or row.get("template"),
            max_len=120,
        )
        info = row.get("info") if isinstance(row.get("info"), dict) else {}
        name = _clean_text(info.get("name") or template_id or "Nuclei finding", max_len=200)
        raw_severity = info.get("severity") or row.get("severity") or "informational"
        severity = _normalize_severity(str(raw_severity))
        raw_matched = (
            row.get("matched-at")
            or row.get("matched")
            or row.get("url")
            or row.get("host")
            or ""
        )
        if not isinstance(raw_matched, str) or not raw_matched.strip():
            errors.append(f"line {row_number}: missing matched target or URL")
            continue
        matched_url = _sanitize_target_or_url(raw_matched.strip())
        if not matched_url:
            errors.append(f"line {row_number}: invalid matched target or URL")
            continue
        host_value = _clean_text(row.get("host") or "", max_len=255)
        matcher_name = _clean_text(row.get("matcher-name") or "", max_len=120)
        finding_type = _clean_text(row.get("type") or "", max_len=40)
        description = _clean_text(info.get("description") or "", max_len=500)
        references = _normalize_references(info.get("reference"))
        tags = _normalize_tags(info.get("tags"))

        key = (template_id, matched_url, matcher_name)
        if key in seen:
            continue
        seen.add(key)

        record = {
            "template_id": template_id,
            "name": name,
            "severity": severity.value,
            "matched_url": matched_url,
            "host": host_value,
            "references": references,
            "tags": tags,
            "matcher_name": matcher_name,
            "type": finding_type,
            "description": description,
            "source": "nuclei",
        }
        records.append(record)
        observations.append({"kind": "vuln.nuclei_finding", "value": dict(record)})
        findings.append(
            Finding(
                id=_stable_id("finding", f"nuclei|{template_id}|{matched_url}|{matcher_name}"),
                title=f"[{template_id}] {name}" if template_id else name,
                description=description
                or f"Nuclei template '{template_id or name}' matched at {matched_url}.",
                severity=severity,
                category="nuclei",
                affected_asset=matched_url,
                evidence=(
                    f"template_id={template_id}; matched_url={matched_url}"
                    + (f"; matcher={matcher_name}" if matcher_name else "")
                ),
                recommendation=(
                    "Validate the matched response and apply vendor remediation or "
                    "configuration hardening for the affected component."
                ),
                confidence="observed",
                references=references,
                verification_status="template_matched",
            )
        )
        if len(records) >= MAX_VULN_TOOL_RECORDS:
            break

    return VulnToolResult(
        tool="nuclei",
        status="completed" if records else "no_data",
        records=records,
        observations=observations,
        findings=findings,
        errors=errors,
    )


def parse_searchsploit_json(
    output: str,
    *,
    product: str = "",
    version: str = "",
    affected_asset: str = "",
) -> VulnToolResult:
    """Parse local `searchsploit --json` output into potentially relevant exploits."""
    if not output.strip():
        return VulnToolResult(
            tool="searchsploit",
            status="no_data",
            note=SEARCHSPLOIT_DISCLAIMER,
        )
    try:
        payload = json.loads(output)
    except json.JSONDecodeError as exc:
        return VulnToolResult(
            tool="searchsploit",
            status="failed",
            errors=[f"malformed JSON: {exc}"],
            note=SEARCHSPLOIT_DISCLAIMER,
        )
    if not isinstance(payload, dict):
        return VulnToolResult(
            tool="searchsploit",
            status="failed",
            errors=["expected a JSON object from searchsploit"],
            note=SEARCHSPLOIT_DISCLAIMER,
        )

    entries: list[dict[str, Any]] = []
    for key in ("RESULTS_EXPLOIT", "RESULTS_SHELLCODE"):
        raw = payload.get(key)
        if isinstance(raw, list):
            entries.extend(item for item in raw if isinstance(item, dict))

    records: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    findings: list[Finding] = []
    seen_ids: set[tuple[str, str]] = set()
    query_label = " ".join(part for part in (product, version) if part).strip()

    for entry in entries:
        edb_id = _clean_text(str(entry.get("EDB-ID") or ""), max_len=32)
        title = _clean_text(entry.get("Title") or "", max_len=240)
        if not title and not edb_id:
            continue
        dedupe_key = (edb_id, title)
        if dedupe_key in seen_ids:
            continue
        seen_ids.add(dedupe_key)

        codes = _clean_text(entry.get("Codes") or "", max_len=200)
        cves = sorted({m.group(0).upper() for m in _CVE_RE.finditer(f"{title} {codes}")})
        refs = [f"https://www.exploit-db.com/exploits/{edb_id}"] if edb_id else []
        for cve in cves:
            refs.append(f"https://nvd.nist.gov/vuln/detail/{cve}")

        asset_label = affected_asset or query_label or "local-software"
        record = {
            "edb_id": edb_id,
            "title": title,
            "type": _clean_text(entry.get("Type") or "", max_len=40),
            "platform": _clean_text(entry.get("Platform") or "", max_len=60),
            "date_published": _clean_text(
                entry.get("Date_Published") or entry.get("Date") or "",
                max_len=32,
            ),
            "path": _clean_text(entry.get("Path") or "", max_len=240),
            "codes": codes,
            "cves": cves,
            "references": refs,
            "product": product,
            "version": version,
            "affected_asset": asset_label,
            "classification": "potentially relevant exploits",
            "note": SEARCHSPLOIT_DISCLAIMER,
            "source": "searchsploit",
        }
        records.append(record)
        observations.append({"kind": "vuln.searchsploit_match", "value": dict(record)})
        findings.append(
            Finding(
                id=_stable_id(
                    "finding",
                    f"searchsploit|{edb_id}|{asset_label}|{product}|{version}",
                ),
                title=(
                    f"Potentially relevant exploit (EDB-{edb_id}): {title}"
                    if edb_id
                    else f"Potentially relevant exploit: {title}"
                ),
                description=(
                    f"Local Exploit-DB lookup for '{query_label or title}' matched '{title}'. "
                    "This is listed under potentially relevant exploits only: a version match is "
                    "not proof of exploitability."
                ),
                severity=Severity.INFORMATIONAL,
                category="potentially_relevant_exploits",
                affected_asset=asset_label,
                evidence=(
                    f"query={query_label}; edb_id={edb_id or 'unknown'}; "
                    "note=version match is not proof of exploitability"
                ),
                recommendation=(
                    "Confirm the exact installed package build, backported patches, and "
                    "runtime configuration; a version match is not proof of exploitability."
                ),
                confidence="potential",
                references=refs,
                verification_status="not_confirmed",
                evidence_quality="version_match",
            )
        )
        if len(records) >= MAX_VULN_TOOL_RECORDS:
            break

    return VulnToolResult(
        tool="searchsploit",
        status="completed" if records else "no_data",
        records=records,
        observations=observations,
        findings=findings,
        note=SEARCHSPLOIT_DISCLAIMER,
    )


def extract_product_versions(
    scan: ScanResult | None,
    *,
    scope: ScopeManager | None = None,
) -> list[dict[str, str]]:
    """Extract normalized (product, version, asset) records from prior observations."""
    if scan is None:
        return []
    extracted: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def add_pair(product: str, version: str, asset: str, source: str) -> None:
        clean_product = _clean_text(product, max_len=100)
        clean_version = _clean_text(version, max_len=60)
        if not clean_product or not clean_version:
            return
        if not _VERSION_DIGIT_RE.search(clean_version):
            return
        clean_asset = _clean_text(asset, max_len=255)
        if scope is not None and clean_asset and not _in_scope_asset(clean_asset, scope):
            return
        key = (clean_product.lower(), clean_version.lower(), clean_asset.lower())
        if key in seen:
            return
        seen.add(key)
        extracted.append(
            {
                "product": clean_product,
                "version": clean_version,
                "asset": clean_asset,
                "source": source,
            }
        )

    for host in scan.hosts:
        for port in host.ports:
            if port.state.lower() != "open":
                continue
            prod = port.product or port.service
            add_pair(prod, port.version, host.address, "network.port")

    for obs in scan.observations:
        val = obs.value if isinstance(obs.value, dict) else {}
        if obs.kind == "network.port":
            add_pair(
                str(val.get("product") or val.get("service") or ""),
                str(val.get("version") or ""),
                obs.asset_id,
                obs.source,
            )
        elif obs.kind == "web.technology_hint":
            add_pair(
                str(val.get("name") or ""),
                str(val.get("version") or ""),
                str(val.get("endpoint") or obs.asset_id),
                obs.source,
            )
        elif obs.kind == "web.httpx_fingerprint":
            url = str(val.get("url") or obs.asset_id)
            for tech in val.get("technologies") or ():
                name, ver = _split_product_version(str(tech))
                add_pair(name, ver, url, "httpx")
            server_name, server_ver = _split_product_version(str(val.get("server") or ""))
            add_pair(server_name, server_ver, url, "httpx")

    web_tools = scan.metadata.get("web_tools")
    if isinstance(web_tools, dict):
        for item in web_tools.get("httpx") or ():
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "")
            for tech in item.get("technologies") or ():
                name, ver = _split_product_version(str(tech))
                add_pair(name, ver, url, "httpx")
            server_name, server_ver = _split_product_version(str(item.get("server") or ""))
            add_pair(server_name, server_ver, url, "httpx")

    return extracted


def extract_recorded_ports(
    scan: ScanResult | None,
    *,
    scope: ScopeManager | None = None,
    filter_target: str = "",
) -> dict[str, list[tuple[str, int]]]:
    """Extract open (protocol, port) pairs per in-scope host from a saved assessment."""
    if scan is None:
        return {}
    ports_by_host: dict[str, list[tuple[str, int]]] = {}
    filter_norm = ""
    if filter_target:
        identity = normalize_target(filter_target)
        filter_norm = identity.hostname.casefold().rstrip(".")

    for host in scan.hosts:
        address = (host.address or "").strip()
        if not address or address == "unknown":
            continue
        if filter_norm:
            candidates = {
                address.casefold().rstrip("."),
                *(name.casefold().rstrip(".") for name in host.hostnames if name),
            }
            if filter_norm not in candidates:
                continue
        if scope is not None:
            try:
                scope.validate_target(address, resolve=False)
            except ScopeError:
                continue
        for port in host.ports:
            if port.state.lower() != "open" or port.number is None:
                continue
            proto = (port.protocol or "tcp").strip().lower()
            if proto not in {"tcp", "udp"}:
                continue
            bucket = ports_by_host.setdefault(address, [])
            item = (proto, port.number)
            if item not in bucket:
                bucket.append(item)

    if not ports_by_host:
        for obs in scan.observations:
            if obs.kind != "network.port":
                continue
            val = obs.value if isinstance(obs.value, dict) else {}
            if str(val.get("state") or "").lower() != "open":
                continue
            port_num = val.get("number")
            proto = str(val.get("protocol") or "tcp").strip().lower()
            address = (obs.asset_id or "").strip()
            if (
                not address
                or address == "unknown"
                or isinstance(port_num, bool)
                or not isinstance(port_num, int)
                or not 1 <= port_num <= 65535
                or proto not in {"tcp", "udp"}
            ):
                continue
            if filter_norm and address.casefold().rstrip(".") != filter_norm:
                continue
            if scope is not None:
                try:
                    scope.validate_target(address, resolve=False)
                except ScopeError:
                    continue
            bucket = ports_by_host.setdefault(address, [])
            item = (proto, port_num)
            if item not in bucket:
                bucket.append(item)
    return ports_by_host


def run_vuln_tools(
    targets: Sequence[str],
    scope: ScopeManager,
    *,
    steps: Iterable[str],
    product_versions: Sequence[Mapping[str, Any]] = (),
    recorded_ports: Mapping[str, Sequence[tuple[str, int]]] | None = None,
    authorized: bool = False,
    dry_run: bool = False,
    config_path: str | Path | None = None,
    timeout: float | None = None,
) -> list[VulnToolResult]:
    """Execute only the explicitly requested vulnerability tool adapters."""
    selected = tuple(dict.fromkeys(step.lower() for step in steps))
    results: list[VulnToolResult] = []
    for step in selected:
        if step == "nuclei":
            results.append(
                NucleiAdapter(
                    config_path, authorized=authorized, dry_run=dry_run
                ).run(targets, scope, timeout=timeout)
            )
        elif step == "searchsploit":
            results.append(
                SearchsploitAdapter(
                    config_path, authorized=authorized, dry_run=dry_run
                ).run(product_versions, scope, timeout=timeout)
            )
        elif step in {"nmap_vuln", "nse_vuln", "nse"}:
            results.append(
                NmapVulnAdapter(
                    config_path, authorized=authorized, dry_run=dry_run
                ).run(recorded_ports or {}, scope, timeout=timeout)
            )
    return results


def _prepare_nuclei_targets(
    targets: Sequence[str],
    scope: ScopeManager,
) -> tuple[list[str], VulnToolResult | None]:
    if not targets:
        return [], VulnToolResult("nuclei", "no_data")
    if len(targets) > MAX_VULN_TARGETS:
        return [], VulnToolResult(
            "nuclei",
            "failed",
            errors=[f"Refusing to probe more than {MAX_VULN_TARGETS} targets."],
        )
    validated: list[str] = []
    for target in targets:
        candidate = str(target).strip()
        if not candidate:
            continue
        try:
            if "://" in candidate:
                validated.append(scope.validate_url(candidate))
            else:
                validated.append(scope.validate_target(candidate, resolve=False))
        except ScopeError as exc:
            return [], VulnToolResult(
                "nuclei",
                "skipped",
                targets=[candidate],
                errors=[str(exc)],
                evidence=[
                    _tool_audit_evidence(
                        "nuclei",
                        candidate,
                        decision=f"rejected: {exc}",
                        status="skipped",
                        error=str(exc),
                    )
                ],
            )
    if not validated:
        return [], VulnToolResult("nuclei", "no_data")
    return list(dict.fromkeys(validated)), None


def _apply_scope_to_nuclei_result(
    result: VulnToolResult, scope: ScopeManager
) -> None:
    in_scope_records: list[dict[str, Any]] = []
    in_scope_observations: list[dict[str, Any]] = []
    in_scope_findings: list[Finding] = []
    rejected: set[str] = set()

    for record, observation, finding in zip(
        result.records, result.observations, result.findings
    ):
        matched = str(record.get("matched_url") or "")
        if _is_matched_in_scope(matched, scope):
            record["scope_decision"] = "in_scope"
            value = observation.get("value")
            if isinstance(value, dict):
                value["scope_decision"] = "in_scope"
            in_scope_records.append(record)
            in_scope_observations.append(observation)
            in_scope_findings.append(finding)
        elif matched:
            rejected.add(matched)

    result.records = in_scope_records
    result.observations = in_scope_observations
    result.findings = in_scope_findings
    result.out_of_scope_targets = sorted(set(result.out_of_scope_targets) | rejected)
    if result.status == "completed" and not result.records:
        result.status = "no_data"


def _is_matched_in_scope(target: str, scope: ScopeManager) -> bool:
    if not target:
        return False
    try:
        if "://" in target:
            scope.validate_url(target)
        else:
            host = target.split(":", 1)[0] if target.count(":") == 1 else target
            scope.validate_target(host, resolve=False)
    except ScopeError:
        return False
    return True


def _in_scope_asset(asset: str, scope: ScopeManager) -> bool:
    if asset.startswith("web:"):
        host = asset.split(":", 2)[1]
    elif "://" in asset:
        try:
            scope.validate_url(asset)
            return True
        except ScopeError:
            return False
    else:
        host = asset
    try:
        scope.validate_target(host, resolve=False)
        return True
    except ScopeError:
        return False


def _prepare_searchsploit_queries(
    product_versions: Sequence[Mapping[str, Any]],
    scope: ScopeManager,
) -> list[dict[str, Any]]:
    queries: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in product_versions:
        if not isinstance(item, Mapping):
            continue
        product = _clean_text(item.get("product") or item.get("name") or "", max_len=100)
        version = _clean_text(item.get("version") or "", max_len=60)
        asset = _clean_text(item.get("asset") or "", max_len=255)
        if not product or not version or not _VERSION_DIGIT_RE.search(version):
            continue
        if asset and not _in_scope_asset(asset, scope):
            continue
        tokens = _build_searchsploit_tokens(product, version)
        if not tokens:
            continue
        key = (product.lower(), version.lower(), asset.lower())
        if key in seen:
            continue
        seen.add(key)
        queries.append(
            {
                "product": product,
                "version": version,
                "asset": asset,
                "tokens": tokens,
            }
        )
    return queries


def _build_searchsploit_tokens(product: str, version: str) -> list[str]:
    product_tokens = [tok.strip() for tok in product.split() if tok.strip()]
    version_tokens = [tok.strip() for tok in version.split() if tok.strip()]
    if not product_tokens or not version_tokens:
        return []
    tokens: list[str] = []
    for cleaned in (*product_tokens, *version_tokens)[:12]:
        if cleaned.startswith("-") or not _SAFE_TERM_RE.match(cleaned):
            return []
        tokens.append(cleaned)
    return tokens


def _split_product_version(raw: str) -> tuple[str, str]:
    text = raw.strip()
    if not text:
        return "", ""
    for sep in (":", "/"):
        if sep in text:
            name, ver = text.split(sep, 1)
            if name.strip() and _VERSION_DIGIT_RE.search(ver):
                return name.strip(), ver.strip().split()[0]
    match = re.match(r"^([A-Za-z0-9._-]+)\s+(\d+(?:\.\d+){0,3}[^\s]*)$", text)
    if match:
        return match.group(1), match.group(2)
    return text, ""


def _execution_error(
    execution: ToolExecution,
    tool_name: str,
    targets: list[str],
) -> VulnToolResult:
    evidence = [execution.evidence] if execution.evidence is not None else []
    return VulnToolResult(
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
    command: Sequence[str] = (),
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
    digest = hashlib.sha256(output_bytes).hexdigest()
    if len(output_bytes) > 32_768:
        raw_output = json.dumps(
            {
                "truncated": True,
                "sha256": digest,
                "bytes": len(output_bytes),
            },
            sort_keys=True,
        )
    payload = {
        "tool": tool_name,
        "version": "",
        "arguments": list(command),
        "timestamp": timestamp,
        "scope_decision": decision,
        "status": status,
        "returncode": returncode,
        "output": raw_output,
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
        collection_method="subprocess" if command else "scope-check",
        provenance={
            "tool": tool_name,
            "version": "",
            "arguments": list(command),
            "scope_decision": decision,
            "status": status,
            "output_sha256": digest,
        },
    )


def _effective_timeout(configured: float, override: float | None) -> float:
    return min(configured, override) if override is not None else configured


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


def _sanitize_target_or_url(raw: str) -> str:
    if "://" not in raw:
        cleaned = _clean_text(raw, max_len=255)
        if not cleaned or any(ch.isspace() for ch in cleaned):
            return ""
        return cleaned
    try:
        parsed = urlsplit(raw)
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


def _normalize_severity(raw: str) -> Severity:
    lowered = raw.strip().lower()
    if lowered == "critical":
        return Severity.CRITICAL
    if lowered == "high":
        return Severity.HIGH
    if lowered == "medium":
        return Severity.MEDIUM
    if lowered == "low":
        return Severity.LOW
    return Severity.INFORMATIONAL


def _normalize_references(raw: Any) -> list[str]:
    if isinstance(raw, str):
        items = [raw]
    elif isinstance(raw, list):
        items = [str(item) for item in raw if isinstance(item, (str, int))]
    else:
        items = []
    return list(
        dict.fromkeys(
            clean
            for clean in (_clean_text(item, max_len=300) for item in items)
            if clean
        )
    )[:20]


def _normalize_tags(raw: Any) -> list[str]:
    if isinstance(raw, str):
        items = [part.strip() for part in raw.split(",") if part.strip()]
    elif isinstance(raw, list):
        items = [str(item).strip() for item in raw if isinstance(item, str) and item.strip()]
    else:
        items = []
    return list(dict.fromkeys(item[:64] for item in items))[:20]


def _is_non_benign_nse_output(output: str) -> bool:
    lowered = output.lower().strip()
    if not lowered:
        return False
    return not any(marker in lowered for marker in _BENIGN_NSE_MARKERS)


def _clean_text(value: Any, *, max_len: int) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(value.split())[:max_len]


def _as_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    return (
        value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value
    )


def _stable_id(prefix: str, value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:20]
    return f"{prefix}-{digest}"

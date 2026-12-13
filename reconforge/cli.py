"""ReconForge command-line interface."""

from __future__ import annotations

import argparse
import configparser
import hashlib
import json
import logging
import math
import sqlite3
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import ClassVar
from urllib.parse import urlsplit, urlunsplit

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

try:
    from rich import box
    from rich.live import Live
except ImportError:  # pragma: no cover - fallback when rich extras are absent
    box = None  # type: ignore[assignment]
    Live = None  # type: ignore[assignment]

from . import __version__
from .config import Config
from .core.dependencies import ApprovalResponse
from .core.engine import CoreEngine
from .core.exceptions import ConfigurationError, ScopeError
from .core.models import Asset, Evidence, Finding, Host, Port, ScanResult, Severity
from .core.observation_details import format_observation_details
from .core.orchestrator import AssessmentOrchestrator
from .core.outcomes import (
    format_duration_ms,
    module_error_text,
    module_status_description,
    operational_errors,
)
from .core.registry import built_in_registry
from .core.scope import ScopeManager, normalize_target
from .http_inspector import HttpInspectionError, HttpInspectionResult, inspect_http_url
from .integrations.nmap import NmapError
from .integrations.tool_adapter import (
    HttpxToolAdapter,
    ToolAdapter,
    ToolAdapterError,
    format_tool_status_table,
)
from .modules.analysis.comparison import compare_scans
from .modules.osint.module import OSINTModule
from .modules.security.checks import attach_http_evidence
from .modules.vuln.tools import (
    NucleiAdapter,
    SearchsploitAdapter,
    extract_product_versions,
    extract_recorded_ports,
    run_vuln_tools,
)
from .modules.web.dns import resolve_authorized_target
from .modules.web.tls import inspect_tls
from .modules.web.tools import FfufAdapter, HttpxAdapter, KatanaAdapter, run_web_tools
from .reporter import generate_report, write_report
from .reporting.exports import generate_csv, generate_sarif
from .reporting.html import generate_html_report
from .reporting.json_report import generate_json_report
from .storage.database import Database
from .theme import (
    BANNER_SUBTITLE,
    BANNER_TITLE,
    SEVERITY_ORDER,
    TERMINAL_ACCENT,
    TERMINAL_HEADER_STYLE,
    format_status_label,
    is_ascii_fallback,
    severity_color,
    severity_label,
    severity_rank,
    status_color,
)


def _add_maintenance_commands(
    parser: argparse.ArgumentParser,
) -> argparse._SubParsersAction:
    commands = parser.add_subparsers(
        dest="command",
        metavar="{doctor,modules,scan,analyze,web,inspect-http,assets,report,compare,"
        "history,config}",
    )

    commands.add_parser("doctor", help="Check configuration and optional tool availability.")
    modules = commands.add_parser("modules", help="List trusted built-in modules and their status.")
    modules.add_argument("--info", metavar="MODULE", help="Show metadata for one short module name.")

    scan = commands.add_parser("scan", help="Run a scoped Nmap service scan.")
    scan.add_argument("target", help="One target that must already be authorized in legacy scope.")
    scan.add_argument("--timeout", type=float, default=600.0, help="Nmap timeout (maximum 3600 seconds).")

    analyze = commands.add_parser("analyze", help="Import Nmap XML and generate a report.")
    analyze.add_argument("-i", "--input", required=True, help="Path to Nmap XML input.")
    analyze.add_argument("-o", "--output", help="Report directory (defaults to configured output directory).")
    analyze.add_argument(
        "--format",
        choices=("markdown", "html", "json", "sarif", "csv"),
        default="markdown",
    )
    analyze.add_argument("--url", action="append", default=[], help="Explicit in-scope URL for optional HTTP inspection.")
    analyze.add_argument("--http", action="store_true", help="Opt in to inspection of supplied --url values.")
    analyze.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout in seconds.")
    analyze.add_argument("--force", action="store_true", help="Overwrite an existing report.")

    web = commands.add_parser("web", help="Inspect one explicitly authorized web/DNS target.")
    web_target = web.add_mutually_exclusive_group(required=True)
    web_target.add_argument("--url", help="Explicit in-scope HTTP(S) URL.")
    web_target.add_argument("--dns", help="Resolve one explicitly in-scope hostname.")
    web.add_argument("--tls", action="store_true", help="Also inspect HTTPS certificate and negotiated TLS.")
    web.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout in seconds.")

    legacy_http = commands.add_parser(
        "inspect-http", help="Compatibility alias for one explicit web inspection."
    )
    legacy_http.add_argument("--url", required=True, help="Explicit in-scope HTTP(S) URL.")
    legacy_http.add_argument("--timeout", type=float, default=10.0)

    commands.add_parser("assets", help="List assets observed in saved assessments.")

    report = commands.add_parser("report", help="Render a saved assessment in Markdown, HTML, or JSON.")
    report.add_argument("scan_id", help="Assessment identifier from `reconforge history`.")
    report.add_argument(
        "--format",
        choices=("markdown", "html", "json", "sarif", "csv"),
        default="markdown",
    )
    report.add_argument("-o", "--output", help="Report directory (defaults to configured output directory).")
    report.add_argument("--force", action="store_true", help="Overwrite an existing report.")

    compare = commands.add_parser("compare", help="Compare two saved assessment results.")
    compare.add_argument("previous_scan_id")
    compare.add_argument("current_scan_id")

    commands.add_parser("history", help="List locally saved assessments.")

    config = commands.add_parser("config", help="Inspect, initialize, or validate configuration.")
    config_commands = config.add_subparsers(dest="config_action", required=True)
    config_commands.add_parser("show", help="Display effective configuration.")
    config_commands.add_parser("init", help="Create a private default config without overwriting.")
    config_commands.add_parser("validate", help="Validate the selected configuration file.")
    return commands


class _UnifiedArgumentParser(argparse.ArgumentParser):
    """Route positional assessments through the same parser as maintenance commands."""

    _MAINTENANCE_COMMANDS: ClassVar[frozenset[str]] = frozenset({
        "doctor",
        "modules",
        "scan",
        "analyze",
        "web",
        "inspect-http",
        "assets",
        "report",
        "compare",
        "history",
        "config",
    })
    _GLOBAL_FLAGS: ClassVar[frozenset[str]] = frozenset(
        {"-v", "--verbose", "-q", "--quiet", "--no-color"}
    )
    def parse_args(self, args=None, namespace=None):
        argv = list(sys.argv[1:] if args is None else args)
        if not argv:
            return super().parse_args(argv, namespace)

        global_argv = []
        assessment_argv = []
        index = 0
        while index < len(argv):
            item = argv[index]
            if item == "--config":
                global_argv.extend(argv[index:index + 2])
                index += 2
                continue
            if item.startswith("--config=") or item in self._GLOBAL_FLAGS:
                global_argv.append(item)
                index += 1
                continue
            assessment_argv.append(item)
            index += 1

        if assessment_argv and assessment_argv[0] in {
            "-h",
            "--help",
            "--version",
        }:
            return super().parse_args(global_argv + assessment_argv, namespace)
        if assessment_argv and assessment_argv[0] in self._MAINTENANCE_COMMANDS:
            routed = global_argv + assessment_argv
        else:
            routed = global_argv + ["assessment"] + assessment_argv
        return super().parse_args(routed, namespace)


def _add_assessment_arguments(parser: argparse.ArgumentParser) -> None:
    registry = built_in_registry()
    parser.add_argument("-A", action="store_true", help="Run all registered and applicable modules.")
    for alias in registry.aliases():
        module = registry.get(alias)
        parser.add_argument(
            f"-{alias}",
            action="store_true",
            help=module.metadata.description,
        )
    parser.add_argument(
        "--httpx",
        "-httpx",
        action="store_true",
        help="Run ProjectDiscovery httpx (-json) fingerprinting on scoped web targets.",
    )
    parser.add_argument(
        "--katana",
        "-katana",
        action="store_true",
        help="Run katana (-jsonl) crawling on scoped web targets.",
    )
    parser.add_argument(
        "--ffuf",
        "-ffuf",
        action="store_true",
        help="Run ffuf (-of json) content discovery on scoped web targets.",
    )
    parser.add_argument(
        "--nuclei",
        "-nuclei",
        action="store_true",
        help="Run ProjectDiscovery nuclei (-jsonl) with safe config defaults.",
    )
    parser.add_argument(
        "--searchsploit",
        "-searchsploit",
        action="store_true",
        help="Run local offline Exploit-DB lookup (searchsploit --json) on observed product/version pairs.",
    )
    parser.add_argument(
        "--nmap-vuln",
        "-nmap-vuln",
        "--nse-vuln",
        dest="nmap_vuln",
        action="store_true",
        help="Run Nmap --script vuln on open ports already recorded in a saved assessment.",
    )
    parser.add_argument(
        "--url",
        action="append",
        default=[],
        help="Explicit in-scope HTTP(S) URL target (repeatable).",
    )
    parser.add_argument(
        "--from-assessment",
        metavar="SCAN_ID",
        help="Reuse in-scope hosts and endpoints from a saved assessment.",
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="One IPv4/IPv6 address or hostname, or an HTTP(S) URL for web/TLS.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        help="Cap module timeouts in seconds (maximum 3600).",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm authorization before an active ToolAdapter runs.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print ToolAdapter argument lists without executing tools.",
    )
    parser.add_argument("--output-dir", help="Assessment report directory.")
    parser.add_argument("--database", help="SQLite assessment history path.")
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Default additional module dependency requests to denied.",
    )
    parser.add_argument(
        "--approve-dependencies",
        action="store_true",
        help="Explicitly approve suggested additional modules for this assessment.",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the positional-target module selection CLI."""
    parser = _UnifiedArgumentParser(
        prog="reconforge-scope",
        description="ReconForge Scope 3.1.0 — scoped reconnaissance and assessment.",
        epilog=(
            "Examples: reconforge-scope -A lab.example.test; "
            "reconforge-scope -scan -web 192.0.2.10"
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--config",
        help="Optional general-preferences INI file; target entries are ignored.",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable diagnostic logging.")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress non-error output.")
    parser.add_argument("--no-color", action="store_true", help="Disable terminal colors.")
    commands = _add_maintenance_commands(parser)
    assessment = commands.add_parser(
        "assessment",
        help=argparse.SUPPRESS,
    )
    commands._choices_actions = [
        action
        for action in commands._choices_actions
        if action.dest != "assessment"
    ]
    _add_assessment_arguments(assessment)
    return parser


def build_maintenance_parser() -> argparse.ArgumentParser:
    """Compatibility alias for callers that previously built the maintenance parser."""
    return build_parser()


def _run_maintenance_info(args, config, emit) -> int:
    tools = (
        ToolAdapter(
            "nmap",
            install_hint="Install Nmap with your operating system package manager.",
            scope=config.scope,
            active=True,
            executable="nmap",
            version_args=("--version",),
            config_path=config.path,
        ),
        HttpxToolAdapter(
            install_hint=HttpxAdapter.install_hint,
            scope=config.scope,
            active=True,
            config_path=config.path,
        ),
        ToolAdapter(
            "katana",
            install_hint=KatanaAdapter.install_hint,
            scope=config.scope,
            active=True,
            version_args=("-version",),
            config_path=config.path,
        ),
        ToolAdapter(
            "ffuf",
            install_hint=FfufAdapter.install_hint,
            scope=config.scope,
            active=True,
            version_args=("-V",),
            config_path=config.path,
        ),
        ToolAdapter(
            "nuclei",
            install_hint=NucleiAdapter.install_hint,
            scope=config.scope,
            active=True,
            version_args=("-version",),
            config_path=config.path,
        ),
        ToolAdapter(
            "searchsploit",
            install_hint=SearchsploitAdapter.install_hint,
            scope=config.scope,
            active=False,
            version_args=("-h",),
            config_path=config.path,
        ),
    )
    if args.command == "config":
        if args.config_action == "init":
            destination = config.initialize_file()
            emit(f"Configuration created: {destination}")
        elif args.config_action == "validate":
            emit(f"Configuration is valid: {config.path}")
        else:
            emit(f"Path: {config.path}")
            emit(f"Authorized targets: {', '.join(config.targets)}")
            emit(f"Output directory: {config.output_directory}")
            emit(f"Database: {config.database_path}")
            emit(f"Network enabled: {str(config.network_enabled).lower()}")
            emit(f"Web enabled: {str(config.web_enabled).lower()}")
        return 0

    if args.command == "doctor":
        emit("RECONFORGE")
        emit(f"SCOPED RECONNAISSANCE AND ASSESSMENT · v{__version__}")
        emit(f"Python: {sys.version.split()[0]}")
        emit(
            f"Configuration: {config.path} "
            f"({'present' if config.path.exists() else 'defaults in use'})"
        )
        nmap = tools[0].status()
        if nmap.installed:
            emit(f"Nmap: {nmap.version}")
        else:
            emit("Nmap: unavailable (tool not installed: nmap)")
            emit("XML import, web inspection, and report features remain available.")
        emit("Tools:")
        emit(format_tool_status_table(tools))
        return 0

    registry = built_in_registry(config)
    if getattr(args, "info", None):
        short = args.info.lower()
        aliases = {
            "scan": "network.scan",
            "web": "web.inspect",
            "dns": "web.dns",
            "tls": "web.tls",
            "osint": "osint.public",
            "vuln": "vuln.intelligence",
            "map": "map.graph",
        }
        entry = registry.get(aliases.get(short, short))
        metadata = entry.metadata
        emit(f"Name: {short}")
        emit(f"Implementation: {metadata.name}")
        emit(f"Version: {metadata.version}")
        emit(f"Description: {metadata.description}")
        emit(f"Dependencies: {', '.join(metadata.dependencies) or 'none'}")
        emit(f"Supported targets: {', '.join(metadata.supported_targets)}")
        emit(f"Required inputs: {', '.join(metadata.required_inputs) or 'none'}")
        emit(f"Provided outputs: {', '.join(metadata.provided_outputs) or 'none'}")
        emit(f"Execution mode: {metadata.execution_mode}")
        emit(f"Default timeout: {metadata.default_timeout}s")
        emit(f"Enabled: {str(entry.enabled).lower()}")
        emit("Tools:")
        emit(format_tool_status_table(tools))
        return 0
    for entry in registry.entries():
        module = entry.module
        emit(
            f"{module.name:<18} {module.category:<10} "
            f"{'enabled' if entry.enabled else 'disabled':<8} "
            f"v{module.version} — {module.description}"
        )
    emit("Tools:")
    emit(format_tool_status_table(tools))
    return 0


def _render(scan: ScanResult, fmt: str, http_results=()) -> str:
    if fmt == "html":
        return generate_html_report(scan)
    if fmt == "json":
        return generate_json_report(scan)
    if fmt == "sarif":
        return generate_sarif(scan)
    if fmt == "csv":
        return generate_csv(scan)
    return generate_report(scan, http_results)


def _write_assessment_report(
    scan: ScanResult,
    fmt: str,
    output: str | None,
    force: bool,
    http_results=(),
) -> Path:
    extension = {
        "markdown": "md",
        "html": "html",
        "json": "json",
        "sarif": "sarif",
        "csv": "csv",
    }[fmt]
    directory = output or "reports"
    return write_report(
        _render(scan, fmt, http_results),
        output_directory=directory,
        filename=f"reconforge-{scan.scan_id}.{extension}",
        overwrite=force,
    )


def _run_maintenance(args: argparse.Namespace) -> int:
    if args.command is None:
        build_maintenance_parser().print_help()
        return 0

    def emit(*values, **kwargs) -> None:
        if not args.quiet or kwargs.get("file") is sys.stderr:
            print(*values, **kwargs)

    config = Config.load(args.config)
    database = Database(config.database_path)

    if args.command in {"config", "doctor", "modules"}:
        return _run_maintenance_info(args, config, emit)

    if args.command == "inspect-http":
        if not config.web_enabled:
            raise RuntimeError("Web module is disabled in configuration")
        url = config.scope.validate_url(args.url)
        inspection = inspect_http_url(
            url, timeout=args.timeout, scope=config.scope, confirmed=True
        )
        if inspection.status_code is not None:
            emit(f"URL: {inspection.url}\nStatus: {inspection.status_code}")
        if inspection.missing_security_headers:
            emit("Missing headers: " + ", ".join(inspection.missing_security_headers))
        if inspection.error:
            emit(f"Error: {inspection.error}", file=sys.stderr)
            return 1
        return 0

    engine = CoreEngine(config, database)
    if args.command == "scan":
        targets = [args.target]
        if any(target.lower().startswith(("http://", "https://")) for target in targets):
            raise NmapError(
                "Configured URL targets are web-only; select IP, CIDR, or hostname targets for Nmap"
            )
        prepared = [config.scope.resolve_target(target) for target in targets]
        for target in prepared:
            emit(f"Resolved scan destinations: {target.display}")
        result = engine.scan_network(
            prepared, confirmed=True, timeout=args.timeout
        )
        emit(f"Assessment {result.scan_id} completed: {len(result.hosts)} host(s) observed.")
        return 0

    if args.command == "analyze":
        if args.http and not args.url:
            raise HttpInspectionError("--http requires at least one explicit --url")
        if args.http and len(args.url) > 20:
            raise HttpInspectionError("A single analysis can inspect at most 20 URLs")
        http_results: list[HttpInspectionResult] = []
        urls = []
        if args.http:
            if not config.web_enabled:
                raise RuntimeError("Web module is disabled in configuration")
            urls = [config.scope.validate_url(url) for url in args.url]
        result = engine.import_nmap_xml(args.input)
        if args.http:
            http_results = [
                inspect_http_url(
                    url, timeout=args.timeout, scope=config.scope, confirmed=True
                )
                for url in urls
            ]
            operational_errors = [
                {"url": inspection.url, "error": inspection.error}
                for inspection in http_results
                if inspection.error
            ]
            if operational_errors:
                result.status = "partial"
                result.metadata["operational_errors"] = operational_errors
            for inspection in http_results:
                attach_http_evidence(result, inspection, source="web")
                result.findings.extend(inspection.findings)
            result.metadata["http_inspections"] = [
                {
                    "url": item.url,
                    "final_url": item.final_url,
                    "status_code": item.status_code,
                    "headers": item.headers,
                    "response_time_ms": item.response_time_ms,
                    "content_type": item.content_type,
                    "server": item.server,
                    "technologies": item.technologies,
                    "error": item.error,
                }
                for item in http_results
            ]
            engine.save_result(result)
        destination = _write_assessment_report(
            result, args.format, args.output or config.output_directory, args.force, http_results
        )
        database.add_report(result.scan_id, str(destination))
        emit(f"Report written: {destination}")
        return 1 if args.http and any(item.error for item in http_results) else 0

    if args.command == "web":
        if not config.web_enabled:
            raise RuntimeError("Web module is disabled in configuration")
        if args.dns:
            target = args.dns
            if _is_ip_target(target):
                emit("DNS resolution is not applicable to an IP target.", file=sys.stderr)
                return 1
            addresses = resolve_authorized_target(
                target, config.scope, confirmed=True
            )
            emit(f"{target}: {', '.join(addresses)}")
            result = ScanResult(
                scan_type="dns",
                targets=[target],
                assets=[
                    Asset(
                        id=f"{target}/{address}",
                        address=address,
                        hostname=target,
                        asset_type="dns",
                        metadata={"record_type": "A_or_AAAA"},
                    )
                    for address in addresses
                ],
                metadata={"dns": {"hostname": target, "addresses": addresses}},
            )
            engine.save_result(result)
            emit(f"Saved assessment: {result.scan_id}")
            return 0
        url = config.scope.validate_url(args.url)
        if args.tls and not url.lower().startswith("https://"):
            raise ValueError("--tls requires an https:// URL")
        inspection = inspect_http_url(
            url, timeout=args.timeout, scope=config.scope, confirmed=True
        )
        hostname = urlsplit(url).hostname or ""
        result = ScanResult(
            scan_type="web",
            targets=[url],
            findings=list(inspection.findings),
            metadata={
                "http": {
                    "url": inspection.url,
                    "final_url": inspection.final_url,
                    "status_code": inspection.status_code,
                    "headers": inspection.headers,
                    "response_time_ms": inspection.response_time_ms,
                    "content_type": inspection.content_type,
                    "server": inspection.server,
                    "technologies": inspection.technologies,
                    "error": inspection.error,
                }
            },
            assets=[
                Asset(
                    id=url,
                    address=hostname,
                    hostname=hostname,
                    asset_type="web",
                    metadata={"url": url},
                )
            ],
        )
        attach_http_evidence(result, inspection, source="web", asset_id=url)
        if args.tls:
            tls_result = inspect_tls(
                url, config.scope, timeout=min(args.timeout, 30), confirmed=True
            )
            result.metadata["tls"] = asdict(tls_result)
            tls_findings = _tls_findings(tls_result)
            if tls_findings:
                certificate_value = json.dumps(asdict(tls_result), sort_keys=True)
                certificate_id = "evidence-tls-" + hashlib.sha256(
                    certificate_value.encode()
                ).hexdigest()[:20]
                result.evidence.append(
                    Evidence(certificate_id, "tls", certificate_value)
                )
                for finding in tls_findings:
                    finding.evidence_ids = [certificate_id]
            result.findings.extend(tls_findings)
            if tls_result.error:
                result.status = "partial"
                result.metadata.setdefault("operational_errors", []).append(
                    {"component": "tls", "target": url, "error": tls_result.error}
                )
                emit(f"TLS inspection warning: {tls_result.error}", file=sys.stderr)
        if inspection.error:
            result.status = "partial"
            result.metadata.setdefault("operational_errors", []).append(
                {"component": "http", "target": url, "error": inspection.error}
            )
            emit(f"HTTP inspection warning: {inspection.error}", file=sys.stderr)
        engine.save_result(result)
        if inspection.status_code is not None:
            emit(f"Status: {inspection.status_code} · response {inspection.response_time_ms} ms")
        emit(f"Saved assessment: {result.scan_id}")
        return 1 if inspection.error or (args.tls and tls_result.error) else 0

    if args.command == "assets":
        for asset in database.list_assets():
            emit(f"{asset['address']:<40} {asset['hostname']}")
        return 0

    if args.command == "history":
        scans = database.list_scans()
        if not scans:
            emit("No assessments found.")
        for scan in scans:
            emit(
                f"{scan['scan_id']}  {scan['start_time']}  {scan['scan_type']}  "
                f"{scan['status']}  {', '.join(scan['targets'])}"
            )
        return 0

    if args.command == "compare":
        previous = database.get_scan(args.previous_scan_id)
        current = database.get_scan(args.current_scan_id)
        emit(json.dumps(compare_scans(previous, current), indent=2, sort_keys=True))
        return 0

    if args.command == "report":
        result = database.get_scan(args.scan_id)
        destination = _write_assessment_report(
            result, args.format, args.output or config.output_directory, args.force
        )
        database.add_report(result.scan_id, str(destination))
        emit(f"Report written: {destination}")
        return 0

    raise ValueError(f"Unknown command: {args.command}")


def _tls_findings(result) -> list[Finding]:
    findings: list[Finding] = []
    if result.expired:
        findings.append(
            Finding(
                id=_tls_id(result.host, "expired"),
                title="TLS certificate is expired",
                description="The verified certificate validity period has ended.",
                severity=Severity.MEDIUM,
                category="tls",
                affected_asset=result.host,
                evidence=f"Certificate notAfter: {result.not_after}",
                recommendation="Renew the certificate and verify automated renewal.",
                confidence="observed",
            )
        )
    if result.hostname_matches is False:
        findings.append(
            Finding(
                id=_tls_id(result.host, "hostname"),
                title="TLS certificate hostname verification failed",
                description="The presented certificate did not verify for the requested hostname.",
                severity=Severity.MEDIUM,
                category="tls",
                affected_asset=result.host,
                evidence=result.error,
                recommendation="Install a certificate with a subject alternative name matching the requested hostname.",
                confidence="observed",
            )
        )
    return findings


def _tls_id(host: str, check: str) -> str:
    return "tls-" + hashlib.sha256(f"{host}|{check}".encode()).hexdigest()[:16]


def _is_ip_target(value: str) -> bool:
    return normalize_target(value).is_ip


def _handle_exception(exc: Exception, verbose: bool) -> int:
    logger = logging.getLogger(__name__)
    if verbose:
        logger.exception("Command failed")
    print(f"Error: {exc}", file=sys.stderr)
    return 2


def _run_assessment(args: argparse.Namespace) -> int:
    if args.timeout is not None and (
        not math.isfinite(args.timeout) or args.timeout <= 0 or args.timeout > 3600
    ):
        return _handle_exception(
            ValueError("Timeout must be finite, greater than zero, and at most 3600 seconds"),
            args.verbose,
        )
    selected = _select_modules(args)
    web_steps = _select_web_steps(args)
    vuln_steps = _select_vuln_steps(args)
    explicit_urls = [
        item.strip()
        for item in (getattr(args, "url", None) or ())
        if isinstance(item, str) and item.strip()
    ]
    from_assessment = getattr(args, "from_assessment", None)

    if not args.target and not explicit_urls and not from_assessment:
        if not selected:
            print(
                "Choose one or more module flags and a single positional target; use "
                "`reconforge -h` for examples."
            )
            return 0
        print("Error: a positional target is required for the selected module(s).", file=sys.stderr)
        return 2

    explicit_endpoints: list[str] = []
    source_assessment_id = ""
    source_scan: ScanResult | None = None
    recorded_ports: dict[str, list[tuple[str, int]]] | None = None
    product_versions: list[dict[str, str]] | None = None
    try:
        output_directory, database_path = _assessment_paths(args)
        if from_assessment:
            db = Database(database_path)
            source_scan = db.get_scan(from_assessment)
            scope, saved_target, saved_endpoints = _load_from_assessment(
                db, from_assessment, saved=source_scan
            )
            source_assessment_id = from_assessment
            if args.target:
                if "/" in args.target and "://" not in args.target:
                    raise ScopeError(
                        "Target must be one IPv4/IPv6 address or hostname, not a CIDR"
                    )
                identity = normalize_target(args.target)
                if identity.is_url:
                    if any(module in selected for module in ("scan", "dns")):
                        raise ScopeError(
                            "HTTP(S) URLs can only be used with the web and TLS modules"
                        )
                    scope.validate_url(identity.canonical)
                    target = identity.original.strip()
                    explicit_endpoints = [target]
                else:
                    target = scope.validate_target(identity.canonical, resolve=False)
                    explicit_endpoints = [
                        ep
                        for ep in saved_endpoints
                        if (urlsplit(ep).hostname or "").casefold().rstrip(".")
                        == target.casefold().rstrip(".")
                    ] or _default_web_endpoints_for_host(target)
            else:
                target = saved_target
                identity = normalize_target(target)
                if identity.is_url and any(module in selected for module in ("scan", "dns")):
                    raise ScopeError(
                        "HTTP(S) URLs can only be used with the web and TLS modules"
                    )
                explicit_endpoints = saved_endpoints
            if explicit_urls:
                explicit_endpoints = [
                    scope.validate_url(url) for url in explicit_urls
                ]
            recorded_ports = extract_recorded_ports(
                source_scan,
                scope=scope,
                filter_target=target if args.target else "",
            )
            product_versions = extract_product_versions(source_scan, scope=scope)
        elif args.target:
            if "/" in args.target and "://" not in args.target:
                raise ScopeError(
                    "Target must be one IPv4/IPv6 address or hostname, not a CIDR"
                )
            identity = normalize_target(args.target)
            if identity.is_url:
                if any(module in selected for module in ("scan", "dns")):
                    raise ScopeError(
                        "HTTP(S) URLs can only be used with the web and TLS modules"
                    )
                scope = ScopeManager([args.target])
                scope.validate_url(identity.canonical)
                target = identity.original.strip()
                explicit_endpoints = [target]
            else:
                scope = ScopeManager([identity.canonical])
                target = scope.validate_target(identity.canonical, resolve=False)
            if explicit_urls:
                validated_urls = [scope.validate_url(url) for url in explicit_urls]
                explicit_endpoints = list(
                    dict.fromkeys([*explicit_endpoints, *validated_urls])
                )
        else:
            if any(module in selected for module in ("scan", "dns")):
                raise ScopeError(
                    "HTTP(S) URLs can only be used with the web and TLS modules"
                )
            scope = ScopeManager(explicit_urls)
            explicit_endpoints = [scope.validate_url(url) for url in explicit_urls]
            target = explicit_endpoints[0]
            identity = normalize_target(target)
    except (ScopeError, KeyError, ConfigurationError, sqlite3.Error, ValueError) as exc:
        return _handle_exception(exc, args.verbose)

    if not selected:
        print(
            "Choose one or more module flags and a single positional target; use "
            "`reconforge -h` for examples."
        )
        return 0
    if args.dry_run:
        if "scan" in selected and not args.authorized:
            return _handle_exception(
                ValueError("Nmap dry-run requires explicit --authorized confirmation"),
                args.verbose,
            )
        tool_steps = [
            step for step in web_steps if step in {"httpx", "katana", "ffuf"}
        ]
        if "web" in selected and tool_steps and not args.authorized:
            return _handle_exception(
                ValueError(
                    "Active web tools require explicit --authorized confirmation"
                ),
                args.verbose,
            )
        active_vuln_steps = [
            step for step in vuln_steps if step in {"nuclei", "nmap_vuln"}
        ]
        if "vuln" in selected and active_vuln_steps and not args.authorized:
            return _handle_exception(
                ValueError(
                    "Active vulnerability tools require explicit --authorized confirmation"
                ),
                args.verbose,
            )
        vuln_tool_steps = [
            step
            for step in vuln_steps
            if step in {"nuclei", "searchsploit", "nmap_vuln"}
        ]
        print("Dry run: no assessment modules will execute.")
        if "scan" in selected:
            options = ["-sV", "--version-light", "-T3", "-oX", "-", "--"]
            if identity.is_ip and ":" in identity.canonical:
                options.insert(0, "-6")
            adapter = ToolAdapter(
                "nmap",
                install_hint="Install Nmap with your operating system package manager.",
                scope=scope,
                active=True,
                authorized=args.authorized,
                dry_run=True,
                config_path=args.config,
            )
            try:
                command = adapter.build_command(target, options)
                adapter.run(command)
            except (ToolAdapterError, ScopeError, ValueError) as exc:
                return _handle_exception(exc, args.verbose)
        for module in selected:
            if module == "osint":
                OSINTModule(config_path=args.config, dry_run=True).run(
                    target,
                    scope,
                    confirmed=True,
                    timeout=args.timeout,
                )
            elif module == "web":
                if "inspect" in web_steps:
                    print("web: in-process HTTP inspection; no subprocess argv is configured.")
                if tool_steps:
                    dry_targets = (
                        explicit_endpoints
                        if explicit_endpoints
                        else ([target] if identity.is_url else _default_web_endpoints_for_host(target))
                    )
                    tool_results = run_web_tools(
                        dry_targets,
                        scope,
                        steps=tool_steps,
                        authorized=args.authorized,
                        dry_run=True,
                        config_path=args.config,
                        timeout=args.timeout,
                    )
                    for item in tool_results:
                        if item.status == "skipped" and item.errors != [
                            "dry-run requested; command not executed"
                        ]:
                            print(f"{item.tool}: skipped ({'; '.join(item.errors)})")
            elif module == "vuln":
                if "cpe" in vuln_steps:
                    print("vuln: in-process CPE intelligence; no subprocess argv is configured.")
                if vuln_tool_steps:
                    dry_targets = (
                        explicit_endpoints
                        if explicit_endpoints
                        else ([target] if identity.is_url else [target])
                    )
                    vuln_results = run_vuln_tools(
                        dry_targets,
                        scope,
                        steps=vuln_tool_steps,
                        product_versions=product_versions or (),
                        recorded_ports=recorded_ports,
                        authorized=args.authorized,
                        dry_run=True,
                        config_path=args.config,
                        timeout=args.timeout,
                    )
                    for item in vuln_results:
                        if item.status in {"skipped", "not_applicable", "failed"} and item.errors != [
                            "dry-run requested; command not executed"
                        ]:
                            print(f"{item.tool}: {item.status} ({'; '.join(item.errors)})")
            elif module != "scan":
                print(f"{module}: in-process module; no subprocess argv is configured.")
        return 0
    try:
        dependency_approver = None
        if getattr(args, "approve_dependencies", False):
            dependency_approver = lambda _request: ApprovalResponse(
                True, "explicit_approval"
            )
        elif (
            not getattr(args, "non_interactive", False)
            and sys.stdin.isatty()
        ):
            def dependency_approver(request):
                print(
                    f"[DEPENDENCY] {request.requesting_module} requires {request.required_module}: "
                    f"{request.reason}",
                    file=sys.stderr,
                )
                approved = (
                    input("Allow additional module execution? [y/N]: ")
                    .strip()
                    .lower()
                    in {"y", "yes"}
                )
                return ApprovalResponse(approved, "interactive")
        quiet = bool(getattr(args, "quiet", False))
        ascii_progress = is_ascii_fallback(
            no_color=args.no_color,
            is_tty=bool(sys.stderr.isatty()),
            stream=sys.stderr,
        )
        progress_console = Console(
            file=sys.stderr,
            no_color=args.no_color,
            force_terminal=bool(sys.stderr.isatty()) and not args.no_color,
            markup=False,
            highlight=False,
        )
        tracker = LiveModuleTracker(selected, ascii_only=ascii_progress)

        banner = render_banner(
            target=target,
            modules=selected,
            no_color=args.no_color,
            is_tty=bool(sys.stdout.isatty()),
            quiet=quiet,
        )
        stdout_console = _make_console(sys.stdout, no_color=args.no_color)
        if banner is not None:
            stdout_console.print(banner)

        live_ctx = None
        if not quiet and sys.stderr.isatty() and Live is not None:
            live_ctx = Live(
                tracker.render_table(),
                console=progress_console,
                refresh_per_second=8,
                transient=False,
            )

        def on_progress(event: str, module_name: str, info: dict) -> None:
            tracker.update(event, module_name, info)
            if live_ctx is not None:
                live_ctx.update(tracker.render_table())
            elif not quiet and event == "finish" and module_name:
                status_val = str(info.get("status") or "completed")
                reason = str(info.get("error") or "")
                badge = format_status_label(
                    status_val,
                    reason=reason,
                    ascii_only=ascii_progress,
                )
                dur = format_duration_ms(info.get("duration_ms"))
                obs_cnt = int(info.get("observation_count") or 0)
                progress_console.print(
                    Text(
                        f"  {module_name:<16} {badge} ({dur}, {obs_cnt} obs)",
                        style=status_color(status_val),
                    )
                )

        orchestrator = AssessmentOrchestrator(
            Database(database_path),
            output_directory,
            registry=built_in_registry(
                network_scan_timeout=Config.load_network_scan_timeout(args.config),
                tool_config_path=args.config,
            ),
            timeout=args.timeout if args.timeout is not None else 3600.0,
            dependency_approver=dependency_approver,
            progress_callback=on_progress,
        )
        run_kwargs = {"scope": scope}
        if args.authorized:
            run_kwargs["authorized"] = True
        if web_steps and web_steps != ("inspect",):
            run_kwargs["web_steps"] = web_steps
        if vuln_steps and vuln_steps != ("cpe",):
            run_kwargs["vuln_steps"] = vuln_steps
        if explicit_endpoints:
            run_kwargs["explicit_endpoints"] = explicit_endpoints
        if source_assessment_id:
            run_kwargs["source_assessment_id"] = source_assessment_id
        if source_scan is not None:
            run_kwargs["source_scan"] = source_scan
        if recorded_ports is not None:
            run_kwargs["recorded_ports"] = recorded_ports
        if product_versions is not None:
            run_kwargs["product_versions"] = product_versions
        if args.config:
            run_kwargs["config_path"] = args.config
        if live_ctx is not None:
            with live_ctx:
                result = orchestrator.run(target, selected, **run_kwargs)
        else:
            result = orchestrator.run(target, selected, **run_kwargs)
    except (OSError, sqlite3.Error, ValueError, ScopeError) as exc:
        return _handle_exception(exc, args.verbose)
    _display_assessment(
        result,
        target,
        no_color=args.no_color,
        quiet=bool(getattr(args, "quiet", False)),
        show_banner=False,
    )
    return 0 if result.status == "completed" else 1


def _box_kwarg(ascii_only: bool) -> dict:
    if box is None:
        return {}
    return {"box": box.ASCII if ascii_only else box.ROUNDED}


def _make_console(stream, *, no_color: bool) -> Console:
    is_tty = bool(getattr(stream, "isatty", lambda: False)())
    return Console(
        file=stream,
        no_color=no_color,
        force_terminal=is_tty and not no_color,
        markup=False,
        highlight=False,
    )


def render_banner(
    target: str = "",
    *,
    modules: Sequence[str] = (),
    version: str = __version__,
    no_color: bool = False,
    is_tty: bool | None = None,
    quiet: bool = False,
) -> Panel | None:
    """Build the compact ReconForge banner, returning None when -q/--quiet is active."""
    if quiet:
        return None
    ascii_only = is_ascii_fallback(no_color=no_color, is_tty=is_tty)
    sep = "|" if ascii_only else "·"
    headline = Text(f"{BANNER_TITLE} v{version}", style="bold white")
    details = [BANNER_SUBTITLE]
    if target:
        details.append(f"target: {_safe_display_target(target)}")
    if modules:
        details.append(f"modules: {', '.join(modules)}")
    body = Text(f"{headline}\n{f' {sep} '.join(details)}")
    return Panel(
        body,
        title=BANNER_TITLE,
        border_style=TERMINAL_ACCENT,
        padding=(0, 1),
        **_box_kwarg(ascii_only),
    )


class LiveModuleTracker:
    """Thread-safe container tracking live per-module progress rows."""

    def __init__(self, modules: Sequence[str] = (), *, ascii_only: bool = False) -> None:
        self.ascii_only = ascii_only
        self.order: list[str] = list(dict.fromkeys(modules))
        self.rows: dict[str, dict[str, object]] = {
            name: {
                "status": "pending",
                "duration_ms": None,
                "observations": 0,
                "reason": "",
            }
            for name in self.order
        }

    def update(self, event: str, module_name: str, info: dict) -> None:
        if event == "plan":
            for mod in info.get("modules") or ():
                if mod not in self.rows:
                    self.order.append(mod)
                    self.rows[mod] = {
                        "status": "pending",
                        "duration_ms": None,
                        "observations": 0,
                        "reason": "",
                    }
            return
        if not module_name:
            return
        row = self.rows.setdefault(
            module_name,
            {
                "status": "pending",
                "duration_ms": None,
                "observations": 0,
                "reason": "",
            },
        )
        if module_name not in self.order:
            self.order.append(module_name)
        if event == "start":
            row["status"] = "running"
        elif event == "finish":
            row["status"] = str(info.get("status") or "completed")
            row["duration_ms"] = info.get("duration_ms")
            row["observations"] = int(info.get("observation_count") or 0)
            row["reason"] = str(info.get("error") or "")

    def render_table(self) -> Table:
        table = Table(
            title="Live module progress",
            header_style=TERMINAL_HEADER_STYLE,
            **_box_kwarg(self.ascii_only),
        )
        table.add_column("Module")
        table.add_column("Status", overflow="fold")
        table.add_column("Duration", justify="right")
        table.add_column("Observations", justify="right")
        for mod in self.order:
            row = self.rows[mod]
            status_val = str(row["status"])
            reason = str(row["reason"] or "")
            badge = format_status_label(
                status_val,
                reason=reason,
                ascii_only=self.ascii_only,
            )
            dur = (
                format_duration_ms(row["duration_ms"])
                if row["duration_ms"] is not None
                else ("..." if status_val == "running" else "—")
            )
            table.add_row(
                mod,
                Text(badge, style=status_color(status_val)),
                dur,
                str(row["observations"]),
            )
        return table


def _display_assessment(
    scan: ScanResult,
    target: str,
    *,
    no_color: bool,
    quiet: bool = False,
    show_banner: bool = True,
) -> None:
    console = _make_console(sys.stdout, no_color=no_color)
    ascii_only = is_ascii_fallback(no_color=no_color, stream=sys.stdout)
    box_kwargs = _box_kwarg(ascii_only)

    if show_banner and not quiet:
        banner = render_banner(
            target=target,
            no_color=no_color,
            is_tty=bool(getattr(sys.stdout, "isatty", lambda: False)()),
            quiet=quiet,
        )
        if banner is not None:
            console.print(banner)

    overview = Table(
        title="Assessment",
        show_header=True,
        header_style=TERMINAL_HEADER_STYLE,
        **box_kwargs,
    )
    overview.add_column("Field", style=TERMINAL_HEADER_STYLE)
    overview.add_column("Value", overflow="fold")
    for label, value in (
        ("Target", _safe_display_target(target)),
        ("Assessment ID", scan.scan_id),
        ("Scope", ", ".join(scan.targets) or "not recorded"),
        ("Started", scan.start_time or "not recorded"),
        ("Completed", scan.end_time or "not recorded"),
        ("Total duration", format_duration_ms(scan.metadata.get("duration_ms"))),
        ("Status", format_status_label(scan.status, ascii_only=ascii_only)),
    ):
        overview.add_row(label, value)
    console.print(overview)

    modules = Table(
        title="Module execution",
        header_style=TERMINAL_HEADER_STYLE,
        **box_kwargs,
    )
    modules.add_column("Module")
    modules.add_column("Status", overflow="fold")
    modules.add_column("Coverage", overflow="fold")
    modules.add_column("Module duration", justify="right")
    modules.add_column("Observations", justify="right")
    modules.add_column("Error", overflow="fold")
    errors = operational_errors(scan)
    for item in scan.module_results:
        err_text = module_error_text(item, errors)
        reason = err_text or (
            item.error
            if item.status in {"skipped", "failed", "not_applicable", "unavailable", "denied"}
            else ""
        )
        badge = format_status_label(
            item.status,
            reason=reason,
            ascii_only=ascii_only,
        )
        modules.add_row(
            item.module,
            Text(badge, style=status_color(item.status)),
            module_status_description(item.status),
            format_duration_ms(item.summary.get("duration_ms")),
            str(item.summary.get("observation_count", 0)),
            err_text,
        )
    console.print(modules)

    hosts = Table(
        title="Discovered hosts",
        header_style=TERMINAL_HEADER_STYLE,
        **box_kwargs,
    )
    hosts.add_column("Address")
    hosts.add_column("State")
    hosts.add_column("Hostnames", overflow="fold")
    hosts_by_address = {host.address: host for host in scan.hosts}
    for host in hosts_by_address.values():
        hosts.add_row(host.address, host.state, ", ".join(host.hostnames) or "-")
    if hosts.row_count:
        console.print(hosts)

    ports = Table(
        title="Discovered open services",
        header_style=TERMINAL_HEADER_STYLE,
        **box_kwargs,
    )
    ports.add_column("Host")
    ports.add_column("Port", justify="right")
    ports.add_column("Protocol")
    ports.add_column("Service")
    ports.add_column("Product / version")
    unique_services: dict[
        tuple[str, str, int | None],
        tuple[Host, Port],
    ] = {}
    for host in scan.hosts:
        for port in host.ports:
            if port.state.lower() == "open":
                unique_services.setdefault(
                    (host.address, port.protocol, port.number), (host, port)
                )
    for host, port in unique_services.values():
        ports.add_row(
            host.address,
            str(port.number or "unknown"),
            port.protocol,
            port.service or "unknown",
            " ".join(item for item in (port.product, port.version) if item),
        )
    if ports.row_count:
        console.print(ports)

    if scan.observations:
        evidence_ids = {item.id for item in scan.evidence}
        console.print(Text("Evidence and provenance", style=f"bold {TERMINAL_HEADER_STYLE}"))
        for observation in scan.observations[:500]:
            references = ", ".join(
                identifier
                for identifier in observation.evidence_ids
                if identifier in evidence_ids
            ) or "none recorded"
            console.print(
                Text(
                    f"{observation.kind} · asset: {observation.asset_id} · "
                    f"{format_observation_details(observation)} · source: "
                    f"{observation.source} · "
                    f"evidence: {references}"
                ),
                soft_wrap=True,
            )
        if len(scan.observations) > 500:
            console.print(
                f"{len(scan.observations) - 500} additional observations omitted."
            )

    comparison = scan.metadata.get("network_comparison")
    if isinstance(comparison, dict):
        if comparison.get("available") is False:
            console.print(
                "Historical comparison unavailable: "
                + str(comparison.get("reason") or "no comparable assessment")
            )
        else:
            history = Table(
                title="Historical network comparison",
                header_style=TERMINAL_HEADER_STYLE,
                **box_kwargs,
            )
            history.add_column("Observation")
            history.add_column("Count", justify="right")
            for label, key, fallback in (
                ("First observed assets", "first_observed_assets", []),
                ("Previously observed assets", "previously_observed_assets", []),
                ("Re-observed after an interval", "reobserved_assets", []),
                ("Newly observed assets", "newly_observed_assets", comparison.get("new_assets", [])),
                ("Assets no longer observed", "no_longer_observed_assets", []),
                ("New services", "new_open_services", []),
                ("Services no longer observed", "no_longer_observed_open_services", []),
            ):
                history.add_row(label, str(_collection_length(comparison.get(key, fallback))))
            console.print(history)

    web_items = scan.metadata.get("http_inspections") or []
    if not web_items and isinstance(scan.metadata.get("http"), dict):
        web_items = [scan.metadata["http"]]
    if web_items:
        web = Table(
            title="Web endpoints",
            header_style=TERMINAL_HEADER_STYLE,
            **box_kwargs,
        )
        web.add_column("Endpoint", overflow="fold")
        web.add_column("HTTP status")
        web.add_column("Result", overflow="fold")
        for item in web_items:
            web.add_row(
                str(item.get("url", "")),
                str(item.get("status_code") or "-"),
                str(item.get("error") or "inspected"),
            )
        console.print(web)

    web_tools = scan.metadata.get("web_tools")
    if isinstance(web_tools, dict):
        httpx_rows = web_tools.get("httpx") or []
        if httpx_rows:
            httpx_table = Table(
                title="Web fingerprinting (httpx)",
                header_style=TERMINAL_HEADER_STYLE,
                **box_kwargs,
            )
            httpx_table.add_column("URL", overflow="fold")
            httpx_table.add_column("Status", justify="right")
            httpx_table.add_column("Title", overflow="fold")
            httpx_table.add_column("Server", overflow="fold")
            httpx_table.add_column("Technologies", overflow="fold")
            for item in httpx_rows:
                httpx_table.add_row(
                    str(item.get("url") or ""),
                    str(item.get("status_code") or "-"),
                    str(item.get("title") or "-"),
                    str(item.get("server") or "-"),
                    ", ".join(map(str, item.get("technologies") or ())) or "-",
                )
            console.print(httpx_table)
        katana_rows = web_tools.get("katana") or []
        if katana_rows:
            katana_table = Table(
                title="Web crawling (katana)",
                header_style=TERMINAL_HEADER_STYLE,
                **box_kwargs,
            )
            katana_table.add_column("Method")
            katana_table.add_column("URL", overflow="fold")
            katana_table.add_column("Status", justify="right")
            katana_table.add_column("Source URL", overflow="fold")
            for item in katana_rows:
                katana_table.add_row(
                    str(item.get("method") or "GET"),
                    str(item.get("url") or ""),
                    str(item.get("status_code") or "-"),
                    str(item.get("source_url") or "-"),
                )
            console.print(katana_table)
        ffuf_rows = web_tools.get("ffuf") or []
        if ffuf_rows:
            ffuf_table = Table(
                title="Content discovery (ffuf)",
                header_style=TERMINAL_HEADER_STYLE,
                **box_kwargs,
            )
            ffuf_table.add_column("URL", overflow="fold")
            ffuf_table.add_column("Input")
            ffuf_table.add_column("Status", justify="right")
            ffuf_table.add_column("Length", justify="right")
            ffuf_table.add_column("Redirect", overflow="fold")
            for item in ffuf_rows:
                ffuf_table.add_row(
                    str(item.get("url") or ""),
                    str(item.get("input") or "-"),
                    str(item.get("status_code") or "-"),
                    str(item.get("length") if item.get("length") is not None else "-"),
                    str(item.get("redirect_location") or "-"),
                )
            console.print(ffuf_table)
        out_of_scope = web_tools.get("out_of_scope_urls") or []
        if out_of_scope:
            console.print(
                f"Excluded out-of-scope web URLs: {len(out_of_scope)}"
            )

    if scan.findings:
        findings = Table(
            title="Evidence-backed findings",
            header_style=TERMINAL_HEADER_STYLE,
            **box_kwargs,
        )
        findings.add_column("Severity")
        findings.add_column("Finding", overflow="fold")
        findings.add_column("Category")
        findings.add_column("Asset", overflow="fold")
        findings.add_column("Evidence", overflow="fold")
        sorted_findings = sorted(
            scan.findings,
            key=lambda item: (severity_rank(item.severity.value), item.title),
        )
        for finding in sorted_findings:
            sev_key = finding.severity.value
            findings.add_row(
                Text(severity_label(sev_key), style=severity_color(sev_key)),
                finding.title,
                finding.category or "-",
                finding.affected_asset or "-",
                (finding.evidence[:120] + "...")
                if len(finding.evidence) > 120
                else (finding.evidence or "-"),
            )
        console.print(findings)
    vuln_tools = scan.metadata.get("vuln_tools")
    if isinstance(vuln_tools, dict):
        ss_rows = vuln_tools.get("searchsploit") or []
        if ss_rows:
            ss_table = Table(
                title="Potentially relevant exploits (searchsploit — version match is not proof of exploitability)",
                header_style=TERMINAL_HEADER_STYLE,
                **box_kwargs,
            )
            ss_table.add_column("EDB-ID")
            ss_table.add_column("Title", overflow="fold")
            ss_table.add_column("Product / Version")
            ss_table.add_column("Asset", overflow="fold")
            for item in ss_rows:
                pv = " ".join(
                    part
                    for part in (str(item.get("product") or ""), str(item.get("version") or ""))
                    if part
                )
                ss_table.add_row(
                    str(item.get("edb_id") or "-"),
                    str(item.get("title") or "-"),
                    pv or "-",
                    str(item.get("affected_asset") or "-"),
                )
            console.print(ss_table)

    severity_counts = {
        sev: sum(finding.severity.value == sev for finding in scan.findings)
        for sev in SEVERITY_ORDER
    }
    sev_summary = " | ".join(
        f"{severity_label(sev)}: {severity_counts[sev]}"
        for sev in SEVERITY_ORDER
    )
    asset_count = len({item.id for item in scan.assets})
    summary_lines = [
        (
            f"Overall: {format_status_label(scan.status, ascii_only=ascii_only)} | "
            f"{asset_count} asset(s) | {len(unique_services)} open port(s) | "
            f"{len(scan.findings)} finding(s) | {len(errors)} operational error(s) | "
            f"duration: {format_duration_ms(scan.metadata.get('duration_ms'))}"
        ),
        f"Severity breakdown: {sev_summary}",
    ]
    if scan.report_metadata:
        summary_lines.extend(
            f"{report.format}: {report.path}" for report in scan.report_metadata
        )
    console.print(
        Panel(
            Text("\n".join(summary_lines), style=status_color(scan.status)),
            title=f"Summary ({format_status_label(scan.status, ascii_only=ascii_only)})",
            border_style=status_color(scan.status),
            padding=(0, 1),
            **box_kwargs,
        )
    )


def _select_modules(args: argparse.Namespace) -> list[str]:
    modules = built_in_registry().aliases()
    if args.A:
        return list(modules)
    has_web_tool = any(
        getattr(args, tool, False) for tool in ("httpx", "katana", "ffuf")
    )
    has_vuln_tool = any(
        getattr(args, tool, False)
        for tool in ("nuclei", "searchsploit", "nmap_vuln")
    )
    return [
        module
        for module in modules
        if getattr(args, module)
        or (module == "web" and has_web_tool)
        or (module == "vuln" and has_vuln_tool)
    ]


def _select_web_steps(args: argparse.Namespace) -> tuple[str, ...]:
    steps: list[str] = []
    if getattr(args, "A", False) or getattr(args, "web", False):
        steps.append("inspect")
    for tool in ("httpx", "katana", "ffuf"):
        if getattr(args, tool, False):
            steps.append(tool)
    return tuple(steps)


def _select_vuln_steps(args: argparse.Namespace) -> tuple[str, ...]:
    steps: list[str] = []
    if getattr(args, "A", False) or getattr(args, "vuln", False):
        steps.append("cpe")
    for tool in ("nuclei", "searchsploit", "nmap_vuln"):
        if getattr(args, tool, False):
            steps.append(tool)
    return tuple(steps)


def _default_web_endpoints_for_host(target: str) -> list[str]:
    host = f"[{target}]" if ":" in target and not target.startswith("[") else target
    return [f"http://{host}/", f"https://{host}/"]


def _load_from_assessment(
    database: Database, scan_id: str, *, saved: ScanResult | None = None
) -> tuple[ScopeManager, str, list[str]]:
    saved = saved if saved is not None else database.get_scan(scan_id)
    raw_targets = [
        item.strip()
        for item in saved.targets
        if isinstance(item, str) and item.strip()
    ]
    if not raw_targets:
        raw_targets = [
            host.address
            for host in saved.hosts
            if host.address and host.address != "unknown"
        ]
    if not raw_targets:
        raise ScopeError(
            f"Saved assessment {scan_id} contains no authorized in-scope targets"
        )
    scope = ScopeManager(raw_targets)

    endpoints: list[str] = []

    def add_if_in_scope(candidate: str) -> None:
        if not candidate:
            return
        try:
            validated = scope.validate_url(candidate)
        except ScopeError:
            return
        if validated not in endpoints:
            endpoints.append(validated)

    for host in saved.hosts:
        candidate_hosts = [
            name
            for name in (*host.hostnames, host.address)
            if name and name != "unknown"
        ]
        for port in host.ports:
            if (
                port.state.lower() != "open"
                or port.number is None
                or port.protocol.lower() != "tcp"
            ):
                continue
            service = port.service.lower().replace("_", "-")
            if "https" in service or "ssl/http" in service:
                scheme = "https"
            elif "http" in service:
                scheme = "http"
            else:
                continue
            for host_label in candidate_hosts:
                bracketed = (
                    f"[{host_label}]"
                    if ":" in host_label and not host_label.startswith("[")
                    else host_label
                )
                add_if_in_scope(f"{scheme}://{bracketed}:{port.number}/")

    http_items = saved.metadata.get("http_inspections") or []
    if not http_items and isinstance(saved.metadata.get("http"), dict):
        http_items = [saved.metadata["http"]]
    for item in http_items:
        if isinstance(item, dict):
            add_if_in_scope(str(item.get("url") or ""))

    web_tools = saved.metadata.get("web_tools")
    if isinstance(web_tools, dict):
        for item in web_tools.get("httpx") or ():
            if isinstance(item, dict):
                add_if_in_scope(str(item.get("url") or ""))

    for asset in saved.assets:
        if asset.asset_type == "web":
            add_if_in_scope(str(asset.metadata.get("url") or ""))

    if not endpoints:
        candidate_targets = list(raw_targets)
        for host in saved.hosts:
            if host.address and host.address != "unknown":
                candidate_targets.append(host.address)
            candidate_targets.extend(host.hostnames)
        for item in candidate_targets:
            if "://" in item:
                add_if_in_scope(item)
            else:
                try:
                    canonical = scope.validate_target(item, resolve=False)
                except ScopeError:
                    continue
                for candidate_url in _default_web_endpoints_for_host(canonical):
                    add_if_in_scope(candidate_url)

    if not endpoints:
        raise ScopeError(
            f"Saved assessment {scan_id} yielded no in-scope web targets"
        )

    primary_raw = raw_targets[0]
    primary_identity = normalize_target(primary_raw)
    if primary_identity.is_url:
        primary_target = scope.validate_url(primary_identity.canonical)
    else:
        primary_target = scope.validate_target(
            primary_identity.canonical, resolve=False
        )
    return scope, primary_target, endpoints


def _safe_display_target(target: str) -> str:
    parsed = urlsplit(target)
    if not parsed.scheme:
        return target
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


def _assessment_paths(args: argparse.Namespace) -> tuple[str, str]:
    preferences = configparser.ConfigParser()
    if args.config:
        try:
            with Path(args.config).expanduser().open(encoding="utf-8") as file:
                preferences.read_file(file)
        except (OSError, configparser.Error) as exc:
            raise ConfigurationError(
                f"Unable to read general preferences from {args.config}: {exc}"
            ) from exc
    general = preferences["general"] if preferences.has_section("general") else {}
    output_directory = (
        args.output_dir or general.get("output_directory", "reports")
    )
    database_path = (
        args.database
        or general.get(
            "database_path",
            str(Path.home() / ".local" / "share" / "reconforge" / "history.sqlite3"),
        )
    )
    return output_directory, database_path


def _collection_length(value: object) -> int:
    return len(value) if isinstance(value, (list, tuple, set, dict)) else 0


def main(argv: list[str] | None = None) -> int:
    actual_argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(actual_argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )
    try:
        if args.command is None:
            return _run_maintenance(args)
        if args.command != "assessment":
            return _run_maintenance(args)
        return _run_assessment(args)
    except KeyboardInterrupt:
        print("Error: operation interrupted.", file=sys.stderr)
        return 130
    except (
        FileNotFoundError,
        FileExistsError,
        HttpInspectionError,
        NmapError,
        ScopeError,
        ConfigurationError,
        sqlite3.Error,
        KeyError,
        ValueError,
        RuntimeError,
        OSError,
    ) as exc:
        return _handle_exception(exc, args.verbose)


if __name__ == "__main__":
    raise SystemExit(main())

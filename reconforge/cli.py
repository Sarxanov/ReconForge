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
from dataclasses import asdict
from pathlib import Path
from typing import ClassVar
from urllib.parse import urlsplit, urlunsplit

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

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
    ToolAdapter,
    ToolAdapterError,
    format_tool_status_table,
)
from .modules.analysis.comparison import compare_scans
from .modules.osint.module import OSINTModule
from .modules.security.checks import attach_http_evidence
from .modules.web.dns import resolve_authorized_target
from .modules.web.tls import inspect_tls
from .reporter import generate_report, write_report
from .reporting.exports import generate_csv, generate_sarif
from .reporting.html import generate_html_report
from .reporting.json_report import generate_json_report
from .storage.database import Database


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
    if not args.target:
        if not selected:
            print(
                "Choose one or more module flags and a single positional target; use "
                "`reconforge -h` for examples."
            )
            return 0
        print("Error: a positional target is required for the selected module(s).", file=sys.stderr)
        return 2
    try:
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
        else:
            scope = ScopeManager([identity.canonical])
            target = scope.validate_target(identity.canonical, resolve=False)
    except ScopeError as exc:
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
            elif module != "scan":
                print(f"{module}: in-process module; no subprocess argv is configured.")
        return 0
    try:
        output_directory, database_path = _assessment_paths(args)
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
        orchestrator = AssessmentOrchestrator(
            Database(database_path),
            output_directory,
            registry=built_in_registry(
                network_scan_timeout=Config.load_network_scan_timeout(args.config),
                tool_config_path=args.config,
            ),
            timeout=args.timeout if args.timeout is not None else 3600.0,
            dependency_approver=dependency_approver,
        )
        if not getattr(args, "quiet", False) and sys.stderr.isatty():
            progress_console = Console(
                file=sys.stderr,
                no_color=args.no_color,
                markup=False,
                highlight=False,
            )
            with progress_console.status(
                "Running scoped assessment...", spinner="dots"
            ):
                result = orchestrator.run(target, selected, scope=scope)
        else:
            result = orchestrator.run(target, selected, scope=scope)
    except (OSError, sqlite3.Error, ValueError, ScopeError) as exc:
        return _handle_exception(exc, args.verbose)
    _display_assessment(result, target, no_color=args.no_color)
    return 0 if result.status == "completed" else 1


def _display_assessment(scan: ScanResult, target: str, *, no_color: bool) -> None:
    console = Console(
        file=sys.stdout,
        no_color=no_color,
        force_terminal=bool(sys.stdout.isatty()),
        markup=False,
        highlight=False,
    )
    console.print(
        Panel(
            Text(f"RECONFORGE {__version__}\nAuthorized reconnaissance and assessment", style="bold white"),
            border_style="magenta",
            title="ReconForge",
        )
    )
    overview = Table(title="Assessment", show_header=True, header_style="cyan")
    overview.add_column("Field", style="cyan")
    overview.add_column("Value", overflow="fold")
    for label, value in (
        ("Target", _safe_display_target(target)),
        ("Assessment ID", scan.scan_id),
        ("Scope", ", ".join(scan.targets) or "not recorded"),
        ("Started", scan.start_time or "not recorded"),
        ("Completed", scan.end_time or "not recorded"),
        ("Total duration", format_duration_ms(scan.metadata.get("duration_ms"))),
        ("Status", scan.status),
    ):
        overview.add_row(label, value)
    console.print(overview)

    modules = Table(title="Module execution", header_style="cyan")
    modules.add_column("Module")
    modules.add_column("Status")
    modules.add_column("Coverage", overflow="fold")
    modules.add_column("Module duration", justify="right")
    modules.add_column("Observations", justify="right")
    modules.add_column("Error", overflow="fold")
    errors = operational_errors(scan)
    colors = {
        "completed": "green",
        "partial": "yellow",
        "failed": "red",
        "skipped": "dim",
        "not_applicable": "dim",
        "unavailable": "dim",
    }
    for item in scan.module_results:
        modules.add_row(
            item.module,
            Text(item.status, style=colors.get(item.status, "white")),
            module_status_description(item.status),
            format_duration_ms(item.summary.get("duration_ms")),
            str(item.summary.get("observation_count", 0)),
            module_error_text(item, errors),
        )
    console.print(modules)

    hosts = Table(title="Discovered hosts", header_style="cyan")
    hosts.add_column("Address")
    hosts.add_column("State")
    hosts.add_column("Hostnames", overflow="fold")
    hosts_by_address = {host.address: host for host in scan.hosts}
    for host in hosts_by_address.values():
        hosts.add_row(host.address, host.state, ", ".join(host.hostnames) or "—")
    if hosts.row_count:
        console.print(hosts)

    ports = Table(title="Discovered open services", header_style="cyan")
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
        console.print(Text("Evidence and provenance", style="bold cyan"))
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
            history = Table(title="Historical network comparison", header_style="cyan")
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
        web = Table(title="Web endpoints", header_style="cyan")
        web.add_column("Endpoint", overflow="fold")
        web.add_column("HTTP status")
        web.add_column("Result", overflow="fold")
        for item in web_items:
            web.add_row(
                str(item.get("url", "")),
                str(item.get("status_code") or "—"),
                str(item.get("error") or "inspected"),
            )
        console.print(web)

    if scan.findings:
        findings = Table(title="Evidence-backed findings", header_style="cyan")
        findings.add_column("Severity")
        findings.add_column("Finding")
        findings.add_column("Asset", overflow="fold")
        for finding in scan.findings:
            style = {
                Severity.CRITICAL: "bold red",
                Severity.HIGH: "red",
                Severity.MEDIUM: "yellow",
                Severity.LOW: "cyan",
                Severity.INFORMATIONAL: "dim",
            }[finding.severity]
            findings.add_row(
                Text(finding.severity.value.upper(), style=style),
                finding.title,
                finding.affected_asset,
            )
        console.print(findings)
    console.print(
        Text(
            f"Overall: {scan.status} · {len({item.id for item in scan.assets})} asset(s) · "
            f"{len(unique_services)} open port(s) · "
            f"{len(errors)} operational error(s)",
            style=colors.get(scan.status, "white"),
        )
    )
    for report in scan.report_metadata:
        console.print(f"{report.format}: {report.path}")


def _select_modules(args: argparse.Namespace) -> list[str]:
    modules = built_in_registry().aliases()
    if args.A:
        return list(modules)
    return [module for module in modules if getattr(args, module)]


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

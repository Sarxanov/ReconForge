"""Centralized theme colors, status symbols, severity palette, and report labels."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import TextIO


BANNER_TITLE = "RECONFORGE SCOPE"
BANNER_SUBTITLE = "Authorized reconnaissance and security assessment"

SEVERITY_ORDER: tuple[str, ...] = (
    "critical",
    "high",
    "medium",
    "low",
    "informational",
)


@dataclass(frozen=True)
class StatusStyle:
    """Visual and semantic metadata for a module or assessment status."""

    key: str
    label: str
    rich_color: str
    unicode_symbol: str
    ascii_symbol: str
    hex_dark: str
    hex_light: str


@dataclass(frozen=True)
class SeverityStyle:
    """Visual and semantic metadata for a finding severity level."""

    key: str
    label: str
    rich_style: str
    hex_dark: str
    hex_light: str
    bg_dark: str
    bg_light: str
    rank: int


STATUS_STYLES: dict[str, StatusStyle] = {
    "completed": StatusStyle(
        key="completed",
        label="completed",
        rich_color="green",
        unicode_symbol="✓",
        ascii_symbol="[+]",
        hex_dark="#34d399",
        hex_light="#047857",
    ),
    "partial": StatusStyle(
        key="partial",
        label="partial",
        rich_color="yellow",
        unicode_symbol="!",
        ascii_symbol="[!]",
        hex_dark="#fbbf24",
        hex_light="#b45309",
    ),
    "skipped": StatusStyle(
        key="skipped",
        label="skipped",
        rich_color="dim",
        unicode_symbol="-",
        ascii_symbol="[-]",
        hex_dark="#9ca3af",
        hex_light="#4b5563",
    ),
    "no_data": StatusStyle(
        key="no_data",
        label="no_data",
        rich_color="cyan",
        unicode_symbol="o",
        ascii_symbol="[o]",
        hex_dark="#22d3ee",
        hex_light="#0e7490",
    ),
    "failed": StatusStyle(
        key="failed",
        label="failed",
        rich_color="red",
        unicode_symbol="✗",
        ascii_symbol="[x]",
        hex_dark="#f87171",
        hex_light="#b91c1c",
    ),
    "running": StatusStyle(
        key="running",
        label="running",
        rich_color="cyan",
        unicode_symbol="…",
        ascii_symbol="[~]",
        hex_dark="#38bdf8",
        hex_light="#0369a1",
    ),
    "pending": StatusStyle(
        key="pending",
        label="pending",
        rich_color="dim",
        unicode_symbol="·",
        ascii_symbol="[ ]",
        hex_dark="#94a3b8",
        hex_light="#64748b",
    ),
    "not_applicable": StatusStyle(
        key="not_applicable",
        label="not_applicable",
        rich_color="dim",
        unicode_symbol="-",
        ascii_symbol="[-]",
        hex_dark="#94a3b8",
        hex_light="#64748b",
    ),
    "unavailable": StatusStyle(
        key="unavailable",
        label="unavailable",
        rich_color="dim",
        unicode_symbol="-",
        ascii_symbol="[-]",
        hex_dark="#94a3b8",
        hex_light="#64748b",
    ),
    "awaiting_approval": StatusStyle(
        key="awaiting_approval",
        label="awaiting_approval",
        rich_color="dim",
        unicode_symbol="?",
        ascii_symbol="[?]",
        hex_dark="#a78bfa",
        hex_light="#6d28d9",
    ),
    "denied": StatusStyle(
        key="denied",
        label="denied",
        rich_color="dim",
        unicode_symbol="-",
        ascii_symbol="[-]",
        hex_dark="#94a3b8",
        hex_light="#64748b",
    ),
}

_DEFAULT_STATUS_STYLE = StatusStyle(
    key="unknown",
    label="unknown",
    rich_color="white",
    unicode_symbol="?",
    ascii_symbol="[?]",
    hex_dark="#cbd5e1",
    hex_light="#475569",
)

SEVERITY_STYLES: dict[str, SeverityStyle] = {
    "critical": SeverityStyle(
        key="critical",
        label="CRITICAL",
        rich_style="bold red",
        hex_dark="#f87171",
        hex_light="#dc2626",
        bg_dark="rgba(248, 113, 113, 0.16)",
        bg_light="rgba(220, 38, 38, 0.10)",
        rank=0,
    ),
    "high": SeverityStyle(
        key="high",
        label="HIGH",
        rich_style="red",
        hex_dark="#fb923c",
        hex_light="#ea580c",
        bg_dark="rgba(251, 146, 60, 0.16)",
        bg_light="rgba(234, 88, 12, 0.10)",
        rank=1,
    ),
    "medium": SeverityStyle(
        key="medium",
        label="MEDIUM",
        rich_style="yellow",
        hex_dark="#facc15",
        hex_light="#b45309",
        bg_dark="rgba(250, 204, 21, 0.16)",
        bg_light="rgba(180, 83, 9, 0.10)",
        rank=2,
    ),
    "low": SeverityStyle(
        key="low",
        label="LOW",
        rich_style="cyan",
        hex_dark="#22d3ee",
        hex_light="#0e7490",
        bg_dark="rgba(34, 211, 238, 0.16)",
        bg_light="rgba(14, 116, 144, 0.10)",
        rank=3,
    ),
    "informational": SeverityStyle(
        key="informational",
        label="INFORMATIONAL",
        rich_style="dim",
        hex_dark="#94a3b8",
        hex_light="#475569",
        bg_dark="rgba(148, 163, 184, 0.16)",
        bg_light="rgba(71, 85, 105, 0.10)",
        rank=4,
    ),
}

HTML_PALETTE_DARK: dict[str, str] = {
    "bg": "#0f0e17",
    "surface": "#181523",
    "surface_alt": "#211d30",
    "surface_header": "#231e33",
    "text": "#f1eef8",
    "muted": "#b4acc7",
    "accent": "#a779ff",
    "accent_soft": "rgba(167, 121, 255, 0.16)",
    "border": "#362f48",
    "row_hover": "rgba(167, 121, 255, 0.08)",
}

HTML_PALETTE_LIGHT: dict[str, str] = {
    "bg": "#f8fafc",
    "surface": "#ffffff",
    "surface_alt": "#f1f5f9",
    "surface_header": "#e9eef5",
    "text": "#0f172a",
    "muted": "#475569",
    "accent": "#6d28d9",
    "accent_soft": "rgba(109, 40, 217, 0.10)",
    "border": "#cbd5e1",
    "row_hover": "rgba(109, 40, 217, 0.06)",
}

REPORT_LABELS: dict[str, str] = {
    "report_subtitle": "Scoped reconnaissance and assessment report",
    "executive_summary": "Executive summary",
    "severity_breakdown": "Severity breakdown",
    "module_execution": "Module execution summary",
    "discovered_assets": "Discovered assets and services",
    "web_observations": "Web observations",
    "tls_observations": "TLS observations",
    "historical_comparison": "Historical network comparison",
    "asset_graph": "Asset relationship graph",
    "normalized_observations": "Normalized observations and evidence",
    "security_findings": "Security findings",
    "operational_errors": "Operational errors / incomplete checks",
    "limitations": "Limitations",
}

TERMINAL_ACCENT = "magenta"
TERMINAL_HEADER_STYLE = "cyan"


def is_ascii_fallback(
    *,
    no_color: bool = False,
    is_tty: bool | None = None,
    stream: TextIO | None = None,
) -> bool:
    """Return True when terminal output should use ASCII symbols instead of Unicode."""
    if no_color:
        return True
    if is_tty is None:
        target = stream if stream is not None else sys.stdout
        try:
            tty = bool(target.isatty())
        except Exception:  # noqa: BLE001
            tty = False
    else:
        tty = bool(is_tty)
    if not tty:
        return True
    encoding = getattr(stream or sys.stdout, "encoding", None) or "utf-8"
    try:
        "✓✗…·".encode(encoding)
    except (LookupError, UnicodeEncodeError):
        return True
    return False


def get_status_style(status: str) -> StatusStyle:
    """Return theme style metadata for a module/assessment status."""
    key = (status or "").strip().lower()
    if key in STATUS_STYLES:
        return STATUS_STYLES[key]
    return StatusStyle(
        key=key or _DEFAULT_STATUS_STYLE.key,
        label=status or _DEFAULT_STATUS_STYLE.label,
        rich_color=_DEFAULT_STATUS_STYLE.rich_color,
        unicode_symbol=_DEFAULT_STATUS_STYLE.unicode_symbol,
        ascii_symbol=_DEFAULT_STATUS_STYLE.ascii_symbol,
        hex_dark=_DEFAULT_STATUS_STYLE.hex_dark,
        hex_light=_DEFAULT_STATUS_STYLE.hex_light,
    )


def status_color(status: str) -> str:
    """Return the Rich foreground style for a status."""
    return get_status_style(status).rich_color


def status_symbol(status: str, *, ascii_only: bool = False) -> str:
    """Return the Unicode or ASCII symbol for a status."""
    style = get_status_style(status)
    return style.ascii_symbol if ascii_only else style.unicode_symbol


def format_status_label(
    status: str,
    reason: str = "",
    *,
    ascii_only: bool = False,
    max_reason_len: int = 80,
) -> str:
    """Format a status badge with symbol and optional reason for skipped/failed states."""
    style = get_status_style(status)
    symbol = style.ascii_symbol if ascii_only else style.unicode_symbol
    base = f"{symbol} {style.label}"
    clean_reason = " ".join(str(reason or "").split()).strip()
    if clean_reason and style.key in {
        "skipped",
        "failed",
        "not_applicable",
        "unavailable",
        "denied",
    }:
        if len(clean_reason) > max_reason_len:
            clean_reason = clean_reason[: max_reason_len - 3].rstrip() + "..."
        return f"{base} ({clean_reason})"
    return base


def get_severity_style(severity: str) -> SeverityStyle:
    """Return theme metadata for a severity string."""
    key = (severity or "informational").strip().lower()
    return SEVERITY_STYLES.get(key, SEVERITY_STYLES["informational"])


def severity_color(severity: str) -> str:
    """Return the Rich foreground style for a finding severity."""
    return get_severity_style(severity).rich_style


def severity_label(severity: str) -> str:
    """Return the canonical display label for a finding severity."""
    return get_severity_style(severity).label


def severity_rank(severity: str) -> int:
    """Return sort rank (0 = critical .. 4 = informational)."""
    return get_severity_style(severity).rank


def build_html_theme_css() -> str:
    """Build CSS custom properties for dark default and prefers-color-scheme light."""
    dark_vars = [
        f"--bg:{HTML_PALETTE_DARK['bg']}",
        f"--surface:{HTML_PALETTE_DARK['surface']}",
        f"--surface-alt:{HTML_PALETTE_DARK['surface_alt']}",
        f"--surface-header:{HTML_PALETTE_DARK['surface_header']}",
        f"--panel:{HTML_PALETTE_DARK['surface']}",
        f"--text:{HTML_PALETTE_DARK['text']}",
        f"--muted:{HTML_PALETTE_DARK['muted']}",
        f"--accent:{HTML_PALETTE_DARK['accent']}",
        f"--accent-soft:{HTML_PALETTE_DARK['accent_soft']}",
        f"--border:{HTML_PALETTE_DARK['border']}",
        f"--row-hover:{HTML_PALETTE_DARK['row_hover']}",
    ]
    light_vars = [
        f"--bg:{HTML_PALETTE_LIGHT['bg']}",
        f"--surface:{HTML_PALETTE_LIGHT['surface']}",
        f"--surface-alt:{HTML_PALETTE_LIGHT['surface_alt']}",
        f"--surface-header:{HTML_PALETTE_LIGHT['surface_header']}",
        f"--panel:{HTML_PALETTE_LIGHT['surface']}",
        f"--text:{HTML_PALETTE_LIGHT['text']}",
        f"--muted:{HTML_PALETTE_LIGHT['muted']}",
        f"--accent:{HTML_PALETTE_LIGHT['accent']}",
        f"--accent-soft:{HTML_PALETTE_LIGHT['accent_soft']}",
        f"--border:{HTML_PALETTE_LIGHT['border']}",
        f"--row-hover:{HTML_PALETTE_LIGHT['row_hover']}",
    ]
    for sev in SEVERITY_ORDER:
        style = SEVERITY_STYLES[sev]
        dark_vars.append(f"--sev-{sev}:{style.hex_dark}")
        dark_vars.append(f"--sev-{sev}-bg:{style.bg_dark}")
        light_vars.append(f"--sev-{sev}:{style.hex_light}")
        light_vars.append(f"--sev-{sev}-bg:{style.bg_light}")
    for key in ("completed", "partial", "skipped", "no_data", "failed"):
        st = STATUS_STYLES[key]
        css_key = key.replace("_", "-")
        dark_vars.append(f"--status-{css_key}:{st.hex_dark}")
        light_vars.append(f"--status-{css_key}:{st.hex_light}")
    return (
        f":root{{color-scheme:dark light;{';'.join(dark_vars)}}}"
        f"@media(prefers-color-scheme:light){{:root{{{';'.join(light_vars)}}}}}"
        f":root[data-theme=\"light\"]{{{';'.join(light_vars)}}}"
        f":root[data-theme=\"dark\"]{{color-scheme:dark;{';'.join(dark_vars)}}}"
    )

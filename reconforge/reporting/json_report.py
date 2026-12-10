"""Machine-readable report generation."""

from __future__ import annotations

from ..core.models import ScanResult


def generate_json_report(scan: ScanResult) -> str:
    """Serialize a scan using the shared stable model schema."""
    return scan.to_json(indent=2) + "\n"

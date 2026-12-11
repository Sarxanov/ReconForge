"""Machine-readable report generation."""

from __future__ import annotations

import json

from ..core.outcomes import operational_errors
from ..core.models import ScanResult


def generate_json_report(scan: ScanResult) -> str:
    """Serialize a scan using the shared stable model schema."""
    payload = scan.to_dict()
    payload.setdefault("metadata", {})["operational_error_count"] = len(
        operational_errors(scan)
    )
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"

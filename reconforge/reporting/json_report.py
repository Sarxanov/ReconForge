"""Machine-readable report generation."""

from __future__ import annotations

import json

from ..core.outcomes import operational_errors
from ..core.models import ScanResult
from ..core.observation_details import (
    format_observation_details,
    sanitize_observation_value,
)


def generate_json_report(scan: ScanResult) -> str:
    """Serialize a scan using the shared stable model schema."""
    payload = scan.to_dict()
    payload.setdefault("metadata", {})["operational_error_count"] = len(
        operational_errors(scan)
    )
    for serialized, observation in zip(payload["observations"], scan.observations):
        serialized["value"] = sanitize_observation_value(
            observation.kind, observation.value
        )
        serialized["display_details"] = format_observation_details(observation)
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"

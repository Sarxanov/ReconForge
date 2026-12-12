"""Machine-readable SARIF and CSV assessment exports."""

from __future__ import annotations

import csv
import io
import json

from ..core.models import ScanResult


def generate_sarif(scan: ScanResult) -> str:
    """Render findings using the SARIF 2.1.0 schema."""
    rules = []
    results = []
    for finding in scan.findings:
        rule_id = finding.id
        rules.append(
            {
                "id": rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "properties": {
                    "severity": finding.severity.value,
                    "category": finding.category,
                    "confidence": finding.confidence,
                },
            }
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(finding.severity.value),
                "message": {"text": finding.description},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.affected_asset}
                        }
                    }
                ],
                "properties": {
                    "evidence": finding.evidence,
                    "recommendation": finding.recommendation,
                    "references": finding.references,
                },
            }
        )
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ReconForge Scope",
                        "informationUri": "https://github.com/PhoenixAze/ReconForge-v2",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def generate_csv(scan: ScanResult) -> str:
    """Render findings as a stable CSV table."""
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(
        [
            "id",
            "title",
            "severity",
            "category",
            "affected_asset",
            "confidence",
            "description",
            "evidence",
            "recommendation",
            "references",
        ]
    )
    for finding in scan.findings:
        writer.writerow(
            [
                finding.id,
                finding.title,
                finding.severity.value,
                finding.category,
                finding.affected_asset,
                finding.confidence,
                finding.description,
                finding.evidence,
                finding.recommendation,
                "|".join(finding.references),
            ]
        )
    return stream.getvalue()


def _sarif_level(severity: str) -> str:
    return {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "informational": "note",
    }.get(severity, "note")

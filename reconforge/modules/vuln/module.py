"""Conservative vulnerability intelligence enrichment."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import quote
from urllib.request import Request, urlopen


@dataclass
class VulnerabilityMatch:
    cve: str
    technology: str
    detected_version: str
    severity: str
    source: str
    verification_status: str = "not_confirmed"
    confidence: str = "potential"
    references: list[str] = field(default_factory=list)


@dataclass
class VULNInspectionResult:
    matches: list[VulnerabilityMatch] = field(default_factory=list)
    provider_status: str = "available"
    error: str = ""
    status: str = "completed"


class NVDProvider:
    name = "NVD"

    def lookup(self, technology: str, version: str, timeout: float) -> list[VulnerabilityMatch]:
        if not technology or not version:
            return []
        url = (
            "https://services.nvd.nist.gov/rest/json/cves/2.0?"
            "keywordSearch=" + quote(f"{technology} {version}")
        )
        request = Request(url, headers={"User-Agent": "ReconForge/3.1 (authorized assessment)"})
        with urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read(1_000_000).decode("utf-8"))
        matches: list[VulnerabilityMatch] = []
        for item in payload.get("vulnerabilities", [])[:20]:
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            if not cve_id:
                continue
            metrics = cve.get("metrics", {})
            severity = "unknown"
            for metric_name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                entries = metrics.get(metric_name, [])
                if entries:
                    data = entries[0].get("cvssData", {})
                    severity = str(data.get("baseSeverity") or data.get("baseSeverity", "")).lower() or "unknown"
                    if not severity or severity == "unknown":
                        score = data.get("baseScore")
                        severity = _severity_from_score(score)
                    break
            matches.append(
                VulnerabilityMatch(
                    cve=cve_id,
                    technology=technology,
                    detected_version=version,
                    severity=severity,
                    source="https://nvd.nist.gov/vuln/detail/" + cve_id,
                    references=[cve.get("sourceIdentifier", "")] if cve.get("sourceIdentifier") else [],
                )
            )
        return matches


class VULNModule:
    name = "vuln.intelligence"
    version = "3.1"
    description = "Conservative public vulnerability intelligence enrichment."
    category = "vuln"

    def __init__(self, provider=None) -> None:
        self.provider = provider or NVDProvider()

    def run(
        self,
        target: str,
        *,
        technologies=None,
        timeout: float = 10.0,
    ) -> VULNInspectionResult:
        matches: list[VulnerabilityMatch] = []
        if not technologies:
            return VULNInspectionResult(
                provider_status="available",
                status="not_applicable",
                error="No technology and version evidence was available for conservative matching.",
            )
        normalized_technologies = []
        for technology in technologies[:50]:
            name = str(technology.get("name") or "").strip()
            version = _normalize_version(str(technology.get("version") or "").strip())
            if not name or not version:
                continue
            normalized_technologies.append((name, version))
        if not normalized_technologies:
            return VULNInspectionResult(
                provider_status="available",
                status="not_applicable",
                error="No normalized technology version evidence was available for conservative matching.",
            )
        for name, version in normalized_technologies:
            try:
                matches.extend(self.provider.lookup(name, version, timeout))
            except Exception as exc:  # noqa: BLE001
                return VULNInspectionResult(
                    matches=matches,
                    provider_status="failed",
                    status="partial",
                    error=f"{getattr(self.provider, 'name', 'provider')}: {exc}",
                )
        return VULNInspectionResult(
            matches=matches,
            provider_status="available",
            status="completed" if matches or technologies else "not_applicable",
        )


def _normalize_version(value: str) -> str:
    match = re.search(r"\d+(?:\.\d+){0,3}", value)
    return match.group(0) if match else ""


def _severity_from_score(score) -> str:
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "unknown"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"

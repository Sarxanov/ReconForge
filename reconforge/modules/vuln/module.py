"""Conservative CPE-based vulnerability intelligence enrichment."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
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
    cpe: str = ""
    known_exploited: bool = False
    kev_date: str = ""
    epss_score: float | None = None
    epss_percentile: float | None = None


@dataclass
class VULNInspectionResult:
    matches: list[VulnerabilityMatch] = field(default_factory=list)
    provider_status: str = "available"
    error: str = ""
    status: str = "completed"


CPE_BY_TECHNOLOGY = {
    "apache": ("apache", "http_server"),
    "apache http server": ("apache", "http_server"),
    "django": ("djangoproject", "django"),
    "mysql": ("oracle", "mysql"),
    "nginx": ("f5", "nginx"),
    "node.js": ("nodejs", "node.js"),
    "openssl": ("openssl", "openssl"),
    "php": ("php", "php"),
    "postgresql": ("postgresql", "postgresql"),
    "redis": ("redis", "redis"),
    "tomcat": ("apache", "tomcat"),
    "wordpress": ("wordpress", "wordpress"),
}


def cpe_name(technology: str, version: str) -> str:
    """Build an exact CPE 2.3 name for known technology mappings."""
    normalized = technology.strip().lower()
    mapping = CPE_BY_TECHNOLOGY.get(normalized)
    if not mapping:
        return ""
    vendor, product = mapping
    escaped = version.replace("\\", "\\\\").replace(":", "\\:")
    return f"cpe:2.3:a:{vendor}:{product}:{escaped}:*:*:*:*:*:*:*"


def _read_json(url: str, timeout: float, headers: dict[str, str]) -> dict:
    request = Request(url, headers=headers)
    # Callers currently pass fixed HTTPS intelligence endpoints.
    with urlopen(request, timeout=timeout) as response:  # nosec B310
        payload = json.loads(response.read(2_000_000).decode("utf-8"))
    if not isinstance(payload, dict):
        raise TypeError("Provider returned a non-object JSON response")
    return payload


class CISAKEVProvider:
    name = "CISA KEV"
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def __init__(self) -> None:
        self._catalog: dict[str, dict] | None = None

    def lookup(self, timeout: float) -> dict[str, dict]:
        if self._catalog is not None:
            return self._catalog
        payload = _read_json(
            self.url,
            timeout,
            {"User-Agent": "ReconForge/3.1 (authorized assessment)"},
        )
        catalog = {
            str(item.get("cveID") or ""): item
            for item in payload.get("vulnerabilities", [])
            if isinstance(item, dict)
        }
        self._catalog = catalog
        return catalog


class EPSSProvider:
    name = "EPSS"
    url = "https://api.first.org/data/v1/epss"

    def lookup(self, cves: list[str], timeout: float) -> dict[str, dict]:
        if not cves:
            return {}
        url = f"{self.url}?cve={quote(','.join(cves), safe=',')}"
        payload = _read_json(
            url,
            timeout,
            {"User-Agent": "ReconForge/3.1 (authorized assessment)"},
        )
        return {
            str(item.get("cve") or ""): item
            for item in payload.get("data", [])
            if isinstance(item, dict)
        }


class NVDProvider:
    name = "NVD"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        cache_path: str | Path | None = None,
        kev_provider=None,
        epss_provider=None,
        cache_ttl_hours: int = 24,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("NVD_API_KEY", "")
        self.cache_path = Path(
            cache_path
            or os.getenv("RECONFORGE_NVD_CACHE")
            or (Path.home() / ".cache" / "reconforge" / "nvd.sqlite3")
        )
        self.kev_provider = kev_provider or CISAKEVProvider()
        self.epss_provider = epss_provider or EPSSProvider()
        self.cache_ttl = timedelta(hours=cache_ttl_hours)

    def lookup(self, technology: str, version: str, timeout: float) -> list[VulnerabilityMatch]:
        cpe = cpe_name(technology, version)
        if not cpe:
            return []
        payload = self._cached_payload(cpe, timeout)
        matches = self._matches(payload, technology, version, cpe)
        if not matches:
            return []
        kev = self.kev_provider.lookup(timeout)
        epss = self.epss_provider.lookup([item.cve for item in matches], timeout)
        for item in matches:
            kev_item = kev.get(item.cve)
            if kev_item:
                item.known_exploited = True
                item.kev_date = str(kev_item.get("dateAdded") or "")
            epss_item = epss.get(item.cve)
            if epss_item:
                item.epss_score = _float(epss_item.get("epss"))
                item.epss_percentile = _float(epss_item.get("percentile"))
        return matches

    def _cached_payload(self, cpe: str, timeout: float) -> dict:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.cache_path) as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS nvd_cpe_cache "
                "(cpe TEXT PRIMARY KEY, payload TEXT NOT NULL, fetched_at TEXT NOT NULL)"
            )
            row = connection.execute(
                "SELECT payload, fetched_at FROM nvd_cpe_cache WHERE cpe = ?", (cpe,)
            ).fetchone()
        if row:
            fetched_at = datetime.fromisoformat(row[1])
            if datetime.now(timezone.utc) - fetched_at < self.cache_ttl:
                return json.loads(row[0])
        url = (
            "https://services.nvd.nist.gov/rest/json/cves/2.0?"
            f"cpeName={quote(cpe, safe='')}"
        )
        headers = {"User-Agent": "ReconForge/3.1 (authorized assessment)"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        payload = _read_json(url, timeout, headers)
        with sqlite3.connect(self.cache_path) as connection:
            connection.execute(
                "INSERT INTO nvd_cpe_cache (cpe, payload, fetched_at) "
                "VALUES (?, ?, ?) ON CONFLICT(cpe) DO UPDATE SET "
                "payload = excluded.payload, fetched_at = excluded.fetched_at",
                (cpe, json.dumps(payload), datetime.now(timezone.utc).isoformat()),
            )
        return payload

    @staticmethod
    def _matches(payload: dict, technology: str, version: str, cpe: str) -> list[VulnerabilityMatch]:
        matches: list[VulnerabilityMatch] = []
        for item in payload.get("vulnerabilities", [])[:20]:
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            if not cve_id:
                continue
            severity = _severity(cve.get("metrics", {}))
            matches.append(
                VulnerabilityMatch(
                    cve=cve_id,
                    technology=technology,
                    detected_version=version,
                    severity=severity,
                    source="https://nvd.nist.gov/vuln/detail/" + cve_id,
                    references=[cve.get("sourceIdentifier", "")]
                    if cve.get("sourceIdentifier")
                    else [],
                    cpe=cpe,
                )
            )
        return matches


class VULNModule:
    name = "vuln.intelligence"
    version = "3.1"
    description = "Conservative CPE-based public vulnerability intelligence enrichment."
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
            return _not_applicable("No technology and version evidence was available.")
        normalized = []
        for technology in technologies[:50]:
            name = str(technology.get("name") or "").strip()
            version = _normalize_version(str(technology.get("version") or "").strip())
            if name and version:
                normalized.append((name, version))
        if not normalized:
            return _not_applicable("No normalized technology version evidence was available.")
        for name, version in normalized:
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
            status="completed" if matches else "not_applicable",
        )


def _not_applicable(error: str) -> VULNInspectionResult:
    return VULNInspectionResult(
        provider_status="available",
        status="not_applicable",
        error=error,
    )


def _normalize_version(value: str) -> str:
    match = re.search(r"\d+(?:\.\d+){0,3}", value)
    return match.group(0) if match else ""


def _severity(metrics: dict) -> str:
    for metric_name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(metric_name, [])
        if not entries:
            continue
        data = entries[0].get("cvssData", {})
        severity = str(data.get("baseSeverity") or "").lower()
        if severity:
            return severity
        return _severity_from_score(data.get("baseScore"))
    return "unknown"


def _severity_from_score(score) -> str:
    score = _float(score)
    if score is None:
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


def _float(value) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None

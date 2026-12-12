"""Passive public OSINT provider adapters."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import quote
from urllib.request import Request, urlopen


@dataclass
class OSINTProviderResult:
    provider: str
    status: str
    observations: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class PublicDNSProvider:
    """Experimental provider stub retained for future passive collection."""

    name = "public_dns"

    def run(self, target: str) -> OSINTProviderResult:
        return OSINTProviderResult(
            provider=self.name,
            status="stub",
            errors=["Active public-source collection is not implemented."],
        )


class CrtShProvider:
    """Collect certificate transparency names from crt.sh without probing targets."""

    name = "crt_sh"
    url = "https://crt.sh/"

    def run(self, target: str) -> OSINTProviderResult:
        query = quote(f"%.{target}", safe="")
        request = Request(
            f"{self.url}?q={query}&output=json",
            headers={"User-Agent": "ReconForge/3.1 (authorized assessment)"},
        )
        try:
            # The URL is fixed HTTPS; only the target query parameter is encoded.
            with urlopen(request, timeout=10.0) as response:  # nosec B310
                payload = json.loads(response.read(2_000_000).decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            return OSINTProviderResult(
                provider=self.name,
                status="failed",
                errors=[str(exc) or exc.__class__.__name__],
            )

        if not isinstance(payload, list):
            return OSINTProviderResult(
                provider=self.name,
                status="failed",
                errors=["crt.sh returned an unsupported response."],
            )

        names: set[str] = set()
        issuers: set[str] = set()
        for item in payload:
            if not isinstance(item, dict):
                continue
            raw_names = item.get("name_value") or item.get("common_name") or ""
            for name in str(raw_names).splitlines():
                normalized = name.strip().lower().rstrip(".")
                if normalized and normalized != target.lower():
                    names.add(normalized.lstrip("*."))
            issuer = str(item.get("issuer_name") or "").strip()
            if issuer:
                issuers.add(issuer)

        observations = [
            {
                "kind": "osint.certificate_name",
                "value": {"name": name, "source": "crt.sh"},
            }
            for name in sorted(names)
        ]
        observations.extend(
            {
                "kind": "osint.certificate_issuer",
                "value": {"issuer": issuer, "source": "crt.sh"},
            }
            for issuer in sorted(issuers)
        )
        return OSINTProviderResult(
            provider=self.name,
            status="completed",
            observations=observations,
        )

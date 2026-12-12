"""Passive public OSINT provider adapters."""

from __future__ import annotations

from dataclasses import dataclass, field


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

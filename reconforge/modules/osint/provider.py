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
    """Public DNS provider status adapter backed by existing DNS evidence."""

    name = "public_dns"

    def run(self, target: str) -> OSINTProviderResult:
        return OSINTProviderResult(
            provider=self.name,
            status="available",
            observations=[
                {
                    "kind": "osint.passive_dns_reference",
                    "value": {
                        "target": target,
                        "scope_classification": "in_scope",
                        "collection_method": "existing public DNS evidence",
                    },
                }
            ],
        )

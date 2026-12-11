"""Evidence-backed cross-module correlation."""

from __future__ import annotations

from hashlib import sha256

from .models import Asset, Relationship, ScanResult


class CorrelationEngine:
    """Add only directly supported relationships to the normalized graph."""

    def correlate(self, result: ScanResult) -> list[Relationship]:
        existing = {
            (
                item.source_asset_id,
                item.target_asset_id,
                item.relationship_type,
            )
            for item in result.relationships
        }
        relationships: list[Relationship] = []

        dns_observations = [
            item
            for item in result.observations
            if item.kind.startswith("dns.record.")
        ]
        for observation in dns_observations:
            record_type = str(observation.value.get("record_type", "")).upper()
            if record_type not in {"A", "AAAA"}:
                continue
            address = str(observation.value.get("value", "")).split()[0]
            if not address:
                continue
            ip_asset = f"ip:{address}"
            if not any(asset.id == ip_asset for asset in result.assets):
                result.assets.append(
                    Asset(
                        id=ip_asset,
                        address=address,
                        hostname=observation.asset_id.removeprefix("domain:"),
                        asset_type="ip",
                    )
                )
            identity = (observation.asset_id, ip_asset, "resolves_to")
            if identity not in existing:
                evidence_ids = list(observation.evidence_ids)
                relationship = Relationship(
                    id="relationship-" + sha256(
                        "|".join(identity).encode()
                    ).hexdigest()[:20],
                    source_asset_id=observation.asset_id,
                    target_asset_id=ip_asset,
                    relationship_type="resolves_to",
                    evidence_ids=evidence_ids,
                    source_module="correlation",
                    confidence=observation.confidence,
                    metadata={"correlation_method": "matching_dns_record"},
                )
                relationships.append(relationship)
                existing.add(identity)

        cert_observations = [
            item
            for item in result.observations
            if item.kind == "tls.certificate"
        ]
        web_assets = {
            asset.address: asset.id
            for asset in result.assets
            if asset.asset_type == "web"
        }
        for observation in cert_observations:
            host = str(observation.value.get("host", "")).strip()
            if not host:
                continue
            web_asset_id = web_assets.get(host)
            if not web_asset_id:
                continue
            identity = (web_asset_id, observation.asset_id, "uses_certificate")
            if identity not in existing:
                relationships.append(
                    Relationship(
                        id="relationship-" + sha256(
                            "|".join(identity).encode()
                        ).hexdigest()[:20],
                        source_asset_id=web_asset_id,
                        target_asset_id=observation.asset_id,
                        relationship_type="uses_certificate",
                        evidence_ids=list(observation.evidence_ids),
                        source_module="correlation",
                        confidence=observation.confidence,
                        metadata={"correlation_method": "matching_https_host"},
                    )
                )
                existing.add(identity)
        return relationships

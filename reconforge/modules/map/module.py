"""Asset graph analysis and visualization module."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class AssetGraph:
    nodes: list[dict] = field(default_factory=list)
    relationships: list[dict] = field(default_factory=list)


@dataclass
class MAPInspectionResult:
    graph: AssetGraph = field(default_factory=AssetGraph)
    status: str = "completed"
    error: str = ""


class MAPModule:
    name = "map.graph"
    version = "3.1"
    description = "Build and serialize the normalized asset relationship graph."
    category = "map"

    def run(self, scan) -> MAPInspectionResult:
        nodes = []
        seen_nodes = set()
        for asset in getattr(scan, "assets", []):
            if asset.id in seen_nodes:
                continue
            seen_nodes.add(asset.id)
            nodes.append(
                {
                    "id": asset.id,
                    "label": asset.address,
                    "type": asset.asset_type,
                    "metadata": asset.metadata,
                }
            )
        relationships = []
        asset_ids = seen_nodes
        seen_relationships = set()
        for relationship in getattr(scan, "relationships", []):
            if (
                relationship.source_asset_id not in asset_ids
                or relationship.target_asset_id not in asset_ids
            ):
                continue
            identity = (
                relationship.source_asset_id,
                relationship.target_asset_id,
                relationship.relationship_type,
            )
            if identity in seen_relationships:
                continue
            seen_relationships.add(identity)
            relationships.append(
                {
                    "id": relationship.id,
                    "source": relationship.source_asset_id,
                    "target": relationship.target_asset_id,
                    "type": relationship.relationship_type,
                    "evidence_ids": list(relationship.evidence_ids),
                    "confidence": relationship.confidence,
                }
            )
        return MAPInspectionResult(
            graph=AssetGraph(nodes=nodes, relationships=relationships),
            status="completed" if nodes else "no_data",
        )

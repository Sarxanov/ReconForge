"""Versioned SQLite storage for scan history, assets, and findings."""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..core.models import ReportMetadata, ScanResult

SCHEMA_VERSION = 2


class Database:
    """Small SQLite repository using one connection per operation."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        connection = sqlite3.connect(self.path)
        try:
            os.chmod(self.path, 0o600)
            connection.execute("PRAGMA foreign_keys = ON")
            connection.row_factory = sqlite3.Row
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                raise RuntimeError(
                    "Assessment database was created by a newer ReconForge version"
                )
            if version < 1:
                connection.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS scans (
                        scan_id TEXT PRIMARY KEY,
                        start_time TEXT NOT NULL,
                        end_time TEXT NOT NULL,
                        scan_type TEXT NOT NULL,
                        targets_json TEXT NOT NULL,
                        status TEXT NOT NULL,
                        result_json TEXT NOT NULL,
                        reports_json TEXT NOT NULL DEFAULT '[]'
                    );
                    CREATE TABLE IF NOT EXISTS assets (
                        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                        asset_id TEXT NOT NULL,
                        address TEXT NOT NULL,
                        hostname TEXT NOT NULL,
                        metadata_json TEXT NOT NULL,
                        PRIMARY KEY (scan_id, asset_id)
                    );
                    CREATE TABLE IF NOT EXISTS findings (
                        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                        finding_id TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        finding_json TEXT NOT NULL,
                        PRIMARY KEY (scan_id, finding_id)
                    );
                    PRAGMA user_version = 1;
                    """
                )
                version = 1
            if version < 2:
                connection.executescript(
                    """
                    BEGIN IMMEDIATE;
                    CREATE TABLE observations (
                        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                        observation_id TEXT NOT NULL,
                        asset_id TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        value_json TEXT NOT NULL,
                        source TEXT NOT NULL,
                        confidence TEXT NOT NULL,
                        observed_at TEXT NOT NULL,
                        PRIMARY KEY (scan_id, observation_id)
                    );
                    CREATE INDEX observations_by_asset
                        ON observations(scan_id, asset_id);
                    CREATE TABLE evidence (
                        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                        evidence_id TEXT NOT NULL,
                        source TEXT NOT NULL,
                        value TEXT NOT NULL,
                        collected_at TEXT NOT NULL,
                        PRIMARY KEY (scan_id, evidence_id)
                    );
                    CREATE TABLE observation_evidence (
                        scan_id TEXT NOT NULL,
                        observation_id TEXT NOT NULL,
                        evidence_id TEXT NOT NULL,
                        PRIMARY KEY (scan_id, observation_id, evidence_id),
                        FOREIGN KEY (scan_id, observation_id)
                            REFERENCES observations(scan_id, observation_id) ON DELETE CASCADE,
                        FOREIGN KEY (scan_id, evidence_id)
                            REFERENCES evidence(scan_id, evidence_id) ON DELETE CASCADE
                    );
                    CREATE TABLE finding_evidence (
                        scan_id TEXT NOT NULL,
                        finding_id TEXT NOT NULL,
                        evidence_id TEXT NOT NULL,
                        PRIMARY KEY (scan_id, finding_id, evidence_id),
                        FOREIGN KEY (scan_id, finding_id)
                            REFERENCES findings(scan_id, finding_id) ON DELETE CASCADE,
                        FOREIGN KEY (scan_id, evidence_id)
                            REFERENCES evidence(scan_id, evidence_id) ON DELETE CASCADE
                    );
                    CREATE TABLE relationships (
                        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                        relationship_id TEXT NOT NULL,
                        source_asset_id TEXT NOT NULL,
                        target_asset_id TEXT NOT NULL,
                        relationship_type TEXT NOT NULL,
                        metadata_json TEXT NOT NULL,
                        PRIMARY KEY (scan_id, relationship_id)
                    );
                    CREATE INDEX relationships_by_source
                        ON relationships(scan_id, source_asset_id);
                    CREATE TABLE relationship_evidence (
                        scan_id TEXT NOT NULL,
                        relationship_id TEXT NOT NULL,
                        evidence_id TEXT NOT NULL,
                        PRIMARY KEY (scan_id, relationship_id, evidence_id),
                        FOREIGN KEY (scan_id, relationship_id)
                            REFERENCES relationships(scan_id, relationship_id) ON DELETE CASCADE,
                        FOREIGN KEY (scan_id, evidence_id)
                            REFERENCES evidence(scan_id, evidence_id) ON DELETE CASCADE
                    );
                    CREATE TABLE module_results (
                        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                        module_name TEXT NOT NULL,
                        status TEXT NOT NULL,
                        started_at TEXT NOT NULL,
                        ended_at TEXT NOT NULL,
                        error TEXT NOT NULL,
                        summary_json TEXT NOT NULL,
                        PRIMARY KEY (scan_id, module_name)
                    );
                    CREATE TABLE report_metadata (
                        scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                        format TEXT NOT NULL,
                        path TEXT NOT NULL,
                        generated_at TEXT NOT NULL,
                        PRIMARY KEY (scan_id, path)
                    );
                    PRAGMA user_version = 2;
                    COMMIT;
                    """
                )
            return connection
        except BaseException:
            connection.close()
            raise

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def save_scan(self, result: ScanResult, report_paths: list[str] | None = None) -> None:
        """Persist the complete scan atomically."""
        serialized = result.to_dict()
        payload = json.dumps(serialized, sort_keys=True)
        evidence_ids = {item.id for item in result.evidence}
        if len(evidence_ids) != len(result.evidence):
            raise ValueError("Assessment contains duplicate evidence IDs")
        asset_ids = {item.id for item in result.assets}
        if len(asset_ids) != len(result.assets):
            raise ValueError("Assessment contains duplicate asset IDs")
        for item in result.observations:
            if item.asset_id not in asset_ids:
                raise ValueError(
                    f"Observation {item.id} references missing asset {item.asset_id}"
                )
        for relationship in result.relationships:
            missing = {
                relationship.source_asset_id,
                relationship.target_asset_id,
            } - asset_ids
            if missing:
                raise ValueError(
                    f"Relationship {relationship.id} references missing assets: "
                    + ", ".join(sorted(missing))
                )
        references: list[tuple[str, list[str]]] = [
            (item.id, item.evidence_ids)
            for item in result.observations
        ]
        references.extend(
            (item.id, item.evidence_ids) for item in result.relationships
        )
        references.extend((item.id, item.evidence_ids) for item in result.findings)
        if any(not item.evidence_ids for item in result.findings):
            raise ValueError("Every finding must reference supporting evidence")
        for item_id, identifiers in references:
            if any(identifier not in evidence_ids for identifier in identifiers):
                raise ValueError(f"Item {item_id} references missing evidence")
        with self._connection() as connection:
            existing = connection.execute(
                """SELECT reports_json FROM scans WHERE scan_id = ?""",
                (result.scan_id,),
            ).fetchone()
            stored_reports = json.loads(existing["reports_json"]) if existing else []
            report_list = list(
                dict.fromkeys([*stored_reports, *(report_paths or [])])
            )
            previous_metadata = connection.execute(
                """SELECT format, path, generated_at FROM report_metadata
                WHERE scan_id = ?""",
                (result.scan_id,),
            ).fetchall()
            metadata_by_path = {
                item["path"]: ReportMetadata(
                    item["format"], item["path"], item["generated_at"]
                )
                for item in previous_metadata
            }
            metadata_by_path.update(
                {item.path: item for item in result.report_metadata}
            )
            connection.execute(
                """INSERT INTO scans
                (scan_id, start_time, end_time, scan_type, targets_json, status,
                 result_json, reports_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    start_time = excluded.start_time,
                    end_time = excluded.end_time,
                    scan_type = excluded.scan_type,
                    targets_json = excluded.targets_json,
                    status = excluded.status,
                    result_json = excluded.result_json,
                    reports_json = excluded.reports_json""",
                (
                    result.scan_id,
                    result.start_time,
                    result.end_time,
                    result.scan_type,
                    json.dumps(result.targets),
                    result.status,
                    payload,
                    json.dumps(report_list),
                ),
            )
            connection.execute("DELETE FROM assets WHERE scan_id = ?", (result.scan_id,))
            connection.execute("DELETE FROM findings WHERE scan_id = ?", (result.scan_id,))
            connection.execute(
                "DELETE FROM observations WHERE scan_id = ?", (result.scan_id,)
            )
            connection.execute(
                "DELETE FROM relationships WHERE scan_id = ?", (result.scan_id,)
            )
            connection.execute(
                "DELETE FROM evidence WHERE scan_id = ?", (result.scan_id,)
            )
            connection.execute(
                "DELETE FROM module_results WHERE scan_id = ?", (result.scan_id,)
            )
            connection.execute(
                "DELETE FROM report_metadata WHERE scan_id = ?", (result.scan_id,)
            )
            serialized_findings = serialized["findings"]
            connection.executemany(
                """INSERT INTO assets
                (scan_id, asset_id, address, hostname, metadata_json)
                VALUES (?, ?, ?, ?, ?)""",
                [
                    (
                        result.scan_id, asset.id, asset.address, asset.hostname,
                        json.dumps(asset.metadata),
                    )
                    for asset in result.assets
                ],
            )
            connection.executemany(
                """INSERT INTO findings (scan_id, finding_id, severity, finding_json)
                VALUES (?, ?, ?, ?)""",
                [
                    (
                        result.scan_id, finding.id, finding.severity.value,
                        json.dumps(serialized_findings[index]),
                    )
                    for index, finding in enumerate(result.findings)
                ],
            )
            connection.executemany(
                """INSERT INTO observations
                (scan_id, observation_id, asset_id, kind, value_json, source,
                 confidence, observed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                [
                    (
                        result.scan_id, item.id, item.asset_id, item.kind,
                        json.dumps(item.value, sort_keys=True), item.source,
                        item.confidence, item.observed_at,
                    )
                    for item in result.observations
                ],
            )
            connection.executemany(
                """INSERT INTO evidence
                (scan_id, evidence_id, source, value, collected_at)
                VALUES (?, ?, ?, ?, ?)""",
                [
                    (result.scan_id, item.id, item.source, item.value, item.collected_at)
                    for item in result.evidence
                ],
            )
            connection.executemany(
                """INSERT INTO observation_evidence
                (scan_id, observation_id, evidence_id) VALUES (?, ?, ?)""",
                [
                    (result.scan_id, item.id, evidence_id)
                    for item in result.observations
                    for evidence_id in item.evidence_ids
                ],
            )
            connection.executemany(
                """INSERT INTO finding_evidence
                (scan_id, finding_id, evidence_id) VALUES (?, ?, ?)""",
                [
                    (result.scan_id, item.id, evidence_id)
                    for item in result.findings
                    for evidence_id in item.evidence_ids
                ],
            )
            connection.executemany(
                """INSERT INTO relationships
                (scan_id, relationship_id, source_asset_id, target_asset_id,
                 relationship_type, metadata_json) VALUES (?, ?, ?, ?, ?, ?)""",
                [
                    (
                        result.scan_id, item.id, item.source_asset_id,
                        item.target_asset_id, item.relationship_type,
                        json.dumps(item.metadata, sort_keys=True),
                    )
                    for item in result.relationships
                ],
            )
            connection.executemany(
                """INSERT INTO relationship_evidence
                (scan_id, relationship_id, evidence_id) VALUES (?, ?, ?)""",
                [
                    (result.scan_id, item.id, evidence_id)
                    for item in result.relationships
                    for evidence_id in item.evidence_ids
                ],
            )
            connection.executemany(
                """INSERT INTO module_results
                (scan_id, module_name, status, started_at, ended_at, error, summary_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                [
                    (
                        result.scan_id, item.module, item.status, item.started_at,
                        item.ended_at, item.error, json.dumps(item.summary, sort_keys=True),
                    )
                    for item in result.module_results
                ],
            )
            connection.executemany(
                """INSERT INTO report_metadata
                (scan_id, format, path, generated_at) VALUES (?, ?, ?, ?)""",
                [
                    (result.scan_id, item.format, item.path, item.generated_at)
                    for item in metadata_by_path.values()
                ],
            )

    def list_scans(self) -> list[dict[str, Any]]:
        with self._connection() as connection:
            rows = connection.execute(
                """SELECT scan_id, start_time, end_time, scan_type, targets_json, status
                FROM scans ORDER BY start_time DESC"""
            ).fetchall()
        return [
            {
                "scan_id": row["scan_id"],
                "start_time": row["start_time"],
                "end_time": row["end_time"],
                "scan_type": row["scan_type"],
                "targets": json.loads(row["targets_json"]),
                "status": row["status"],
            }
            for row in rows
        ]

    def get_scan(self, scan_id: str) -> ScanResult:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT result_json FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
            report_rows = connection.execute(
                """SELECT format, path, generated_at FROM report_metadata
                WHERE scan_id = ? ORDER BY generated_at, path""",
                (scan_id,),
            ).fetchall()
        if row is None:
            raise KeyError(f"Assessment not found: {scan_id}")
        result = ScanResult.from_dict(json.loads(row["result_json"]))
        known_paths = {report.path for report in result.report_metadata}
        result.report_metadata.extend(
            ReportMetadata(
                format=item["format"],
                path=item["path"],
                generated_at=item["generated_at"],
            )
            for item in report_rows
            if item["path"] not in known_paths
        )
        return result

    def add_report(self, scan_id: str, report_path: str) -> None:
        report_format = Path(report_path).suffix.lstrip(".").lower()
        report_format = {"md": "markdown"}.get(report_format, report_format)
        if report_format not in {"markdown", "html", "json", "sarif", "csv"}:
            raise ValueError(f"Unsupported report format in path: {report_path}")
        generated_at = datetime.now(timezone.utc).isoformat()
        with self._connection() as connection:
            row = connection.execute(
                "SELECT reports_json FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Assessment not found: {scan_id}")
            reports = json.loads(row["reports_json"])
            reports.append(report_path)
            connection.execute(
                "UPDATE scans SET reports_json = ? WHERE scan_id = ?",
                (json.dumps(reports), scan_id),
            )
            connection.execute(
                """INSERT OR IGNORE INTO report_metadata
                (scan_id, format, path, generated_at) VALUES (?, ?, ?, ?)""",
                (scan_id, report_format, report_path, generated_at),
            )

    def list_assets(self) -> list[dict[str, str]]:
        with self._connection() as connection:
            rows = connection.execute(
                """SELECT DISTINCT address, hostname FROM assets
                ORDER BY address"""
            ).fetchall()
        return [{"address": row["address"], "hostname": row["hostname"]} for row in rows]

"""Versioned SQLite storage for scan history, assets, and findings."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Iterator
import json
import os
import sqlite3

from ..core.models import ScanResult


SCHEMA_VERSION = 1


class Database:
    """Small SQLite repository using one connection per operation."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        connection = sqlite3.connect(self.path)
        os.chmod(self.path, 0o600)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.row_factory = sqlite3.Row
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            connection.close()
            raise RuntimeError("Assessment database was created by a newer ReconForge version")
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
        return connection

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
        payload = result.to_json(indent=None)
        with self._connection() as connection:
            connection.execute(
                """INSERT OR REPLACE INTO scans
                (scan_id, start_time, end_time, scan_type, targets_json, status,
                 result_json, reports_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    result.scan_id,
                    result.start_time,
                    result.end_time,
                    result.scan_type,
                    json.dumps(result.targets),
                    result.status,
                    payload,
                    json.dumps(report_paths or []),
                ),
            )
            connection.execute("DELETE FROM assets WHERE scan_id = ?", (result.scan_id,))
            connection.execute("DELETE FROM findings WHERE scan_id = ?", (result.scan_id,))
            serialized_findings = result.to_dict()["findings"]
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

    def list_scans(self) -> list[dict[str, object]]:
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
        if row is None:
            raise KeyError(f"Assessment not found: {scan_id}")
        return ScanResult.from_dict(json.loads(row["result_json"]))

    def add_report(self, scan_id: str, report_path: str) -> None:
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

    def list_assets(self) -> list[dict[str, str]]:
        with self._connection() as connection:
            rows = connection.execute(
                """SELECT DISTINCT address, hostname FROM assets
                ORDER BY address"""
            ).fetchall()
        return [{"address": row["address"], "hostname": row["hostname"]} for row in rows]

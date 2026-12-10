"""Convenience facade for assessment history operations."""

from __future__ import annotations

from .database import Database


class ScanHistory:
    """Expose the user-facing history and retrieval operations."""

    def __init__(self, database: Database) -> None:
        self.database = database

    def list(self) -> list[dict[str, object]]:
        return self.database.list_scans()

    def get(self, scan_id: str):
        return self.database.get_scan(scan_id)

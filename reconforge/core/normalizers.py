"""Module-specific payload normalization dispatch."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any


class PayloadNormalizer:
    """Route trusted module payloads to explicit module normalizers."""

    def __init__(self, legacy_normalizer: Callable[..., Any]) -> None:
        self._legacy_normalizer = legacy_normalizer

    def normalize(
        self,
        name: str,
        payload: object,
        target: str,
        assessment_id: str,
    ) -> Any:
        normalizer = getattr(self, f"_normalize_{name}", None)
        if normalizer is None:
            return self._legacy_normalizer(name, payload, target, assessment_id)
        return normalizer(payload, target, assessment_id)

    def _normalize_scan(self, payload, target, assessment_id):
        return self._legacy_normalizer("scan", payload, target, assessment_id)

    def _normalize_web(self, payload, target, assessment_id):
        return self._legacy_normalizer("web", payload, target, assessment_id)

    def _normalize_dns(self, payload, target, assessment_id):
        return self._legacy_normalizer("dns", payload, target, assessment_id)

    def _normalize_tls(self, payload, target, assessment_id):
        return self._legacy_normalizer("tls", payload, target, assessment_id)

    def _normalize_osint(self, payload, target, assessment_id):
        return self._legacy_normalizer("osint", payload, target, assessment_id)

    def _normalize_vuln(self, payload, target, assessment_id):
        return self._legacy_normalizer("vuln", payload, target, assessment_id)

    def _normalize_map(self, payload, target, assessment_id):
        return self._legacy_normalizer("map", payload, target, assessment_id)

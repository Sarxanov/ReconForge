"""Safe, consistent human-readable details for normalized observations."""

from __future__ import annotations

from collections.abc import Mapping

from .models import Observation

_SENSITIVE_KEYS = (
    "password",
    "secret",
    "token",
    "credential",
    "session_value",
    "cookie_value",
    "authorization",
)


def format_observation_details(observation: Observation) -> str:
    """Render typed observation fields without parsing evidence strings."""
    value = observation.value
    fields: list[tuple[str, object]] = []

    if observation.kind == "network.host_state":
        _add(fields, "state", value.get("state"))
        hostnames = value.get("hostnames")
        if hostnames:
            _add(fields, "hostnames", ", ".join(map(str, hostnames)))
    elif observation.kind == "network.port":
        for key, label in (
            ("number", "port"),
            ("protocol", "protocol"),
            ("service", "service"),
            ("product", "product"),
            ("version", "version"),
            ("state", "state"),
            ("extra_info", "extra information"),
            ("service_confidence", "service confidence"),
        ):
            _add(fields, label, value.get(key))
    elif observation.kind == "web.technology_hint":
        _add(fields, "technology", value.get("name"))
        _add(
            fields,
            "detection source",
            value.get("detection_source") or value.get("evidence"),
        )
        _add(fields, "endpoint", value.get("endpoint"))
        _add(fields, "confidence", value.get("confidence"))
    elif observation.kind == "web.cookie_attributes":
        for key, label in (
            ("name", "cookie name"),
            ("secure", "Secure"),
            ("httponly", "HttpOnly"),
            ("samesite", "SameSite"),
            ("path", "Path"),
            ("domain", "Domain"),
            ("max_age", "Max-Age"),
            ("expires", "Expires"),
            ("endpoint", "endpoint"),
        ):
            _add(fields, label, value.get(key))
    elif observation.kind == "web.http_response":
        for key, label in (
            ("endpoint", "endpoint"),
            ("status_code", "HTTP status"),
            ("response_status", "HTTP status"),
            ("content_type", "content type"),
            ("content_length", "content length"),
            ("server", "server"),
            ("response_time_ms", "response time (ms)"),
            ("redirected", "redirected"),
        ):
            _add(fields, label, value.get(key))
    elif observation.kind == "web.security_header":
        fields.extend(_header_fields(value))
    elif observation.kind == "web.httpx_fingerprint":
        _add(fields, "URL", value.get("url"))
        _add(fields, "HTTP status", value.get("status_code"))
        _add(fields, "title", value.get("title"))
        _add(fields, "server", value.get("server"))
        technologies = value.get("technologies")
        if isinstance(technologies, (list, tuple)) and technologies:
            _add(fields, "technologies", ", ".join(map(str, technologies)))
        _add(fields, "content type", value.get("content_type"))
        _add(fields, "content length", value.get("content_length"))
    elif observation.kind == "web.crawled_url":
        _add(fields, "method", value.get("method"))
        _add(fields, "URL", value.get("url"))
        _add(fields, "HTTP status", value.get("status_code"))
        _add(fields, "source URL", value.get("source_url"))
        _add(fields, "tag", value.get("tag"))
        _add(fields, "content type", value.get("content_type"))
    elif observation.kind == "web.discovered_content":
        _add(fields, "URL", value.get("url"))
        _add(fields, "input", value.get("input"))
        _add(fields, "HTTP status", value.get("status_code"))
        _add(fields, "length", value.get("length"))
        _add(fields, "words", value.get("words"))
        _add(fields, "lines", value.get("lines"))
        _add(fields, "content type", value.get("content_type"))
        _add(fields, "redirect", value.get("redirect_location"))
    elif observation.kind == "vuln.nuclei_finding":
        _add(fields, "template ID", value.get("template_id"))
        _add(fields, "name", value.get("name"))
        _add(fields, "severity", value.get("severity"))
        _add(fields, "matched URL", value.get("matched_url"))
        refs = value.get("references")
        if isinstance(refs, (list, tuple)) and refs:
            _add(fields, "references", ", ".join(map(str, refs)))
        tags = value.get("tags")
        if isinstance(tags, (list, tuple)) and tags:
            _add(fields, "tags", ", ".join(map(str, tags)))
    elif observation.kind == "vuln.searchsploit_match":
        _add(fields, "classification", value.get("classification"))
        _add(fields, "EDB-ID", value.get("edb_id"))
        _add(fields, "title", value.get("title"))
        _add(fields, "product", value.get("product"))
        _add(fields, "version", value.get("version"))
        refs = value.get("references")
        if isinstance(refs, (list, tuple)) and refs:
            _add(fields, "references", ", ".join(map(str, refs)))
        _add(fields, "note", value.get("note"))
    elif observation.kind == "vuln.nmap_nse":
        _add(fields, "script ID", value.get("script_id"))
        _add(fields, "port", value.get("port"))
        _add(fields, "protocol", value.get("protocol"))
        _add(fields, "state", value.get("state"))
        _add(fields, "title", value.get("title"))
        cves = value.get("cves")
        if isinstance(cves, (list, tuple)) and cves:
            _add(fields, "CVEs", ", ".join(map(str, cves)))
        _add(fields, "output", value.get("output"))
    else:
        _generic_fields(fields, value, observation.kind.lower())

    if not fields:
        return "No structured details recorded."
    return "; ".join(f"{label}: {_render(item)}" for label, item in fields)


def sanitize_observation_value(kind: str, value: Mapping[str, object]) -> dict[str, object]:
    """Keep JSON cookie/session observations free of secret values."""
    normalized_kind = kind.lower()
    if "cookie" in normalized_kind:
        safe_keys = {
            "name",
            "secure",
            "httponly",
            "samesite",
            "path",
            "domain",
            "max_age",
            "expires",
            "endpoint",
        }
        return {key: item for key, item in value.items() if key.lower() in safe_keys}
    if "session" in normalized_kind:
        return {
            key: item
            for key, item in value.items()
            if key.lower() not in {"value", "data"}
            and not any(marker in key.lower() for marker in _SENSITIVE_KEYS)
        }
    return dict(value)


def _header_fields(value: Mapping[str, object]) -> list[tuple[str, object]]:
    header = value.get("header_name")
    state = value.get("state")
    status = value.get("response_status")
    endpoint = value.get("endpoint")
    observed_state = value.get("observed_state")
    context = value.get("response_context")
    fields: list[tuple[str, object]] = []
    _add(fields, "header", header)
    if state == "not_applicable" and str(header).lower() == "strict-transport-security":
        state = "not applicable (HSTS is only applicable to HTTPS responses)"
    elif state == "indeterminate_error_response":
        underlying = observed_state or "unknown"
        state = f"indeterminate (HTTP error response; underlying observation: {underlying})"
    _add(fields, "state", state)
    if "observed_value" in value:
        observed_value = value.get("observed_value")
        if observed_value is None:
            observed_value = "absent"
        elif observed_value == "":
            observed_value = "(empty)"
        _add(fields, "observed value", observed_value)
    _add(fields, "HTTP status", status)
    _add(fields, "endpoint", endpoint)
    _add(fields, "response context", context)
    _add(fields, "observed at", value.get("observed_at"))
    return fields


def _generic_fields(
    fields: list[tuple[str, object]],
    value: Mapping[str, object],
    observation_kind: str = "",
) -> None:
    for key, item in value.items():
        normalized = str(key).lower()
        if (
            any(marker in normalized for marker in _SENSITIVE_KEYS)
            or ("session" in observation_kind and normalized in {"value", "data"})
        ):
            continue
        if isinstance(item, (str, int, float, bool)) and item is not None:
            _add(fields, str(key).replace("_", " "), item)
        elif isinstance(item, (list, tuple)) and item:
            safe_items = [
                _render(entry)
                for entry in item
                if isinstance(entry, (str, int, float, bool))
            ]
            _add(fields, str(key).replace("_", " "), ", ".join(safe_items))
        elif isinstance(item, Mapping):
            nested: list[tuple[str, object]] = []
            _generic_fields(nested, item, observation_kind)
            if nested:
                _add(
                    fields,
                    str(key).replace("_", " "),
                    "; ".join(f"{label}: {_render(entry)}" for label, entry in nested),
                )


def _add(fields: list[tuple[str, object]], label: str, value: object) -> None:
    if value is None or value == "":
        return
    fields.append((label, value))


def _render(value: object) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (dict, list, tuple)):
        return str(value)
    return str(value)

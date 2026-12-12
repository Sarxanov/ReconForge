"""Shared assessment outcome classification for human and machine reports."""

from __future__ import annotations

from .models import ScanResult

_NON_ERROR_STATUSES = {
    "skipped",
    "not_applicable",
    "unavailable",
    "awaiting_approval",
    "denied",
    "no_data",
}
_STATUS_DESCRIPTIONS = {
    "completed": "Applicable checks completed.",
    "partial": "Some applicable checks were incomplete.",
    "failed": "The requested operation could not be completed.",
    "skipped": "Intentionally not executed.",
    "not_applicable": "Does not apply to this target.",
    "unavailable": "Not provided in this release.",
    "awaiting_approval": "Waiting for explicit approval; not executed.",
    "denied": "Explicitly denied; the dependency was not executed.",
    "no_data": "The module ran but produced no usable data.",
}


def module_status_description(status: str) -> str:
    """Describe module coverage without conflating state with operational error."""
    return _STATUS_DESCRIPTIONS.get(status, "Status not recognized.")


def assessment_status(
    module_results,
    selected_modules,
    *,
    denied_dependencies=(),
) -> str:
    """Classify assessment completeness separately from operational errors."""
    selected = set(selected_modules)
    statuses = {
        item.status
        for item in module_results
        if item.module in selected
    }
    if not statuses:
        return "partial"
    if denied_dependencies or statuses & {
        "partial",
        "skipped",
        "unavailable",
        "no_data",
        "awaiting_approval",
        "denied",
    }:
        return "partial"
    if statuses <= {"completed", "not_applicable"}:
        return "completed"
    if "failed" in statuses and statuses <= {"failed", "not_applicable"}:
        return "failed"
    return "partial"


def operational_errors(scan: ScanResult) -> list[dict[str, str]]:
    """Return unique recorded operation errors, excluding non-error module states."""
    statuses_by_module: dict[str, set[str]] = {}
    for module in scan.module_results:
        statuses_by_module.setdefault(module.module, set()).add(module.status)

    errors: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def add(component: str, target: str, message: str) -> None:
        key = (component, target, message)
        if message and key not in seen:
            seen.add(key)
            errors.append(
                {"component": component, "target": target, "error": message}
            )

    for item in scan.metadata.get("operational_errors", []):
        if not isinstance(item, dict):
            continue
        component = str(item.get("component") or "")
        statuses = statuses_by_module.get(component, set())
        if statuses and statuses <= _NON_ERROR_STATUSES:
            continue
        add(
            component,
            str(item.get("target") or item.get("url") or ""),
            str(item.get("error") or ""),
        )

    for module in scan.module_results:
        if module.status in _NON_ERROR_STATUSES:
            continue
        if module.status == "failed":
            if not module.error and any(
                item["component"] == module.module for item in errors
            ):
                continue
            message = module.error or "Module failed without an error message."
        else:
            message = module.error
        if not message:
            continue
        messages = message.split("; ")
        for item_message in messages:
            if any(
                item["component"] == module.module
                and item["error"] == item_message
                for item in errors
            ):
                continue
            add(module.module, "", item_message)
    return errors


def module_error_text(module, errors: list[dict[str, str]]) -> str:
    """Return errors for a module without turning state explanations into errors."""
    if module.status in _NON_ERROR_STATUSES:
        return ""
    messages = [
        item["error"]
        for item in errors
        if item["component"] == module.module and item["error"]
    ]
    if module.error:
        messages.extend(module.error.split("; "))
    if module.status == "failed" and not messages:
        messages.append("Module failed without an error message.")
    return "; ".join(dict.fromkeys(messages))


def format_duration_ms(value: object) -> str:
    """Format milliseconds as readable seconds without changing stored precision."""
    if value is None:
        return "not recorded"
    try:
        seconds = max(0.0, float(str(value)) / 1000)
    except (TypeError, ValueError):
        return "not recorded"
    if seconds >= 60:
        minutes, remaining = divmod(seconds, 60)
        return f"{int(minutes)}m {remaining:.2f}s"
    return f"{seconds:.2f}s"

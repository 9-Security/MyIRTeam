"""Validation and normalisation of tool arguments and PowerShell rows."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from local_forensic.limits import AUTORUN_CATEGORIES, MAX_EVENT_IDS, MAX_IDENTIFIER_COUNT


def normalize_file_path(file_path: str) -> Path:
    value = file_path.strip().strip('"')
    if not value:
        raise ValueError("file_path is required.")
    expanded = os.path.expandvars(os.path.expanduser(value))
    return Path(expanded).resolve(strict=False)


def validate_autorun_category(category: str) -> str:
    normalized = category.strip().lower() or "*"
    if normalized == "*":
        return normalized
    if not normalized or any(char not in AUTORUN_CATEGORIES for char in normalized):
        allowed = "* or any combination of bcdeghiklmnoprstw"
        raise ValueError(f"Invalid Autoruns category. Expected {allowed}.")
    return "".join(dict.fromkeys(normalized))


def normalize_iso_time(value: str, field_name: str) -> str:
    normalized = value.strip()
    if not normalized:
        return ""
    candidate = normalized.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be ISO-8601.") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field_name} must include a timezone offset or Z.")
    return parsed.astimezone(timezone.utc).isoformat()


def normalize_event_ids(event_ids: list[int] | None) -> list[int]:
    if not event_ids:
        return []
    cleaned: list[int] = []
    for value in event_ids:
        try:
            event_id = int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("event_ids must contain integers.") from exc
        if event_id < 0 or event_id > 65535:
            raise ValueError("event_ids must be between 0 and 65535.")
        if event_id not in cleaned:
            cleaned.append(event_id)
    if len(cleaned) > MAX_EVENT_IDS:
        raise ValueError(f"At most {MAX_EVENT_IDS} event IDs are allowed.")
    return cleaned


def validate_limit(value: int, maximum: int, field_name: str) -> int:
    try:
        normalized = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be an integer.") from exc
    if normalized < 1 or normalized > maximum:
        raise ValueError(f"{field_name} must be between 1 and {maximum}.")
    return normalized


def normalize_simple_names(values: list[str] | None, maximum: int = MAX_IDENTIFIER_COUNT) -> list[str]:
    if not values:
        return []
    cleaned: list[str] = []
    for value in values:
        item = str(value).strip().strip('"')
        if not item:
            continue
        if len(item) > 260 or any(char in item for char in "\r\n\x00"):
            raise ValueError("Names must be single-line values no longer than 260 characters.")
        if item not in cleaned:
            cleaned.append(item)
    if len(cleaned) > maximum:
        raise ValueError(f"At most {maximum} names are allowed.")
    return cleaned


def normalize_identifiers(values: list[str] | None) -> list[str]:
    if not values:
        return []
    cleaned: list[str] = []
    for value in values:
        item = str(value).strip().strip('"')
        if item and item not in cleaned:
            cleaned.append(item)
    if len(cleaned) > MAX_IDENTIFIER_COUNT:
        raise ValueError(f"At most {MAX_IDENTIFIER_COUNT} process identifiers are allowed.")
    return cleaned


def normalize_tool_version_rows(value: Any) -> list[dict[str, Any]]:
    """Normalize PowerShell 5.1/7 JSON cardinality without trusting row shape."""
    if isinstance(value, dict) and isinstance(value.get("tools"), list):
        candidates = value["tools"]
    elif isinstance(value, dict) and "path" in value:
        candidates = [value]
    elif isinstance(value, list):
        candidates = value
    else:
        return []

    rows: list[dict[str, Any]] = []
    for candidate in candidates:
        nested = candidate if isinstance(candidate, list) else [candidate]
        for row in nested:
            if not isinstance(row, dict):
                continue
            path = row.get("path")
            if isinstance(path, str) and path:
                rows.append(row)
    return rows

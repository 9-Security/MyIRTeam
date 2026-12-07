"""Keep one MCP tool response small enough for the client to read in place.

Clients cap a tool result (Claude Code: 25,000 tokens by default). A larger result is
saved to a file outside the project, which the investigation guard correctly refuses
to read, so the rows are lost to the session. Rows are contiguous from the requested
offset, so trimming the tail of the returned list and pointing the next offset at the
first trimmed row keeps every row reachable by paging. Long strings inside a kept row
are shortened, so one huge row (a PowerShell script block, say) cannot spill either.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from artifact_forensic.limits import MAX_ARCHIVE_MEMBERS, MAX_TEXT_FIELD
from artifact_forensic.selection import MAX_RECORD_OFFSET

# Serialized with ensure_ascii, so non-ASCII text is counted at its escaped length. The
# rest of a response (counts, rule_title_counts, warnings, provenance) stays well below
# the remaining room.
MAX_RESPONSE_LIST_CHARS = 40_000
MAX_JSON_DEPTH = 32
PAGING_PREFIXES = (
    "Returned records were truncated at max_records",
    "Archive inventory was truncated at max_members",
    "Inventory was truncated at max_files",
)
UNREACHABLE_MARKER = "lie beyond the largest"
SHORTENED_PREFIX = "Long values in returned rows were shortened"
# One row may use at most this share of the budget; wider rows keep their first fields.
MAX_ROW_CHARS = 20_000
HASH_WARNING_PREFIXES = (
    "SHA-256 hashing stopped",
    "SHA-256 could not be computed",
    "SHA-256 is missing",
)


@dataclass(frozen=True)
class PageShape:
    list_key: str
    offset_key: str
    next_key: str
    returned_key: str
    count_key: str
    max_offset: int
    narrowing: str


RECORDS = PageShape(
    "records",
    "record_offset",
    "next_record_offset",
    "returned_record_count",
    "matched_record_count",
    MAX_RECORD_OFFSET,
    "fields and contains_any",
)
MEMBERS = PageShape(
    "members",
    "member_offset",
    "next_member_offset",
    "returned_member_count",
    "matched_member_count",
    MAX_ARCHIVE_MEMBERS,
    "name_contains_any and candidate_type",
)

FILES = PageShape(
    "files",
    "file_offset",
    "next_file_offset",
    "returned_file_count",
    "matched_file_count",
    MAX_RECORD_OFFSET,
    "name_contains_any",
)


def _size(row: Any) -> int:
    return len(json.dumps(row, ensure_ascii=True, default=str)) + 2


def shorten_strings(value: Any, limit: int = MAX_TEXT_FIELD) -> Any:
    """Copy a JSON value with every string longer than ``limit`` cut and marked."""
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + "...[TRUNCATED]"
    if isinstance(value, dict):
        return _shorten_container(value, limit)
    if isinstance(value, list):
        return _shorten_container(value, limit)
    return value


def _shorten_container(value: Any, limit: int, depth: int = 0) -> Any:
    if depth >= MAX_JSON_DEPTH:
        return "[NESTING TRUNCATED]"
    if isinstance(value, dict):
        return {key: _shorten_item(item, limit, depth) for key, item in value.items()}
    return [_shorten_item(item, limit, depth) for item in value]


def _shorten_item(item: Any, limit: int, depth: int) -> Any:
    if isinstance(item, (dict, list)):
        return _shorten_container(item, limit, depth + 1)
    return shorten_strings(item, limit)


def fit_page_to_budget(data: Any, shape: PageShape, budget: int = MAX_RESPONSE_LIST_CHARS) -> Any:
    """Trim ``data[shape.list_key]`` to ``budget`` characters; always keep the first row."""
    if not isinstance(data, dict) or not isinstance(data.get(shape.list_key), list):
        return data
    rows = data[shape.list_key]
    used = 0
    kept = 0
    for row in rows:
        size = _size(row)
        if kept and used + size > budget:
            break
        used += size
        kept += 1
    if kept == len(rows):
        return data
    shaped = dict(data)
    shaped[shape.list_key] = rows[:kept]
    shaped[shape.returned_key] = kept
    offset = int(shaped.get(shape.offset_key) or 0)
    consumed = offset + kept
    following = consumed if consumed <= shape.max_offset else None
    shaped[shape.next_key] = following
    shaped["truncated"] = True
    shaped["response_size_limited"] = True
    warnings = [
        str(warning)
        for warning in shaped.get("warnings") or []
        if not str(warning).startswith(PAGING_PREFIXES) and UNREACHABLE_MARKER not in str(warning)
    ]
    if following is not None:
        if "unreachable_record_count" in shaped:
            shaped["unreachable_record_count"] = 0
        warnings.append(
            f"Returned {shape.list_key} were limited to about {budget} characters to fit the "
            f"client's result size; continue with {shape.offset_key}={following}, or narrow the "
            f"request with {shape.narrowing}."
        )
    else:
        matched = int(shaped.get(shape.count_key) or 0)
        unreachable = max(0, matched - consumed)
        if "unreachable_record_count" in shaped:
            shaped["unreachable_record_count"] = unreachable
        warnings.append(
            f"Returned {shape.list_key} were limited to about {budget} characters to fit the "
            f"client's result size; {unreachable} matching row(s) {UNREACHABLE_MARKER} "
            f"{shape.offset_key}; narrow the request with {shape.narrowing}."
        )
    shaped["warnings"] = warnings
    shaped["note"] = "; ".join(warnings)
    _mark_limited(shaped)
    return shaped


def _mark_limited(shaped: dict[str, Any]) -> None:
    """Downgrade SUCCESS and PARSED, in place on an already copied response."""
    if shaped.get("status") == "SUCCESS":
        shaped["status"] = "DEGRADED"
    coverage = shaped.get("artifact_coverage")
    if isinstance(coverage, dict):
        shaped["artifact_coverage"] = {
            name: (
                {**entry, "parse_status": "PARSED_WITH_LIMITATIONS"}
                if isinstance(entry, dict) and entry.get("parse_status") == "PARSED"
                else entry
            )
            for name, entry in coverage.items()
        }


MIN_NESTED_CHARS = 200


def _bound_value(value: Any, limit: int) -> Any:
    """Keep a value within ``limit`` characters, descending into dicts and lists."""
    if _size(value) <= limit:
        return value
    if isinstance(value, dict):
        kept: dict[str, Any] = {}
        # Reserve the widest possible count, so the marker cannot push the result past limit.
        used = _size({"_omitted_field_count": len(value)})
        omitted = 0
        for key, item in value.items():
            room = limit - used - _size({key: None})
            if _size(item) > room and isinstance(item, (dict, list)) and room >= MIN_NESTED_CHARS:
                item = _bound_value(item, room)
            size = _size({key: item})
            if used + size > limit:
                omitted += 1
                continue
            kept[key] = item
            used += size
        if omitted:
            kept["_omitted_field_count"] = omitted
        return kept
    if isinstance(value, list):
        items: list[Any] = []
        used = _size([f"[{len(value)} ITEMS TRUNCATED]"])
        for item in value:
            room = limit - used
            if _size(item) > room and isinstance(item, (dict, list)) and room >= MIN_NESTED_CHARS:
                item = _bound_value(item, room)
            size = _size(item)
            if used + size > limit:
                break
            items.append(item)
            used += size
        if len(items) < len(value):
            items.append(f"[{len(value) - len(items)} ITEMS TRUNCATED]")
        return items
    return "[VALUE TRUNCATED]"


def bound_row(row: Any, limit: int = MAX_ROW_CHARS) -> tuple[Any, bool]:
    """Shorten long strings, then keep a row within ``limit`` characters.

    Returns the row and whether anything in it was changed.
    """
    bounded = _bound_value(shorten_strings(row), limit)
    return bounded, bounded != row


def fit_records(data: Any) -> Any:
    """Bound each returned row, fit the page to the budget, and report shortened values.

    Shortening is tracked where it happens (here, and in the CSV reader's
    shortened_record_indexes), never inferred from the evidence text itself.
    """
    if not isinstance(data, dict) or not isinstance(data.get("records"), list):
        return data
    bounded = [bound_row(row) for row in data["records"]]
    shortened = {index for index, (_, changed) in enumerate(bounded) if changed}
    shortened.update(
        index for index in data.get("shortened_record_indexes") or [] if isinstance(index, int)
    )
    shaped = dict(fit_page_to_budget({**data, "records": [row for row, _ in bounded]}, RECORDS))
    returned = sorted(index for index in shortened if 0 <= index < len(shaped["records"]))
    if "shortened_record_indexes" in data or returned:
        shaped["shortened_record_indexes"] = returned
    if returned:
        warnings = [str(warning) for warning in shaped.get("warnings") or []]
        warnings.append(
            f"{SHORTENED_PREFIX} in {len(returned)} returned row(s) (strings over {MAX_TEXT_FIELD} "
            f"characters, rows over {MAX_ROW_CHARS}; see shortened_record_indexes); ask for fewer "
            "fields to see more of one row."
        )
        shaped["warnings"] = warnings
        shaped["note"] = "; ".join(warnings)
        shaped["values_shortened"] = True
        _mark_limited(shaped)
    return shaped


def fit_members(data: Any) -> Any:
    return fit_page_to_budget(data, MEMBERS)


def fit_files(data: Any) -> Any:
    """Fit a folder inventory and recount the per-file totals for the files kept."""
    shaped = fit_page_to_budget(data, FILES)
    if shaped is data or not isinstance(shaped, dict):
        return shaped
    files = [entry for entry in shaped["files"] if isinstance(entry, dict)]
    extension_counts: dict[str, int] = {}
    for entry in files:
        suffix = str(entry.get("extension"))
        extension_counts[suffix] = extension_counts.get(suffix, 0) + 1
    shaped["extension_counts"] = dict(sorted(extension_counts.items()))
    shaped["returned_total_bytes"] = sum(int(entry.get("size_bytes") or 0) for entry in files)
    shaped["hashed_bytes"] = sum(
        int(entry.get("size_bytes") or 0) for entry in files if entry.get("sha256")
    )
    warnings = [str(warning) for warning in shaped.get("warnings") or []]
    if any(warning.startswith(HASH_WARNING_PREFIXES) for warning in warnings):
        # Those warnings counted files that may be off this page; restate them for the kept files.
        warnings = [warning for warning in warnings if not warning.startswith(HASH_WARNING_PREFIXES)]
        missing = sum(1 for entry in files if not entry.get("sha256"))
        if missing:
            warnings.append(
                f"SHA-256 is missing for {missing} returned file(s) (hashing budget or read errors)."
            )
        shaped["warnings"] = warnings
        shaped["note"] = "; ".join(warnings) if warnings else None
    return shaped

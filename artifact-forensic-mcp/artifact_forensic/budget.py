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
    return shaped


def bound_row(row: Any, limit: int = MAX_ROW_CHARS) -> tuple[Any, bool]:
    """Shorten long strings, then keep a row's leading fields within ``limit`` characters."""
    shortened = shorten_strings(row)
    changed = shortened != row
    if _size(shortened) <= limit:
        return shortened, changed
    if isinstance(shortened, dict):
        kept: dict[str, Any] = {}
        used = _size({"_omitted_field_count": 0})
        for key, value in shortened.items():
            size = _size({key: value})
            if used + size > limit:
                continue
            kept[key] = value
            used += size
        kept["_omitted_field_count"] = len(shortened) - len(kept)
        return kept, True
    if isinstance(shortened, list):
        items: list[Any] = []
        used = 2
        for value in shortened:
            size = _size(value)
            if used + size > limit:
                break
            items.append(value)
            used += size
        return items + [f"[{len(shortened) - len(items)} ITEMS TRUNCATED]"], True
    return "[ROW TRUNCATED]", True


def fit_records(data: Any) -> Any:
    """Bound each returned row, then fit the page to the budget."""
    if isinstance(data, dict) and isinstance(data.get("records"), list):
        bounded = [bound_row(row) for row in data["records"]]
        data = {**data, "records": [row for row, _ in bounded]}
        if any(changed for _, changed in bounded):
            warnings = [str(warning) for warning in data.get("warnings") or []]
            warnings.append(
                f"{SHORTENED_PREFIX} (strings over {MAX_TEXT_FIELD} characters, rows over "
                f"{MAX_ROW_CHARS}); ask for fewer fields to see more of one row."
            )
            data["warnings"] = warnings
            data["note"] = "; ".join(warnings)
            data["values_shortened"] = True
            if data.get("status") == "SUCCESS":
                data["status"] = "DEGRADED"
    return fit_page_to_budget(data, RECORDS)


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
    return shaped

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
UNREACHABLE_MARKER = "lie beyond the largest record_offset"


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
            f"client's result size; {unreachable} matching row(s) {UNREACHABLE_MARKER}; narrow "
            f"the request with {shape.narrowing}."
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


def fit_records(data: Any) -> Any:
    """Shorten long strings in returned rows, then fit the page to the budget."""
    if isinstance(data, dict) and isinstance(data.get("records"), list):
        data = {**data, "records": [shorten_strings(row) for row in data["records"]]}
    return fit_page_to_budget(data, RECORDS)


def fit_members(data: Any) -> Any:
    return fit_page_to_budget(data, MEMBERS)


def fit_files(data: Any) -> Any:
    return fit_page_to_budget(data, FILES)

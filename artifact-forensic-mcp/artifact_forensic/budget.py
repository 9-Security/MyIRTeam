"""Keep one MCP tool response small enough for the client to read in place.

Clients cap a tool result (Claude Code: 25,000 tokens by default). A larger result is
saved to a file outside the project, which the investigation guard correctly refuses
to read, so the rows are lost to the session. Rows are contiguous from the requested
offset, so trimming the tail of the returned list and pointing the next offset at the
first trimmed row keeps every row reachable by paging.
"""

from __future__ import annotations

import json
from typing import Any

# Serialized with ensure_ascii, so non-ASCII text is counted at its escaped length.
MAX_RESPONSE_LIST_CHARS = 48_000


def _size(row: Any) -> int:
    return len(json.dumps(row, ensure_ascii=True, default=str)) + 2


def fit_page_to_budget(
    data: Any,
    *,
    list_key: str,
    offset_key: str,
    next_key: str,
    returned_key: str,
    budget: int = MAX_RESPONSE_LIST_CHARS,
) -> Any:
    """Trim ``data[list_key]`` to ``budget`` characters; always keep the first row."""
    if not isinstance(data, dict) or not isinstance(data.get(list_key), list):
        return data
    rows = data[list_key]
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
    shaped[list_key] = rows[:kept]
    shaped[returned_key] = kept
    following = int(shaped.get(offset_key) or 0) + kept
    shaped[next_key] = following
    shaped["truncated"] = True
    shaped["response_size_limited"] = True
    warnings = [
        str(warning)
        for warning in shaped.get("warnings") or []
        if not str(warning).startswith("Returned records were truncated at max_records")
        and not str(warning).startswith("Archive inventory was truncated at max_members")
    ]
    offset_name = "member_offset" if offset_key == "member_offset" else "record_offset"
    warnings.append(
        f"Returned records were limited to about {budget} characters to fit the client's "
        f"result size; continue with {offset_name}={following}, or narrow the request with "
        "fields and contains_any."
    )
    shaped["warnings"] = warnings
    shaped["note"] = "; ".join(warnings)
    if shaped.get("status") == "SUCCESS":
        shaped["status"] = "DEGRADED"
    return shaped


def fit_records(data: Any) -> Any:
    return fit_page_to_budget(
        data,
        list_key="records",
        offset_key="record_offset",
        next_key="next_record_offset",
        returned_key="returned_record_count",
    )


def fit_members(data: Any) -> Any:
    return fit_page_to_budget(
        data,
        list_key="members",
        offset_key="member_offset",
        next_key="next_member_offset",
        returned_key="returned_member_count",
    )

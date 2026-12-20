"""Keep live responses small enough for an MCP client to read.

A client refuses or cuts a very large tool result, so the evidence never reaches
the AI. A response over the limit returns the first rows of its lists; the full
lists stay in memory and are read with ``read_live_snapshot``, without another
collection from the host.
"""

from __future__ import annotations

from collections import OrderedDict
import json
import re
import threading
from typing import Any
import uuid

from local_forensic.common import utc_now

MAX_RESPONSE_CHARS = 40_000
MAX_PAGE_ROWS = 500
PREVIEW_STRING_CHARS = 1_000
PAGE_STRING_CHARS = 15_000
# A longer value outside a list becomes a section of text parts.
TEXT_PART_CHARS = 4_000
MAX_SNAPSHOTS = 16
MAX_STORED_CHARS = 64 * 1024 * 1024
# A short list whose rows hold lists, such as the queries of the event bundle, is
# split into those lists.
MAX_SPLIT_ROWS = 32
SNAPSHOT_ID_RE = re.compile(r"lvs_[0-9a-f]{32}")


def text_size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str))


def _shortened(value: Any, limit: int) -> Any:
    if isinstance(value, str):
        return value if len(value) <= limit else f"{value[:limit]}...[{len(value) - limit} more characters]"
    if isinstance(value, dict):
        return {key: _shortened(item, limit) for key, item in value.items()}
    if isinstance(value, list):
        # Binary event values arrive as long lists of numbers.
        kept = value[: max(limit // 5, 1)]
        more = [] if len(kept) == len(value) else [f"...[{len(value) - len(kept)} more items]"]
        return [_shortened(item, limit) for item in kept] + more
    return value


def take_rows(rows: list[Any], budget: int, string_chars: int, max_rows: int = MAX_PAGE_ROWS) -> list[Any]:
    """The first rows that fit ``budget``, but at least one, so that paging always advances."""
    taken: list[Any] = []
    used = 0
    for row in rows[:max_rows]:
        shown = _shortened(row, string_chars)
        size = text_size(shown) + 1
        if not taken:
            for smaller in (6_000, 2_000, 500, 100):
                if size <= budget or smaller >= string_chars:
                    continue
                shown = _shortened(row, smaller)
                size = text_size(shown) + 1
        if taken and used + size > budget:
            break
        taken.append(shown)
        used += size
    return taken


def _holds_list(row: Any) -> bool:
    if not isinstance(row, dict):
        return False
    return any(
        (isinstance(value, list) and any(isinstance(item, dict) for item in value)) or _holds_list(value)
        for value in row.values()
    )


def _split(value: Any, name: str, sections: dict[str, list[Any]]) -> Any:
    """Copy ``value`` without its lists and long texts, and collect those by name."""
    if isinstance(value, str) and len(value) > TEXT_PART_CHARS:
        sections[name] = [value[i: i + TEXT_PART_CHARS] for i in range(0, len(value), TEXT_PART_CHARS)]
        return _shortened(value, PREVIEW_STRING_CHARS)
    if isinstance(value, dict):
        return {key: _split(item, f"{name}.{key}" if name else str(key), sections) for key, item in value.items()}
    if not isinstance(value, list) or not value:
        return value
    if len(value) <= MAX_SPLIT_ROWS and any(_holds_list(row) for row in value):
        return [_split(row, f"{name}[{index}]", sections) for index, row in enumerate(value)]
    sections[name] = value
    return []


def _fill(value: Any, name: str, shown: dict[str, list[Any]]) -> Any:
    if name in shown and isinstance(value, list):
        return shown[name]
    if isinstance(value, dict):
        return {key: _fill(item, f"{name}.{key}" if name else str(key), shown) for key, item in value.items()}
    if isinstance(value, list):
        return [_fill(row, f"{name}[{index}]", shown) for index, row in enumerate(value)]
    return value


class LiveSnapshotStore:
    """Bounded in-memory LRU of the full lists behind shortened responses."""

    def __init__(self, capacity: int = MAX_SNAPSHOTS, max_chars: int = MAX_STORED_CHARS) -> None:
        self.capacity = capacity
        self.max_chars = max_chars
        self._items: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def put(self, tool: str, collected_at: str, sections: dict[str, list[Any]], size: int) -> str | None:
        """Keep the rows; None when they alone are over the memory limit."""
        if size > self.max_chars:
            return None
        snapshot_id = f"lvs_{uuid.uuid4().hex}"
        with self._lock:
            self._items[snapshot_id] = {
                "tool": tool, "collected_at_utc": collected_at, "sections": sections, "size": size,
            }
            while len(self._items) > 1 and (
                len(self._items) > self.capacity
                or sum(item["size"] for item in self._items.values()) > self.max_chars
            ):
                self._items.popitem(last=False)
        return snapshot_id

    def get(self, snapshot_id: str) -> dict[str, Any] | None:
        with self._lock:
            snapshot = self._items.get(snapshot_id)
            if snapshot is not None:
                self._items.move_to_end(snapshot_id)
            return snapshot


def fit_response(
    store: LiveSnapshotStore, tool: str, data: Any, budget: int = MAX_RESPONSE_CHARS
) -> tuple[Any, str | None]:
    """Return data that fits ``budget`` and the id of the snapshot that holds all rows."""
    size = text_size(data)
    if size <= budget:
        return data, None
    if isinstance(data, str):
        if data.lstrip().casefold().startswith(("error:", "file not found:")):
            return _shortened(data, TEXT_PART_CHARS), None  # stays text, so that it is still an error
        # Only "\n": a file name can contain the other separators of str.splitlines().
        data = {"lines": [line.rstrip("\r") for line in data.split("\n")]}
    if not isinstance(data, dict):
        return data, None
    sections: dict[str, list[Any]] = {}
    rest = _split(data, "", sections)
    if not sections:
        return data, None
    room = max(budget - text_size(rest) - 200 * len(sections), budget // 4)
    shown: dict[str, list[Any]] = {}
    # Small lists first, so that what they do not use goes to the large ones.
    ordered = sorted(sections, key=lambda name: text_size(sections[name]))
    for index, name in enumerate(ordered):
        share = room // (len(ordered) - index)
        rows = sections[name]
        shown[name] = rows if text_size(rows) <= share else take_rows(rows, share, PREVIEW_STRING_CHARS, len(rows))
        room = max(room - text_size(shown[name]), 0)
    filled = _fill(rest, "", shown)
    paging: dict[str, Any]
    snapshot_id = store.put(tool, str(data.get("collected_at_utc") or utc_now()), sections, size)
    if snapshot_id is None:
        paging = {
            "live_snapshot_id": None,
            "truncated_sections": {name: len(rows) for name, rows in sections.items()},
            "note": "The result is too large to keep, so only its first part is available. Call the tool "
                    "again with a filter, a shorter time range, or a smaller limit. Rows that are not shown "
                    "are not evidence of absence.",
        }
        return {"paging": paging, "truncated": True, **filled}, None
    paging = {
        "live_snapshot_id": snapshot_id,
        "read_with": "local-forensic/read_live_snapshot",
        "incomplete_sections": [
            {"section": name, "total_rows": len(rows), "returned": len(shown[name]),
             "next_offset": _first_incomplete(rows, shown[name])}
            for name, rows in sections.items() if shown[name] != rows
        ],
        "note": "This response shows only part of the rows, and long values are shortened. next_offset is the "
                "first row that is shortened or missing. Rows that are not shown are not evidence of "
                "absence. Read the same snapshot; do not collect again.",
    }
    return {"paging": paging, **filled}, snapshot_id


def _first_incomplete(rows: list[Any], shown: list[Any]) -> int:
    return next((index for index, row in enumerate(shown) if row != rows[index]), len(shown))


def read_page(
    snapshot: dict[str, Any], snapshot_id: str, section: str, offset: int, limit: int, contains: str
) -> dict[str, Any]:
    rows = snapshot["sections"][section]
    wanted = contains.casefold()
    if wanted:
        rows = [row for row in rows if any(wanted in text.casefold() for text in _strings(row))]
    page = take_rows(rows[offset:], MAX_RESPONSE_CHARS, PAGE_STRING_CHARS, limit)
    next_offset = offset + len(page)
    return {
        "schema_version": "1.0",
        "collected_at_utc": snapshot["collected_at_utc"],
        "live_snapshot_id": snapshot_id,
        "source_tool": f"local-forensic/{snapshot['tool']}",
        "section": section,
        "filter": {"contains": contains},
        "total_rows": len(snapshot["sections"][section]),
        "total_matching": len(rows),
        "offset": offset,
        "returned": len(page),
        "next_offset": next_offset if next_offset < len(rows) else None,
        "rows": page,
    }


def _strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [text for item in value.values() for text in _strings(item)]
    if isinstance(value, list):
        return [text for item in value for text in _strings(item)]
    return [] if value is None else [str(value)]

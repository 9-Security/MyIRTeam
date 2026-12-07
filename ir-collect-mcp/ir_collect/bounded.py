"""Bound values copied from IR_Collect output or ingested reports.

Summaries from the engine and ingested JSON reports carry text that comes from
evidence (rule evidence, host names, notes), so every value copied into a tool
response is bounded in length, item count, and depth, and the whole response is
fitted to a size budget by shortening its longest lists.
"""

from __future__ import annotations

import json
from typing import Any

MAX_FIELD_CHARS = 1000
MAX_KEY_CHARS = 200
MAX_LIST_ITEMS = 600
MAX_DICT_KEYS = 100
MAX_DEPTH = 8
# Serialized size of one shaped response, kept well under a client's tool-output limit.
MAX_RESPONSE_CHARS = 60_000


def clip_text(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    text = str(value)
    if len(text) <= limit:
        return text
    suffix = f"...[TRUNCATED {len(text)} chars]"
    return text[: max(limit - len(suffix), 0)] + suffix


def clip_value(value: Any, depth: int = 0) -> Any:
    """Copy ``value`` with bounded strings, lists, dicts, and nesting."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return clip_text(value)
    if depth >= MAX_DEPTH:
        return "[DEPTH LIMIT]"
    if isinstance(value, (list, tuple)):
        return [clip_value(item, depth + 1) for item in value[:MAX_LIST_ITEMS]]
    if isinstance(value, dict):
        clipped: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= MAX_DICT_KEYS:
                clipped["_omitted_key_count"] = len(value) - MAX_DICT_KEYS
                break
            clipped[clip_text(key, MAX_KEY_CHARS)] = clip_value(item, depth + 1)
        return clipped
    return clip_text(value)


def _size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, default=str))


def fit_to_budget(result: dict[str, Any], list_paths: list[tuple[str, ...]]) -> dict[str, Any]:
    """Halve the longest named lists until ``result`` fits MAX_RESPONSE_CHARS.

    Each shortened list is reported in ``response_budget`` with the number of
    items left out, so the caller knows the response is partial.
    """
    omitted: dict[str, int] = {}
    while _size(result) > MAX_RESPONSE_CHARS:
        candidates = []
        for path in list_paths:
            parent: Any = result
            for key in path[:-1]:
                parent = parent.get(key) if isinstance(parent, dict) else None
            items = parent.get(path[-1]) if isinstance(parent, dict) else None
            if isinstance(items, list) and items:
                candidates.append((_size(items), path, parent, items))
        if not candidates:
            break
        _, path, parent, items = max(candidates, key=lambda candidate: candidate[0])
        keep = len(items) // 2
        name = ".".join(path)
        omitted[name] = omitted.get(name, 0) + len(items) - keep
        parent[path[-1]] = items[:keep]
    if omitted:
        result["response_budget"] = {
            "max_response_chars": MAX_RESPONSE_CHARS,
            "omitted_items": omitted,
            "note": "Lists were shortened to fit the response budget; counts above are items left out.",
        }
    return result

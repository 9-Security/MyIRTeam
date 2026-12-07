"""Bound every ir-collect response to one size budget.

Summaries from the engine and ingested JSON reports carry text that comes from
evidence (rule evidence, host names, notes), and an ingested report is entirely
attacker-controlled. ``bound_response`` copies a response under a single
character budget shared by the whole value: small scalar fields first, then
nested values in order, with the bulky lists last. Long strings are shortened,
and once the budget is spent later list items and keys are left out. Every cut
is counted in ``response_budget`` so the caller knows the response is partial.
"""

from __future__ import annotations

import hashlib
from typing import Any

MAX_RESPONSE_CHARS = 60_000
# Kept free for the response_budget report itself.
RESERVED_CHARS = 2_000
MAX_FIELD_CHARS = 4_000
MAX_KEY_CHARS = 200
MAX_DEPTH = 8
OMITTED = "[OMITTED: response budget]"
# The results a tool exists to return: copied first, after the scalars, and
# they may use whatever budget is left.
PRIMARY_KEYS = (
    "guided_hunt",
    "shared_entities",
    "temporal_correlations",
    "nodes",
    "edges",
    "hosts",
)
# Every other nested value is supporting context and gets at most this share,
# so an oversized field cannot crowd out the primary results.
SECONDARY_SHARE = 6_000
# Copied right after the scalars: where the response came from.
LEADING_KEYS = ("provenance",)
# Kept back from the primary results for each secondary value, up to a total.
SECONDARY_RESERVE = 1_500
MAX_SECONDARY_RESERVE = 15_000


class _Budget:
    def __init__(self, chars: int) -> None:
        self.remaining = chars
        self.clipped_strings = 0
        self.omitted_items: dict[str, int] = {}
        self.depth_cuts = 0

    def spend(self, chars: int) -> None:
        self.remaining -= chars

    def omit(self, path: str, count: int) -> None:
        if count > 0:
            self.omitted_items[path] = self.omitted_items.get(path, 0) + count

    def copy_within(self, value: Any, path: str, cap: int) -> Any:
        """Copy ``value`` spending at most ``cap`` of this budget."""
        child = _Budget(min(cap, self.remaining))
        copied = _copy(value, child, path, 1)
        self.remaining -= min(cap, self.remaining) - child.remaining
        self.clipped_strings += child.clipped_strings
        self.depth_cuts += child.depth_cuts
        for key, count in child.omitted_items.items():
            self.omit(key, count)
        return copied


def clip_text(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    text = str(value)
    if len(text) <= limit:
        return text
    suffix = f"...[TRUNCATED {len(text)} chars]"
    return text[: max(limit - len(suffix), 0)] + suffix


def _clip_key(key: Any) -> str:
    text = str(key)
    if len(text) <= MAX_KEY_CHARS:
        return text
    # A digest keeps two long keys with the same prefix from merging.
    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:12]
    return text[: MAX_KEY_CHARS - 14] + "~" + digest


def _copy(value: Any, budget: _Budget, path: str, depth: int) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        budget.spend(8)
        return value
    if isinstance(value, str):
        limit = min(MAX_FIELD_CHARS, max(budget.remaining, 0))
        if limit < 32:
            budget.clipped_strings += 1
            budget.spend(len(OMITTED))
            return OMITTED
        text = clip_text(value, limit)
        if len(text) < len(value):
            budget.clipped_strings += 1
        budget.spend(len(text) + 2)
        return text
    if depth >= MAX_DEPTH:
        budget.depth_cuts += 1
        budget.spend(16)
        return "[DEPTH LIMIT]"
    if isinstance(value, (list, tuple)):
        items: list[Any] = []
        for index, item in enumerate(value):
            if budget.remaining <= 0:
                budget.omit(path, len(value) - index)
                break
            items.append(_copy(item, budget, f"{path}[]", depth + 1))
            budget.spend(2)
        return items
    if isinstance(value, dict):
        copied: dict[str, Any] = {}
        entries = list(value.items())
        for index, (key, item) in enumerate(entries):
            if budget.remaining <= 0:
                budget.omit(f"{path}{{}}", len(entries) - index)
                break
            name = _clip_key(key)
            budget.spend(len(name) + 4)
            copied[name] = _copy(item, budget, f"{path}.{name}" if path else name, depth + 1)
        return copied
    return _copy(str(value), budget, path, depth)


def bound_response(result: Any) -> Any:
    """Copy ``result`` within MAX_RESPONSE_CHARS and report what was cut."""
    budget = _Budget(MAX_RESPONSE_CHARS - RESERVED_CHARS)
    if not isinstance(result, dict):
        return _copy(result, budget, "", 0)
    scalars = [key for key, value in result.items() if not isinstance(value, (dict, list, tuple))]
    leading = [key for key in LEADING_KEYS if key in result and key not in scalars]
    primary = [key for key in PRIMARY_KEYS if key in result and key not in scalars]
    secondary = [key for key in result if key not in scalars and key not in primary and key not in leading]
    reserve = min(len(secondary) * SECONDARY_RESERVE, MAX_SECONDARY_RESERVE)
    bounded: dict[str, Any] = {}
    for key in [*scalars, *leading, *primary, *secondary]:
        if budget.remaining <= 0:
            budget.omit("{}", 1)
            continue
        name = _clip_key(key)
        budget.spend(len(name) + 4)
        if key in scalars:
            bounded[name] = _copy(result[key], budget, name, 1)
        elif key in primary:
            bounded[name] = budget.copy_within(result[key], name, max(budget.remaining - reserve, 0))
        else:
            bounded[name] = budget.copy_within(result[key], name, SECONDARY_SHARE)
    ordered = {_clip_key(key): bounded[_clip_key(key)] for key in result if _clip_key(key) in bounded}
    if budget.omitted_items or budget.clipped_strings or budget.depth_cuts:
        if "truncated" in ordered and budget.omitted_items:
            ordered["truncated"] = True
        ordered["response_budget"] = {
            "max_response_chars": MAX_RESPONSE_CHARS,
            "omitted_items": dict(list(budget.omitted_items.items())[:20]),
            "clipped_strings": budget.clipped_strings,
            "depth_cuts": budget.depth_cuts,
            "note": (
                "This response was cut to fit its size budget: omitted_items counts list items "
                "or keys left out per path, clipped_strings counts shortened values. Narrow the "
                "request or read the source with artifact-forensic for the rest."
            ),
        }
    return ordered

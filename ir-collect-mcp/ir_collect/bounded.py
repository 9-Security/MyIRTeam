"""Bound every ir-collect response to one size budget.

Summaries from the engine and ingested JSON reports carry text that comes from
evidence (rule evidence, host names, notes), and an ingested report is entirely
attacker-controlled. ``bound_response`` copies a response under a single budget
of serialized JSON characters (escaping included): scalar fields and provenance
first, then the primary results, then each other nested value within a fixed
share. Long strings are shortened, and once a budget is spent later list items
and keys are left out. Every cut is counted in ``response_budget`` so the
caller knows the response is partial, and a final check on the serialized
response drops whole fields if the estimate was ever short.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

# The whole Evidence Envelope, data included.
MAX_RESPONSE_CHARS = 60_000
# Kept free for the response_budget report itself.
RESERVED_CHARS = 4_000
# Kept free for the envelope around data: its provenance (a second copy of the
# bounded provenance and report claims), status, errors and limitations.
ENVELOPE_RESERVE_CHARS = 12_000
DATA_BUDGET_CHARS = MAX_RESPONSE_CHARS - RESERVED_CHARS - ENVELOPE_RESERVE_CHARS
# The smallest data budget a caller shrinks to when the envelope itself is large.
MIN_DATA_BUDGET_CHARS = 4_000
MAX_FIELD_CHARS = 4_000
MAX_KEY_CHARS = 200
MAX_DEPTH = 8
MAX_REPORTED_PATHS = 20
MAX_PATH_CHARS = 80
# Below this a value is left out rather than shortened to a stub.
MIN_VALUE_CHARS = 64
OMITTED = "[OMITTED: response budget]"
# Copied right after the scalars: where the response came from.
LEADING_KEYS = ("provenance",)
# The results a tool exists to return. They may use the budget left after the
# reserve kept for the supporting values below.
PRIMARY_KEYS = ("guided_hunt", "shared_entities", "temporal_correlations", "nodes", "edges", "hosts")
# Supporting values the server writes itself, copied before other supporting values.
SERVER_KEYS = (
    "coverage_reporting",
    "uac",
    "windows_host",
    "shape_warnings",
    "shaping_limits",
    "load_warnings",
    "parser_notes",
    "input_layout",
    "archive_extraction",
    "copy_summary",
)
# Each supporting value gets at most this share, and the primary results leave
# this much per supporting value, so no single field crowds out the rest.
SECONDARY_SHARE = 6_000
SECONDARY_RESERVE = 1_500
MAX_SECONDARY_RESERVE = 20_000


def _json_len(value: Any) -> int:
    return len(json.dumps(value))


class _Budget:
    def __init__(self, chars: int) -> None:
        self.remaining = chars
        self.clipped_strings = 0
        self.renamed_keys = 0
        self.depth_cuts = 0
        self.omitted_items: dict[str, int] = {}

    def spend(self, chars: int) -> None:
        self.remaining -= chars

    def omit(self, path: str, count: int) -> None:
        if count > 0:
            self.omitted_items[path] = self.omitted_items.get(path, 0) + count

    def absorb(self, child: _Budget, spent: int) -> None:
        self.remaining -= spent
        self.clipped_strings += child.clipped_strings
        self.renamed_keys += child.renamed_keys
        self.depth_cuts += child.depth_cuts
        for path, count in child.omitted_items.items():
            self.omit(path, count)

    def copy_within(self, value: Any, path: str, cap: int) -> tuple[bool, Any]:
        """Copy ``value`` spending at most about ``cap``; (False, None) if it does not fit."""
        cap = min(cap, self.remaining)
        if cap < MIN_VALUE_CHARS:
            self.omit(path, 1)
            return False, None
        child = _Budget(cap)
        copied = _copy(value, child, path, 1)
        self.absorb(child, cap - child.remaining)
        return True, copied

    @property
    def cut(self) -> bool:
        return bool(self.omitted_items or self.clipped_strings or self.depth_cuts or self.renamed_keys)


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
    # A digest keeps two long keys with the same prefix apart.
    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:12]
    return text[: MAX_KEY_CHARS - 14] + "~" + digest


def _unique_key(key: Any, taken: dict[str, Any], budget: _Budget) -> str:
    """A clipped key that does not collide with one already emitted."""
    name = _clip_key(key)
    if name != str(key):
        budget.renamed_keys += 1
    if name not in taken:
        return name
    budget.renamed_keys += 1
    index = 1
    while f"{name[: MAX_KEY_CHARS - 12]}~dup{index}" in taken:
        index += 1
    return f"{name[: MAX_KEY_CHARS - 12]}~dup{index}"


def _fit_escaped(value: str, limit: int) -> str:
    """The longest shortened ``value`` whose serialized form fits ``limit``.

    Escaping (control characters, non-ASCII) grows text up to six times and
    can be concentrated anywhere, so search the prefix length directly.
    """
    suffix = f"...[TRUNCATED {len(value)} chars]"
    low, high = 0, min(len(value), limit)
    while low < high:
        middle = (low + high + 1) // 2
        if _json_len(value[:middle] + suffix) <= limit:
            low = middle
        else:
            high = middle - 1
    return value[:low] + suffix


def _copy_text(value: str, budget: _Budget) -> str:
    limit = min(MAX_FIELD_CHARS, budget.remaining)
    if limit < 32:
        budget.clipped_strings += 1
        budget.spend(_json_len(OMITTED))
        return OMITTED
    text = clip_text(value, limit)
    encoded = _json_len(text)
    if encoded > limit:
        text = _fit_escaped(value, limit)
        encoded = _json_len(text)
    if text != value:
        budget.clipped_strings += 1
    budget.spend(encoded)
    return text


def _copy(value: Any, budget: _Budget, path: str, depth: int) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        try:
            size = _json_len(value)
        except ValueError:  # an integer too long to print
            size = MAX_FIELD_CHARS + 1
        if size > min(MAX_FIELD_CHARS, budget.remaining):
            budget.clipped_strings += 1
            budget.spend(_json_len(OMITTED))
            return OMITTED
        budget.spend(size)
        return value
    if isinstance(value, str):
        return _copy_text(value, budget)
    if depth >= MAX_DEPTH:
        budget.depth_cuts += 1
        budget.spend(_json_len("[DEPTH LIMIT]"))
        return "[DEPTH LIMIT]"
    if isinstance(value, (list, tuple)):
        items: list[Any] = []
        budget.spend(2)
        for index, item in enumerate(value):
            if budget.remaining <= 0:
                budget.omit(path, len(value) - index)
                break
            items.append(_copy(item, budget, f"{path}[]", depth + 1))
            budget.spend(2)
        return items
    if isinstance(value, dict):
        copied: dict[str, Any] = {}
        budget.spend(2)
        entries = list(value.items())
        for index, (key, item) in enumerate(entries):
            if budget.remaining <= 0:
                budget.omit(f"{path}{{}}", len(entries) - index)
                break
            name = _unique_key(key, copied, budget)
            budget.spend(_json_len(name) + 4)
            copied[name] = _copy(item, budget, f"{path}.{name}" if path else name, depth + 1)
        return copied
    return _copy(str(value), budget, path, depth)


def _budget_report(budget: _Budget) -> dict[str, Any]:
    paths = list(budget.omitted_items.items())
    shown = {clip_text(path, MAX_PATH_CHARS): count for path, count in paths[:MAX_REPORTED_PATHS]}
    other = sum(count for _, count in paths[MAX_REPORTED_PATHS:])
    return {
        "max_response_chars": MAX_RESPONSE_CHARS,
        "omitted_items": shown,
        "omitted_items_other_paths": other,
        "clipped_strings": budget.clipped_strings,
        "renamed_keys": budget.renamed_keys,
        "depth_cuts": budget.depth_cuts,
        "note": (
            "This response was cut to fit its size budget: omitted_items counts list items, "
            "keys or fields left out per path, clipped_strings counts shortened values, and "
            "renamed_keys counts keys shortened or renamed to stay distinct. Narrow the request "
            "or read the source with artifact-forensic for the rest."
        ),
    }


def _order(result: dict[str, Any]) -> list[list[Any]]:
    scalars = [key for key, value in result.items() if not isinstance(value, (dict, list, tuple))]
    rest = [key for key in result if key not in scalars]
    leading = [key for key in LEADING_KEYS if key in rest]
    primary = [key for key in PRIMARY_KEYS if key in rest]
    server = [key for key in SERVER_KEYS if key in rest]
    other = [key for key in rest if key not in leading and key not in primary and key not in server]
    return [scalars, leading, primary, [*server, *other]]


def _field_cap(group: str, budget: _Budget, secondary_left: int, secondary_total: int) -> int:
    if group == "primary":
        return budget.remaining - min(secondary_total * SECONDARY_RESERVE, MAX_SECONDARY_RESERVE)
    if group == "secondary":
        return min(SECONDARY_SHARE, budget.remaining - secondary_left * SECONDARY_RESERVE)
    return SECONDARY_SHARE


def bound_response(result: Any, data_budget: int = DATA_BUDGET_CHARS) -> Any:
    """Copy ``result`` within ``data_budget`` serialized characters and report what was cut."""
    budget = _Budget(data_budget)
    if not isinstance(result, dict):
        return _copy(result, budget, "", 0)
    scalars, leading, primary, secondary = _order(result)
    names: dict[Any, str] = {}
    bounded: dict[str, Any] = {}
    for group, keys in (("scalar", scalars), ("leading", leading), ("primary", primary), ("secondary", secondary)):
        for position, key in enumerate(keys):
            name = _unique_key(key, bounded, budget)
            budget.spend(_json_len(name) + 4)
            if group == "scalar":
                if budget.remaining <= 0:
                    budget.omit(name, 1)
                    continue
                bounded[name] = _copy(result[key], budget, name, 1)
                names[key] = name
                continue
            cap = _field_cap(group, budget, len(keys) - position - 1, len(secondary))
            fits, copied = budget.copy_within(result[key], name, cap)
            if fits:
                bounded[name] = copied
                names[key] = name
    ordered = {names[key]: bounded[names[key]] for key in result if key in names}
    _enforce_total(ordered, budget, [names[key] for key in [*secondary, *primary] if key in names], data_budget)
    if budget.cut:
        if "truncated" in ordered:
            ordered["truncated"] = True
        ordered["response_budget"] = _budget_report(budget)
    return ordered


def _enforce_total(ordered: dict[str, Any], budget: _Budget, droppable: list[str], limit: int) -> None:
    """Drop whole fields, largest first, if the serialized response is still too big."""
    while _json_len(ordered) > limit and droppable:
        largest = max(droppable, key=lambda key: _json_len(ordered[key]))
        droppable.remove(largest)
        del ordered[largest]
        budget.omit(largest, 1)

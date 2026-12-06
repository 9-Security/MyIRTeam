"""Filter, project, and page the rows a parser produced, before they are returned.

Tools return at most ``max_records`` rows; large artifacts ($MFT, Registry hives, Security
logs) hold far more. ``RowSelection`` lets the caller keep only rows that contain one of a
few strings, keep only named fields, and continue from an offset, so every row stays
reachable without raising the per-call cap.

Terms match one value at a time, never field names and never the JSON or CSV syntax
around a value, so a Windows path such as ``C:\\Windows\\Temp`` matches as written.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterator

MAX_RECORD_OFFSET = 10_000_000
MAX_CONTAINS_TERMS = 10
MAX_CONTAINS_TERM_LENGTH = 200
MAX_SELECTED_FIELDS = 50
MAX_FIELD_NAME_LENGTH = 200
MAX_JSON_DEPTH = 32


@dataclass(frozen=True)
class RowSelection:
    """A validated row filter, field projection, and page offset."""

    offset: int = 0
    terms: tuple[str, ...] = ()
    fields: tuple[str, ...] = ()
    max_offset: int = MAX_RECORD_OFFSET

    def matches_text(self, text: str) -> bool:
        if not self.terms:
            return True
        folded = text.casefold()
        return any(term in folded for term in self.terms)

    def matches_values(self, values: Any) -> bool:
        """Match a CSV row's values: any term in any single value."""
        if not self.terms:
            return True
        return any(self.matches_text(str(value)) for value in values if value is not None)

    def matches_json(self, row: dict[str, Any]) -> bool:
        """Match a JSON object: any term in any scalar value at any depth, keys excluded."""
        if not self.terms:
            return True
        return self.matches_values(_json_leaves(row))

    def project(self, row: dict[str, Any]) -> dict[str, Any]:
        if not self.fields:
            return row
        wanted = {field.casefold() for field in self.fields}
        return {key: value for key, value in row.items() if str(key).casefold() in wanted}

    def unknown_fields(self, seen: set[str]) -> list[str] | None:
        """Requested fields that no row offered (``seen`` holds casefolded names)."""
        missing = [field for field in self.fields if field.casefold() not in seen]
        return missing or None

    def describe(self) -> dict[str, Any]:
        return {
            "record_offset": self.offset,
            "contains_any": list(self.terms) or None,
            "fields": list(self.fields) or None,
        }


def _json_leaves(value: Any) -> Iterator[Any]:
    """Yield scalar values of a parsed JSON value without recursion."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict):
            if depth < MAX_JSON_DEPTH:
                stack.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            if depth < MAX_JSON_DEPTH:
                stack.extend((child, depth + 1) for child in item)
        elif item is not None:
            yield item


def validate_row_selection(
    record_offset: Any = 0,
    contains_any: Any = None,
    fields: Any = None,
    *,
    offset_name: str = "record_offset",
    terms_name: str = "contains_any",
    max_offset: int = MAX_RECORD_OFFSET,
) -> RowSelection:
    """Validate caller input; raise ValueError naming the caller's argument."""
    if isinstance(record_offset, bool) or not isinstance(record_offset, int):
        raise ValueError(f"{offset_name} must be an integer.")
    if not 0 <= record_offset <= max_offset:
        raise ValueError(f"{offset_name} must be between 0 and {max_offset}.")
    terms = _string_list(
        contains_any,
        name=terms_name,
        max_items=MAX_CONTAINS_TERMS,
        max_length=MAX_CONTAINS_TERM_LENGTH,
    )
    names = _string_list(
        fields,
        name="fields",
        max_items=MAX_SELECTED_FIELDS,
        max_length=MAX_FIELD_NAME_LENGTH,
    )
    return RowSelection(
        offset=record_offset,
        terms=tuple(dict.fromkeys(term.casefold() for term in terms)),
        fields=tuple(dict.fromkeys(names)),
        max_offset=max_offset,
    )


def _string_list(value: Any, *, name: str, max_items: int, max_length: int) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str) or not isinstance(value, (list, tuple)):
        raise ValueError(f"{name} must be a list of strings.")
    if len(value) > max_items:
        raise ValueError(f"{name} accepts at most {max_items} entries.")
    items: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{name} entries must be non-empty strings.")
        if len(item) > max_length or "\x00" in item:
            raise ValueError(f"{name} entries must be at most {max_length} characters without NUL.")
        items.append(item.strip())
    return items


def next_offset(matched: int, offset: int, returned: int, max_offset: int) -> int | None:
    """The offset of the next page, or None when nothing is left or it cannot be requested."""
    consumed = offset + returned
    if matched <= consumed or consumed > max_offset:
        return None
    return consumed


def page_summary(matched: int, selection: RowSelection, returned: int) -> dict[str, Any]:
    """Counts a caller needs to request the next page."""
    following = next_offset(matched, selection.offset, returned, selection.max_offset)
    return {
        "matched_record_count": matched,
        "record_offset": selection.offset,
        "next_record_offset": following,
        "unreachable_record_count": (
            max(0, matched - selection.offset - returned) if following is None else 0
        ),
        "selection": selection.describe(),
    }

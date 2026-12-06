"""Filter, project, and page the rows a parser produced, before they are returned.

Tools return at most ``max_records`` rows; large artifacts ($MFT, Registry hives, Security
logs) hold far more. ``RowSelection`` lets the caller keep only rows that contain one of a
few strings, keep only named fields, and continue from an offset, so every row stays
reachable without raising the per-call cap.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

MAX_RECORD_OFFSET = 10_000_000
MAX_CONTAINS_TERMS = 10
MAX_CONTAINS_TERM_LENGTH = 200
MAX_SELECTED_FIELDS = 50
MAX_FIELD_NAME_LENGTH = 200


@dataclass(frozen=True)
class RowSelection:
    """A validated row filter, field projection, and page offset."""

    offset: int = 0
    terms: tuple[str, ...] = ()
    fields: tuple[str, ...] = ()

    @property
    def filtered(self) -> bool:
        return bool(self.terms)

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
        if not self.terms:
            return True
        return self.matches_text(json.dumps(row, ensure_ascii=False, default=str))

    def project(self, row: dict[str, Any]) -> dict[str, Any]:
        if not self.fields:
            return row
        wanted = {field.casefold() for field in self.fields}
        return {key: value for key, value in row.items() if str(key).casefold() in wanted}

    def describe(self) -> dict[str, Any]:
        return {
            "record_offset": self.offset,
            "contains_any": list(self.terms) or None,
            "fields": list(self.fields) or None,
        }


def validate_row_selection(
    record_offset: int = 0,
    contains_any: list[str] | None = None,
    fields: list[str] | None = None,
) -> RowSelection:
    """Validate caller input; raise ValueError with a usable message."""
    try:
        offset = int(record_offset)
    except (TypeError, ValueError) as exc:
        raise ValueError("record_offset must be an integer.") from exc
    if not 0 <= offset <= MAX_RECORD_OFFSET:
        raise ValueError(f"record_offset must be between 0 and {MAX_RECORD_OFFSET}.")
    terms = _string_list(
        contains_any,
        name="contains_any",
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
        offset=offset,
        terms=tuple(dict.fromkeys(term.casefold() for term in terms)),
        fields=tuple(dict.fromkeys(names)),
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


def page_summary(matched: int, selection: RowSelection, returned: int) -> dict[str, Any]:
    """Counts a caller needs to request the next page."""
    consumed = selection.offset + returned
    more = matched > consumed
    return {
        "matched_record_count": matched,
        "record_offset": selection.offset,
        "next_record_offset": consumed if more else None,
        "selection": selection.describe(),
    }

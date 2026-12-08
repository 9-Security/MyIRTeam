"""Autorunsc XML output (``autorunsc -x``): parsing into Autoruns snapshot rows.

The tab-delimited output cannot represent a value that holds a tab or a line
break: such a value shifts fields or forges rows (see ``autoruns``). The XML
output escapes every value, so the summary view collects with ``-x`` instead.

- One run per selector letter. Autorunsc XML has no Category field, so the
  category comes from the letter; selector ``s`` covers services and drivers,
  which the caller tells apart (``category_for``).
- Values are kept exactly as Autorunsc wrote them. A missing element is an
  empty value, as in the tab-delimited output.
- A DOCTYPE or entity declaration is refused before parsing. If the output
  holds characters that XML 1.0 forbids, they are replaced with U+FFFD and the
  rows that held them are flagged ``invalid_xml_characters``.
- An element other than the known fields is kept with its row, flagged
  ``unexpected_fields``, and checked by the other flags too.
- A selector whose output cannot be parsed is reported in ``failed_selectors``;
  the other selectors still produce rows.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
import re
from typing import Any
import xml.etree.ElementTree as ET

from myirteam_common import autoruns

# Element -> (column name, row key). The order is the column order.
XML_FIELDS = {
    "location": ("Entry Location", "entry_location"),
    "itemname": ("Entry", "entry"),
    "enabled": ("Enabled", "enabled"),
    "profile": ("Profile", "profile"),
    "description": ("Description", "description"),
    "company": ("Company", "company"),
    "imagepath": ("Image Path", "image_path"),
    "version": ("Version", "version"),
    "launchstring": ("Launch String", "launch_string"),
    "time": ("Time", "time"),
}
XML_COLUMNS = ["Category", *(column for column, _ in XML_FIELDS.values())]
# Selector letter -> the Category name Autorunsc uses in its tab-delimited output.
SELECTOR_CATEGORIES = {
    "b": "Boot Execute",
    "c": "Codecs",
    "d": "AppInit",
    "e": "Explorer",
    "g": "Sidebar Gadgets",
    "h": "Hijacks",
    "i": "Internet Explorer",
    "k": "Known DLLs",
    "l": "Logon",
    "m": "WMI",
    "n": "Network Providers",
    "o": "Office Addins",
    "p": "Print Monitors",
    "r": "LSA Providers",
    "s": "Services and Drivers",
    "t": "Tasks",
    "w": "Winlogon",
}
SELECTOR_ORDER = "".join(SELECTOR_CATEGORIES)
MAX_UNEXPECTED_FIELDS_KEPT = 20
MAX_ERROR_CHARS = 300

_XML_DECLARATION_RE = re.compile(r"^\s*<\?xml[^>]*\?>")
_INVALID_XML_CHAR_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")
# Character references to code points XML 1.0 forbids (0-8, 11, 12, 14-31).
_INVALID_XML_REF_RE = re.compile(
    r"&#(?:[xX]0*(?:[0-8bBcCeEfF]|1[0-9a-fA-F])|0*(?:[0-8]|1[124-9]|2[0-9]|3[01]));"
)


def selector_letters(selector: str) -> str:
    """The letters to run, one Autorunsc run each, in a fixed order."""
    if selector == "*":
        return SELECTOR_ORDER
    return "".join(letter for letter in SELECTOR_ORDER if letter in selector)


def _decode(raw: bytes) -> tuple[str, bool]:
    encoding = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    try:
        return raw.decode(encoding), False
    except UnicodeDecodeError:
        return raw.decode(encoding, errors="replace"), True


def parse_root(raw: bytes) -> tuple[ET.Element, bool]:
    """The <autoruns> element, and whether invalid characters were replaced."""
    text, replaced = _decode(raw)
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError("Autoruns XML must not declare a DOCTYPE or entities.")
    text = _XML_DECLARATION_RE.sub("", text, count=1)
    try:
        return ET.fromstring(text), replaced
    except ET.ParseError:
        cleaned = _INVALID_XML_REF_RE.sub("�", _INVALID_XML_CHAR_RE.sub("�", text))
        if cleaned == text:
            raise
        return ET.fromstring(cleaned), True


def _item_row(
    item: ET.Element,
    selector: str,
    item_index: int,
    row_index: int,
    replaced: bool,
    category_for: Callable[[str, dict[str, Any]], str],
) -> dict[str, Any]:
    values: dict[str, Any] = {}
    unexpected: list[str] = []
    unexpected_count = 0
    for child in item:
        text = "".join(child.itertext())
        field = XML_FIELDS.get(child.tag)
        if field is None or field[0] in values or len(child):
            unexpected_count += 1
            if len(unexpected) < MAX_UNEXPECTED_FIELDS_KEPT:
                unexpected.append(f"{child.tag}={text}"[: autoruns.MAX_EXTRA_FIELD_CHARS])
            continue
        values[field[0]] = text
    for column, _ in XML_FIELDS.values():
        values.setdefault(column, "")
    row: dict[str, Any] = {
        "row_index": row_index,
        "selector": selector,
        "item_index": item_index,
        "values": values,
        "signer": None,
        **{key: values[column] for column, key in XML_FIELDS.values()},
    }
    row["category"] = category_for(selector, row)
    values["Category"] = row["category"]
    if unexpected_count:
        values["_extra_fields"] = unexpected
        row["unexpected_fields"] = unexpected_count
        row["_scan_text"] = "\n".join(unexpected)[: autoruns.MAX_SCAN_CHARS]
    if replaced and any("�" in str(value) for value in values.values()):
        row["invalid_xml_characters"] = True
    row["flags"] = autoruns.row_flags(row)
    return row


def parse_autoruns_xml(
    outputs: Iterable[tuple[str, bytes]],
    category_for: Callable[[str, dict[str, Any]], str],
) -> dict[str, Any]:
    """Parse per-selector ``autorunsc -x`` outputs into one snapshot's rows."""
    rows: list[dict[str, Any]] = []
    parse_errors: list[str] = []
    failed: list[str] = []
    truncated = False
    for selector, raw in outputs:
        try:
            root, replaced = parse_root(raw)
        except (ET.ParseError, ValueError) as exc:
            failed.append(selector)
            parse_errors.append(f"selector {selector}: XML could not be parsed ({str(exc)[:MAX_ERROR_CHARS]})")
            continue
        if root.tag != "autoruns":
            failed.append(selector)
            parse_errors.append(f"selector {selector}: the root element is not <autoruns>")
            continue
        if replaced:
            parse_errors.append(
                f"selector {selector}: characters not valid in XML were replaced with U+FFFD; "
                "rows that held them are flagged invalid_xml_characters."
            )
        other_elements = 0
        for item_index, item in enumerate(root):
            if item.tag != "item":
                other_elements += 1
                continue
            if len(rows) >= autoruns.MAX_SNAPSHOT_ROWS:
                truncated = True
                parse_errors.append(
                    f"Row limit {autoruns.MAX_SNAPSHOT_ROWS} reached; later rows were not parsed."
                )
                break
            rows.append(_item_row(item, selector, item_index, len(rows), replaced, category_for))
        if other_elements:
            parse_errors.append(f"selector {selector}: {other_elements} element(s) other than <item> were ignored")
        if truncated:
            break
    return {
        "columns": list(XML_COLUMNS),
        "rows": rows,
        "format": "xml",
        "quoted_fields": False,
        "parse_errors": parse_errors,
        "truncated": truncated,
        "failed_selectors": failed,
    }

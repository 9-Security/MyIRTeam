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

from collections.abc import Callable, Iterable, Iterator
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
# Elements autorunsc writes only with some options or entry types (signatures,
# hashes, VirusTotal, WMI). They are kept as columns, not flagged as unexpected.
OPTIONAL_FIELDS = {
    "signer": ("Signer", "signer"),
    "md5hash": ("MD5", "md5"),
    "sha1hash": ("SHA-1", "sha1"),
    "pesha1hash": ("PESHA-1", "pesha1"),
    "sha256hash": ("SHA-256", "sha256"),
    "pesha256hash": ("PESHA-256", "pesha256"),
    "impHash": ("IMP", "imphash"),
    "vt-detection": ("VT Detection", "vt_detection"),
    "vt-permalink": ("VT Permalink", "vt_permalink"),
    "wmi-query": ("WMI Query", "wmi_query"),
    "script-language": ("Script Language", "script_language"),
}
# Optional elements whose text can carry a launch command: the flags check it.
SCANNED_OPTIONAL_TAGS = ("wmi-query", "script-language")
ALL_FIELDS = {**XML_FIELDS, **OPTIONAL_FIELDS}
XML_COLUMNS = ["Category", *(column for column, _ in ALL_FIELDS.values())]
# Selector letter -> the Category name Autorunsc uses in its tab-delimited output.
SELECTOR_CATEGORIES = {
    "b": "Boot Execute",
    "c": "Codecs",
    "d": "AppInit DLLs",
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
# Logon, services, tasks, WMI and Winlogon first: a time or row budget spent by
# an earlier selector must not leave out the most used persistence classes.
SELECTOR_ORDER = "lstmwbcdeghiknopr"
MAX_UNEXPECTED_FIELDS_KEPT = 20
MAX_ERROR_CHARS = 300
# A stored value is shortened past this length, after the flags were checked
# against the whole value. Windows command lines are at most 32,767 characters.
MAX_VALUE_CHARS = 32768
FEED_CHARS = 1 << 20

_XML_DECLARATION_RE = re.compile(r"^\s*<\?xml[^>]*\?>")
# Characters XML 1.0 forbids, raw or as character references (0-8, 11, 12,
# 14-31, surrogates, U+FFFE and U+FFFF).
_INVALID_XML_CHAR_RE = re.compile("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\ufffe\\uffff]")
_CHAR_REF = r"&#(?:[xX]([0-9a-fA-F]{1,8})|([0-9]{1,10}));"
_CHAR_REF_RE = re.compile(_CHAR_REF)


def _ref_value(hex_digits: str | None, decimal_digits: str | None) -> int:
    return int(hex_digits, 16) if hex_digits else int(decimal_digits or "0")


def _is_xml_char(code: int) -> bool:
    return (
        code in (0x9, 0xA, 0xD)
        or 0x20 <= code <= 0xD7FF
        or 0xE000 <= code <= 0xFFFD
        or 0x10000 <= code <= 0x10FFFF
    )


def _ref_text(code: int) -> str:
    """A reference to ``code`` if XML allows that character, else U+FFFD."""
    return f"&#{code};" if _is_xml_char(code) else "\ufffd"


def _clean_refs(text: str) -> str:
    """Join surrogate pairs written as two adjacent references; replace other invalid references."""
    parts: list[str] = []
    position = 0
    matches = list(_CHAR_REF_RE.finditer(text))
    index = 0
    while index < len(matches):
        match = matches[index]
        code = _ref_value(match.group(1), match.group(2))
        parts.append(text[position:match.start()])
        position = match.end()
        index += 1
        if 0xD800 <= code <= 0xDBFF and index < len(matches) and matches[index].start() == match.end():
            low = _ref_value(matches[index].group(1), matches[index].group(2))
            if 0xDC00 <= low <= 0xDFFF:
                code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                position = matches[index].end()
                index += 1
        parts.append(_ref_text(code))
    parts.append(text[position:])
    return "".join(parts)


def _clean_xml(text: str) -> str:
    """Text with characters and character references XML 1.0 forbids replaced by U+FFFD."""
    return _INVALID_XML_CHAR_RE.sub("\ufffd", _clean_refs(text))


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


def _xml_text(raw: bytes) -> tuple[str, bool]:
    text, replaced = _decode(raw)
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError("Autoruns XML must not declare a DOCTYPE or entities.")
    return _XML_DECLARATION_RE.sub("", text, count=1), replaced


def _iter_top(text: str) -> Iterator[ET.Element]:
    """Yield each child of the root element as it closes, then free it.

    The whole tree is never built, so memory stays bounded by one item.
    """
    parser: ET.XMLPullParser[ET.Element] = ET.XMLPullParser(events=("start", "end"))
    depth = 0
    root: ET.Element | None = None
    for start in range(0, len(text), FEED_CHARS):
        parser.feed(text[start:start + FEED_CHARS])
        for entry in parser.read_events():
            event, element = entry[0], entry[-1]
            if not isinstance(element, ET.Element):
                continue
            if event == "start":
                depth += 1
                if depth == 1:
                    root = element
                    if element.tag != "autoruns":
                        raise ValueError("the root element is not <autoruns>")
                continue
            depth -= 1
            if depth == 1 and root is not None:
                yield element
                root.remove(element)
    parser.close()


def _scan_text(parts: list[str]) -> tuple[str, bool]:
    """Join texts for the flag checks within MAX_SCAN_CHARS; False if some were left out."""
    kept: list[str] = []
    size = 0
    for part in parts:
        if size + len(part) > autoruns.MAX_SCAN_CHARS:
            kept.append(part[: max(autoruns.MAX_SCAN_CHARS - size, 0)])
            return "\n".join(kept), False
        kept.append(part)
        size += len(part) + 1
    return "\n".join(kept), True


def _item_row(
    item: ET.Element,
    selector: str,
    item_index: int,
    row_index: int,
    replaced: bool,
    category_for: Callable[[str, dict[str, Any]], str],
) -> dict[str, Any]:
    values: dict[str, Any] = {}
    unexpected: list[tuple[str, str]] = []
    unexpected_scan: list[str] = []
    for child in item:
        text = "".join(child.itertext())
        field = ALL_FIELDS.get(str(child.tag))
        if field is None or field[0] in values or len(child):
            unexpected.append((str(child.tag), text))
            continue
        values[field[0]] = text
        if child.tag in SCANNED_OPTIONAL_TAGS and text:
            unexpected_scan.append(text)
    for column, _ in XML_FIELDS.values():
        values.setdefault(column, "")
    row: dict[str, Any] = {
        "row_index": row_index,
        "selector": selector,
        "item_index": item_index,
        "values": values,
        "signer": None,
        **{key: values[column] for column, key in XML_FIELDS.values()},
        **{key: values[column] for column, key in OPTIONAL_FIELDS.values() if column in values},
    }
    row["category"] = category_for(selector, row)
    values["Category"] = row["category"]
    scan_parts = [*unexpected_scan, *(text for _, text in unexpected)]
    if scan_parts:
        # The flags check the whole text of every unexpected element and of the
        # optional WMI fields; only the copy kept for display is shortened.
        scan, complete = _scan_text(scan_parts)
        row["_scan_text"] = scan
        if not complete:
            row["scan_incomplete"] = True
    if unexpected:
        row["unexpected_fields"] = len(unexpected)
        values["_extra_fields"] = [
            f"{tag}={text}"[: autoruns.MAX_EXTRA_FIELD_CHARS] for tag, text in unexpected[:MAX_UNEXPECTED_FIELDS_KEPT]
        ]
    if replaced and any("�" in str(value) for value in values.values()):
        row["invalid_xml_characters"] = True
    row["flags"] = autoruns.row_flags(row)
    _clip_values(row)
    return row


def _clip_values(row: dict[str, Any]) -> None:
    """Shorten stored values past MAX_VALUE_CHARS, after the flags were computed."""
    clipped = 0
    for column, key in ALL_FIELDS.values():
        value = row["values"].get(column)
        if value is None:
            continue
        if len(value) > MAX_VALUE_CHARS:
            short = value[:MAX_VALUE_CHARS] + f"...[TRUNCATED {len(value)} chars]"
            row["values"][column] = short
            row[key] = short
            clipped += 1
    row.pop("_scan_text", None)
    if clipped:
        row["clipped_values"] = clipped
        row["flags"].append("value_clipped")


def _parse_selector(
    selector: str,
    text: str,
    replaced: bool,
    rows: list[dict[str, Any]],
    category_for: Callable[[str, dict[str, Any]], str],
) -> tuple[list[dict[str, Any]], int, bool]:
    """Rows of one selector's output, the count of other elements, and whether the row limit was hit."""
    new_rows: list[dict[str, Any]] = []
    other = 0
    for item_index, element in enumerate(_iter_top(text)):
        if element.tag != "item":
            other += 1
            continue
        if len(rows) + len(new_rows) >= autoruns.MAX_SNAPSHOT_ROWS:
            return new_rows, other, True
        new_rows.append(
            _item_row(element, selector, item_index, len(rows) + len(new_rows), replaced, category_for)
        )
    return new_rows, other, False


def parse_autoruns_xml(
    outputs: Iterable[tuple[str, bytes]],
    category_for: Callable[[str, dict[str, Any]], str],
) -> dict[str, Any]:
    """Parse per-selector ``autorunsc -x`` outputs into one snapshot's rows."""
    rows: list[dict[str, Any]] = []
    parse_errors: list[str] = []
    failed: list[str] = []
    incomplete: list[str] = []
    truncated = False
    pending = list(outputs)
    for position, (selector, raw) in enumerate(pending):
        try:
            text, replaced = _xml_text(raw)
            try:
                new_rows, other, truncated = _parse_selector(selector, text, replaced, rows, category_for)
            except ET.ParseError:
                cleaned = _clean_xml(text)
                if cleaned == text:
                    raise
                replaced = True
                new_rows, other, truncated = _parse_selector(selector, cleaned, True, rows, category_for)
        except (ET.ParseError, ValueError) as exc:
            failed.append(selector)
            parse_errors.append(f"selector {selector}: XML could not be parsed ({str(exc)[:MAX_ERROR_CHARS]})")
            continue
        rows.extend(new_rows)
        if replaced:
            parse_errors.append(
                f"selector {selector}: characters not valid in XML were replaced with U+FFFD; "
                "rows that held them are flagged invalid_xml_characters."
            )
        if other:
            parse_errors.append(f"selector {selector}: {other} element(s) other than <item> were ignored")
        if truncated:
            incomplete = [selector, *(letter for letter, _ in pending[position + 1:])]
            parse_errors.append(
                f"Row limit {autoruns.MAX_SNAPSHOT_ROWS} reached in selector {selector}; its later rows "
                f"and selector(s) {', '.join(incomplete[1:]) or 'none'} were not parsed."
            )
            break
    return {
        "columns": list(XML_COLUMNS),
        "rows": rows,
        "format": "xml",
        "quoted_fields": False,
        "parse_errors": parse_errors,
        "truncated": truncated,
        "failed_selectors": failed,
        "incomplete_selectors": incomplete,
    }

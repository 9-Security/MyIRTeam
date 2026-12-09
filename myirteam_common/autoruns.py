"""Autorunsc tab-delimited output: parsing, factual row flags, summary, paging.

Large hosts produce thousands of Autoruns rows. Returning all of them in one
tool response overflows the calling agent's context, so ``collect_autoruns``
can return a bounded summary and keep the parsed snapshot in server memory for
paging with ``read_autoruns_snapshot``.

Rules this module keeps:

- Values are never rewritten. Fields are split on TAB only (no CSV quote
  processing, which would silently drop quotes from launch strings). Outer
  quotes are removed only when the whole output uses fully quoted fields; that
  output is read quote-aware, so a quoted value may hold tabs and line breaks.
- A value with an embedded tab or line break can shift fields into the wrong
  columns. Such rows are never left unflagged: a row whose field count differs
  from the header is flagged and its flags are checked against every field, and
  tab-less lines that follow a row are kept with that row, flagged, and
  checked too. Those lines do not count against the row limit.
- Residual limit of the tab-delimited format: a value that holds a line break
  followed by a complete, correctly sized line forges a well-formed row, and
  such lines still count against the row limit. The program at the start of a
  launch string stays in its column and is still checked, but arguments can be
  moved out of view. The summary view therefore collects with ``autorunsc -x``
  (XML, values escaped; see ``autoruns_xml``), and this parser now serves only
  tab-delimited text supplied directly.
- Flags are factual, explainable row attributes used to prioritise review.
  They are not risk scores or verdicts. An unflagged row is not "benign"; the
  summary reports per-category unflagged counts so coverage stays explicit.
- The snapshot is one point in time: every page carries the snapshot ID and
  the original collection time, never the time of the page request.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterable, Iterator
import csv
import hashlib
import io
import re
import threading
from typing import Any
import uuid


AUTORUNS_SUMMARY_SCHEMA = "autoruns_summary_v1"
AUTORUNS_PAGE_SCHEMA = "autoruns_page_v1"
MAX_FLAGGED_ROWS = 200
# Each review flag keeps this many of the summary's flagged-row slots, so rows
# made to carry many flags cannot push every row with one rarer flag out of it.
RESERVED_ROWS_PER_FLAG = 8
DEFAULT_PAGE_LIMIT = 100
MAX_PAGE_LIMIT = 500
SNAPSHOT_CACHE_SIZE = 8
MAX_CACHED_ROWS = 100000
MAX_SNAPSHOT_ROWS = 50000
MAX_CONTINUATION_LINES_KEPT = 20
MAX_CONTINUATION_CHARS_KEPT = 1000
# Fields past the header's count shown per row, and the characters kept of each.
MAX_EXTRA_FIELDS_SHOWN = 20
MAX_EXTRA_FIELD_CHARS = 1000
# Each string value returned in a summary or a page is at most this long.
MAX_RETURNED_VALUE_CHARS = 4096
# Text of a shifted row that the path and launch checks scan; past it, the row is
# still flagged by field_count_mismatch or line_continuation.
MAX_SCAN_CHARS = 65536
SNAPSHOT_ID_RE = re.compile(r"^ars_[0-9a-f]{32}$")

# Normalised key -> accepted header names (case-insensitive).
COLUMN_KEYS = {
    "time": ("time",),
    "entry_location": ("entry location",),
    "entry": ("entry",),
    "enabled": ("enabled",),
    "category": ("category",),
    "profile": ("profile",),
    "description": ("description",),
    "signer": ("signer",),
    "company": ("company",),
    "image_path": ("image path",),
    "version": ("version",),
    "launch_string": ("launch string",),
}
PROJECTED_KEYS = (
    "category",
    "entry_location",
    "entry",
    "enabled",
    "profile",
    "description",
    "signer",
    "company",
    "image_path",
    "version",
    "launch_string",
    "time",
)

USER_OR_SHARED_DATA_RE = re.compile(
    r"\\(users|appdata|programdata|temp|perflogs|\$recycle\.bin|downloads)\\"
    r"|^[a-z]:\\(temp|tmp)\\"
    r"|\\windows\\temp\\"
    # Unexpanded environment variables in launch strings.
    r"|%(appdata|localappdata|temp|tmp|userprofile|programdata|public|allusersprofile)%",
    re.IGNORECASE,
)
SCRIPT_HOST_RE = re.compile(
    r"(?:^|[\\/\s\"'])(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|"
    r"certutil|bitsadmin|msbuild|installutil|regasm|regsvcs|wmic|forfiles|msiexec|"
    r"schtasks|bash|wsl)(?:\.exe)?(?=$|[\s\"',])",
    re.IGNORECASE,
)
SCRIPT_FILE_RE = re.compile(r"\.(ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd|scr)\b", re.IGNORECASE)
ENCODED_OR_REMOTE_RE = re.compile(
    r"frombase64string|https?://|(?:^|[\s\"'])\\\\[a-z0-9._-]+\\",
    re.IGNORECASE,
)
# PowerShell accepts '-' or '/' and any prefix of -EncodedCommand (-e, -en, -enc, ...) or -ec.
SWITCH_TOKEN_RE = re.compile(r"(?:^|\s)[-/](e[a-z]*)(?=\s|$)", re.IGNORECASE)


def has_encoded_command_switch(launch: str) -> bool:
    return any(
        token == "ec" or "encodedcommand".startswith(token)
        for token in (match.lower() for match in SWITCH_TOKEN_RE.findall(launch))
    )

FLAG_DESCRIPTIONS = {
    "image_file_not_found": "Autoruns reports the image file as not found.",
    "empty_company": "The Company column is empty.",
    "user_or_shared_data_path": (
        "Image path or launch string is under a user profile, ProgramData, a temp, or a "
        "downloads directory. These are often writable without admin rights, but ACLs "
        "were not checked."
    ),
    "script_host_launcher": "Launch string invokes a script host or a commonly abused system binary.",
    "script_file_target": "Launch string or image path references a script file type.",
    "encoded_or_remote_reference": "Launch string has an encoded-command switch, base64 decoding, a URL, or a UNC path.",
    "field_count_mismatch": (
        "The row has a different number of fields than the header, so values may sit in the "
        "wrong columns (for example a value with an embedded tab or line break). The other "
        "flags were checked against every field of the row."
    ),
    "line_continuation": (
        "Lines without a tab followed this row, so a value probably contains a line break. "
        "They are kept in values['_continuation_lines'] and the other flags were checked "
        "against them too."
    ),
    "unexpected_fields": (
        "The Autoruns XML item held elements other than the known fields. They are kept in "
        "values['_extra_fields'] and the other flags were checked against them too."
    ),
    "invalid_xml_characters": (
        "A value held characters that XML 1.0 does not allow (for example control "
        "characters); they were replaced with U+FFFD to parse the output."
    ),
    "scan_incomplete": (
        "The row's unexpected or shifted text was longer than the flag checks read "
        f"({MAX_SCAN_CHARS} characters), so the end of it was not checked."
    ),
    "value_clipped": (
        "A value was longer than the snapshot keeps and was shortened; the flags were checked "
        "against the whole value first."
    ),
}
COUNTED_ONLY_FLAGS = {"disabled": "The entry is disabled."}


def new_snapshot_id() -> str:
    return "ars_" + uuid.uuid4().hex


def _strip_quotes(value: str) -> str:
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        return value[1:-1].replace('""', '"')
    return value


def _quoted_records(body: str, first_line: int) -> Iterator[tuple[int, list[str], str]]:
    """Yield (line number, fields, text) for fully quoted output; quoted values may hold tabs and line breaks."""
    # strict: malformed quoting (text after a closing quote, an unterminated quote)
    # raises csv.Error and the caller falls back to tab splitting, instead of
    # silently absorbing later physical lines into one field.
    reader = csv.reader(io.StringIO(body), delimiter="\t", quotechar='"', doublequote=True, strict=True)
    consumed = 0
    for fields in reader:
        yield first_line + consumed, fields, "\t".join(fields)
        consumed = reader.line_num


def _plain_records(lines: list[str], first_line: int) -> Iterator[tuple[int, list[str], str]]:
    for offset, line in enumerate(lines):
        if line.strip():
            yield first_line + offset, line.split("\t"), line


def _attach_continuation(row: dict[str, Any], line: str) -> None:
    """Keep a tab-less line with the row it follows (bounded); flags are recomputed once afterwards."""
    kept = row["values"].setdefault("_continuation_lines", [])
    row["continuation_line_count"] = row.get("continuation_line_count", 0) + 1
    if len(kept) < MAX_CONTINUATION_LINES_KEPT:
        kept.append(line[:MAX_CONTINUATION_CHARS_KEPT])
    # Collect parts and join once at the end: re-joining the scan text per line
    # would copy up to MAX_SCAN_CHARS for every attached line.
    parts = row.setdefault("_scan_parts", [row.get("_scan_text", "")])
    size = row.get("_scan_size", len(parts[0]))
    if size < MAX_SCAN_CHARS:
        piece = line[: MAX_SCAN_CHARS - size]
        parts.append(piece)
        row["_scan_size"] = size + 1 + len(piece)


def _finish_continuation(row: dict[str, Any]) -> None:
    parts = row.pop("_scan_parts", None)
    row.pop("_scan_size", None)
    if parts is not None:
        row["_scan_text"] = "\n".join(parts)[:MAX_SCAN_CHARS]


def _collect_rows(
    records: Iterable[tuple[int, list[str], str]],
    split_on_tabs: bool,
    columns: list[str],
    key_positions: dict[str, int | None],
) -> tuple[list[dict[str, Any]], list[str], bool]:
    """Build bounded rows from (line number, fields, text) records."""
    rows: list[dict[str, Any]] = []
    parse_errors: list[str] = []
    truncated = False
    continuation_lines = 0
    for line_number, fields, line in records:
        if not line.strip():
            continue
        if split_on_tabs and "\t" not in line and rows:
            continuation_lines += 1
            _attach_continuation(rows[-1], line)
            continue
        if len(rows) >= MAX_SNAPSHOT_ROWS:
            truncated = True
            parse_errors.append(f"Row limit {MAX_SNAPSHOT_ROWS} reached; later rows were not parsed.")
            break
        mismatch = len(fields) != len(columns)
        if mismatch:
            parse_errors.append(
                f"line {line_number}: {len(fields)} field(s), header has {len(columns)}"
            )
        values: dict[str, Any] = {
            column: (fields[position] if position < len(fields) else "")
            for position, column in enumerate(columns)
        }
        if len(fields) > len(columns):
            values["_extra_fields"] = fields[len(columns):]
        normalised = {
            key: (fields[position] if position is not None and position < len(fields) else None)
            for key, position in key_positions.items()
        }
        row: dict[str, Any] = {
            "row_index": len(rows),
            "line_number": line_number,
            "values": values,
            **normalised,
        }
        if mismatch:
            row["field_count_mismatch"] = True
            row["_scan_text"] = "\t".join(fields)[:MAX_SCAN_CHARS]
        row["flags"] = row_flags(row)
        rows.append(row)
    for row in rows:
        if row.get("continuation_line_count"):
            _finish_continuation(row)
            row["flags"] = row_flags(row)
    if continuation_lines:
        parse_errors.append(
            f"{continuation_lines} line(s) without a tab were attached to the row before them "
            "(a value probably contains a line break)."
        )
    return rows, parse_errors, truncated


def parse_autoruns_tsv(raw: str) -> dict[str, Any]:
    """Parse ``autorunsc -ct`` output into header-keyed rows without altering values."""
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    header_index = None
    for index, line in enumerate(lines):
        lowered = line.lower()
        if "\t" in line and "entry location" in lowered and "category" in lowered:
            header_index = index
            break
    if header_index is None:
        return {"columns": [], "rows": [], "quoted_fields": False, "parse_errors": [
            "No Autoruns header row (with 'Entry Location' and 'Category') was found."
        ]}

    header_fields = lines[header_index].split("\t")
    quoted = all(len(field) >= 2 and field.startswith('"') and field.endswith('"') for field in header_fields)
    columns = [_strip_quotes(field).strip() if quoted else field.strip() for field in header_fields]
    lookup = {name.casefold(): position for position, name in enumerate(columns)}
    key_positions = {
        key: next((lookup[alias] for alias in aliases if alias in lookup), None)
        for key, aliases in COLUMN_KEYS.items()
    }

    body_lines = lines[header_index + 1:]
    first_line = header_index + 2
    # Records are consumed lazily: a list of per-line records costs about 150
    # bytes per line, which an output of mostly line breaks multiplies.
    if quoted:
        try:
            rows, parse_errors, truncated = _collect_rows(
                _quoted_records("\n".join(body_lines), first_line), False, columns, key_positions
            )
        except csv.Error as exc:
            # Malformed quoting or a value over the csv field size limit: start
            # again with tab splitting rather than losing the whole collection.
            rows, parse_errors, truncated = _collect_rows(
                (
                    (number, [_strip_quotes(field) for field in fields], line)
                    for number, fields, line in _plain_records(body_lines, first_line)
                ),
                True,
                columns,
                key_positions,
            )
            parse_errors.insert(0, f"Quoted parsing failed ({exc}); fields were split on tabs instead.")
    else:
        rows, parse_errors, truncated = _collect_rows(
            _plain_records(body_lines, first_line), True, columns, key_positions
        )
    return {
        "columns": columns,
        "rows": rows,
        "quoted_fields": quoted,
        "parse_errors": parse_errors,
        "truncated": truncated,
    }


def row_flags(row: dict[str, Any]) -> list[str]:
    """Return factual attribute flags for one parsed row.

    For a row whose fields may be shifted (wrong field count or attached
    continuation lines), the path and launch checks also run over every field,
    so a launch string pushed out of its column is still checked.
    """
    image = str(row.get("image_path") or "")
    launch = str(row.get("launch_string") or "")
    shifted = str(row.get("_scan_text") or "")
    if shifted:
        image = image + "\n" + shifted
        launch = launch + "\n" + shifted
    flags: list[str] = []
    if "file not found" in image.lower():
        flags.append("image_file_not_found")
    if row.get("company") is not None and not str(row.get("company") or "").strip():
        flags.append("empty_company")
    if USER_OR_SHARED_DATA_RE.search(image) or USER_OR_SHARED_DATA_RE.search(launch):
        flags.append("user_or_shared_data_path")
    if SCRIPT_HOST_RE.search(launch):
        flags.append("script_host_launcher")
    if SCRIPT_FILE_RE.search(launch) or SCRIPT_FILE_RE.search(image):
        flags.append("script_file_target")
    if ENCODED_OR_REMOTE_RE.search(launch) or has_encoded_command_switch(launch):
        flags.append("encoded_or_remote_reference")
    if row.get("field_count_mismatch"):
        flags.append("field_count_mismatch")
    if row.get("continuation_line_count"):
        flags.append("line_continuation")
    if row.get("unexpected_fields"):
        flags.append("unexpected_fields")
    if row.get("invalid_xml_characters"):
        flags.append("invalid_xml_characters")
    if row.get("scan_incomplete"):
        flags.append("scan_incomplete")
    if str(row.get("enabled") or "").strip().lower() == "disabled":
        flags.append("disabled")
    return flags


def review_flags(row: dict[str, Any]) -> list[str]:
    return [flag for flag in row.get("flags", []) if flag in FLAG_DESCRIPTIONS]


def _returned(value: Any) -> Any:
    """A value as returned in a summary or page: strings bounded to MAX_RETURNED_VALUE_CHARS."""
    if isinstance(value, str) and len(value) > MAX_RETURNED_VALUE_CHARS:
        return value[:MAX_RETURNED_VALUE_CHARS] + f"...[TRUNCATED {len(value)} chars]"
    if isinstance(value, list):
        return [_returned(item) for item in value]
    return value


def project_row(row: dict[str, Any]) -> dict[str, Any]:
    projected = {"row_index": row["row_index"]}
    for key in PROJECTED_KEYS:
        if row.get(key) is not None:
            projected[key] = _returned(row[key])
    projected["flags"] = list(row.get("flags", []))
    if row.get("continuation_line_count"):
        projected["continuation_line_count"] = row["continuation_line_count"]
        projected["continuation_lines"] = list(row["values"].get("_continuation_lines", []))
    if "_extra_fields" in row.get("values", {}):
        extra = row["values"]["_extra_fields"]
        projected["extra_field_count"] = len(extra)
        projected["extra_fields"] = [
            str(value)[:MAX_EXTRA_FIELD_CHARS] for value in extra[:MAX_EXTRA_FIELDS_SHOWN]
        ]
    return projected


def _category(row: dict[str, Any]) -> str:
    return str(row.get("category") or "").strip() or "(no category)"


def select_flagged_rows(
    flagged: list[dict[str, Any]], limit: int
) -> list[tuple[dict[str, Any], str | None]]:
    """The flagged rows the summary shows (at most ``limit``, in review order), each
    with the flag it was reserved for, or None.

    Review order puts rows with more flags first. Before that order fills the
    slots, every review flag keeps up to RESERVED_ROWS_PER_FLAG of them for the
    rows that have it, taking rows with the fewest flags first: a planted row
    can carry every flag, and would otherwise win each flag's slots too. A row
    shown for a reservation carries ``shown_for_flag``.
    """
    ordered = sorted(flagged, key=lambda row: (-len(review_flags(row)), row["row_index"]))
    if len(ordered) <= limit:
        return [(row, None) for row in ordered]
    chosen: dict[int, str | None] = {}
    by_specificity = sorted(flagged, key=lambda row: (len(review_flags(row)), row["row_index"]))
    for flag in FLAG_DESCRIPTIONS:
        taken = 0
        for row in by_specificity:
            if len(chosen) >= limit or taken >= RESERVED_ROWS_PER_FLAG:
                break
            if flag in review_flags(row) and row["row_index"] not in chosen:
                chosen[row["row_index"]] = flag
                taken += 1
    for row in ordered:
        if len(chosen) >= limit:
            break
        chosen.setdefault(row["row_index"], None)
    return [(row, chosen[row["row_index"]]) for row in ordered if row["row_index"] in chosen]


def build_summary(
    parsed: dict[str, Any],
    *,
    snapshot_id: str,
    raw: str | tuple[str, int],
    category_selector: str,
    collected_at_utc: str,
    max_flagged_rows: int = MAX_FLAGGED_ROWS,
) -> dict[str, Any]:
    rows = parsed["rows"]
    counts_by_category: dict[str, int] = {}
    unflagged_by_category: dict[str, int] = {}
    flag_counts: dict[str, int] = {}
    enabled_counts: dict[str, int] = {}
    flagged: list[dict[str, Any]] = []
    for row in rows:
        category = _category(row)
        counts_by_category[category] = counts_by_category.get(category, 0) + 1
        state = str(row.get("enabled") or "").strip().lower() or "(unknown)"
        enabled_counts[state] = enabled_counts.get(state, 0) + 1
        for flag in row.get("flags", []):
            flag_counts[flag] = flag_counts.get(flag, 0) + 1
        if review_flags(row):
            flagged.append(row)
        else:
            unflagged_by_category[category] = unflagged_by_category.get(category, 0) + 1
    shown = select_flagged_rows(flagged, max_flagged_rows)
    shown_rows = []
    for row, reserved_flag in shown:
        projected = project_row(row)
        if reserved_flag:
            projected["shown_for_flag"] = reserved_flag
        shown_rows.append(projected)
    truncated = len(flagged) > len(shown)
    if isinstance(raw, tuple):
        output_sha256, output_bytes = raw
        hash_basis = (
            "SHA-256 of the Autorunsc XML byte streams of all selectors, concatenated in "
            "selector order; collected_selectors has the SHA-256 of each stream."
        )
    else:
        raw_bytes = raw.encode("utf-8", errors="replace")
        output_sha256, output_bytes = hashlib.sha256(raw_bytes).hexdigest(), len(raw_bytes)
        hash_basis = (
            "SHA-256 of the decoded Autorunsc text encoded as UTF-8. Autorunsc writes "
            "UTF-16LE, so this is not the hash of its original byte stream."
        )
    return {
        "schema_version": "1.0",
        "export_schema": AUTORUNS_SUMMARY_SCHEMA,
        "collected_at_utc": collected_at_utc,
        "autoruns_snapshot_id": snapshot_id,
        "summary_available": True,
        "category_selector": category_selector,
        "output_text_sha256": output_sha256,
        "output_text_bytes": output_bytes,
        "output_text_sha256_basis": hash_basis,
        "columns": parsed["columns"],
        "row_count": len(rows),
        "rows_truncated": bool(parsed.get("truncated")),
        "row_limit": MAX_SNAPSHOT_ROWS,
        "counts_by_category": dict(sorted(counts_by_category.items())),
        "enabled_counts": dict(sorted(enabled_counts.items())),
        "flag_counts": dict(sorted(flag_counts.items())),
        "flag_definitions": {**FLAG_DESCRIPTIONS, **COUNTED_ONLY_FLAGS},
        "flagged_row_count": len(flagged),
        "flagged_rows": shown_rows,
        "flagged_rows_truncated": truncated,
        "flagged_rows_selection": (
            f"Rows with more flags first; each flag keeps up to {RESERVED_ROWS_PER_FLAG} rows "
            "(fewest flags first, marked shown_for_flag) so many-flag rows cannot fill every slot."
        ),
        "flagged_rows_paging_required": truncated,
        "unflagged_counts_by_category": dict(sorted(unflagged_by_category.items())),
        "parse_errors": parsed["parse_errors"][:50],
        "parse_error_count": len(parsed["parse_errors"]),
        "drilldown": {
            "tool": "local-forensic/read_autoruns_snapshot",
            "snapshot_id": snapshot_id,
            "max_page_limit": MAX_PAGE_LIMIT,
        },
        "note": (
            "Flags are factual row attributes for prioritising review, not risk scores or "
            "verdicts. Unflagged rows are not cleared; page them with read_autoruns_snapshot "
            "when the review needs them. When flagged_rows_paging_required is true, the summary "
            "does not hold every flagged row: page read_autoruns_snapshot with flagged_only=true "
            "until next_offset is null before the baseline is complete. A host can hold many "
            "planted flagged rows to push others out of the summary. Snapshots live only in "
            "this server process."
        ),
    }


def build_page(
    snapshot: dict[str, Any],
    *,
    offset: int,
    limit: int,
    category: str = "",
    flagged_only: bool = False,
) -> dict[str, Any]:
    rows = snapshot["parsed"]["rows"]
    # Exact (case-insensitive) match on the Category value: a substring match
    # would let "Logon" also return "Winlogon" rows and mix persistence classes.
    wanted = category.strip().casefold()
    matching = [
        row
        for row in rows
        if (not wanted or wanted == _category(row).casefold())
        and (not flagged_only or review_flags(row))
    ]
    page = matching[offset: offset + limit]
    next_offset = offset + len(page)
    return {
        "schema_version": "1.0",
        "export_schema": AUTORUNS_PAGE_SCHEMA,
        "collected_at_utc": snapshot["collected_at_utc"],
        "autoruns_snapshot_id": snapshot["snapshot_id"],
        "category_selector": snapshot["category_selector"],
        "output_text_sha256": snapshot["output_text_sha256"],
        "filter": {"category": category, "flagged_only": flagged_only},
        "total_rows": len(rows),
        "rows_truncated": bool(snapshot["parsed"].get("truncated")),
        "total_matching": len(matching),
        "offset": offset,
        "limit": limit,
        "returned": len(page),
        "next_offset": next_offset if next_offset < len(matching) else None,
        "columns": snapshot["parsed"]["columns"],
        "rows": [
            {
                "row_index": row["row_index"],
                "flags": list(row["flags"]),
                "values": {column: _returned(value) for column, value in row["values"].items()},
            }
            for row in page
        ],
    }


class AutorunsSnapshotStore:
    """Bounded in-memory LRU of parsed Autoruns snapshots for one server process."""

    def __init__(self, capacity: int = SNAPSHOT_CACHE_SIZE, max_rows: int = MAX_CACHED_ROWS) -> None:
        self.capacity = capacity
        self.max_rows = max_rows
        self._items: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def put(self, snapshot: dict[str, Any]) -> None:
        with self._lock:
            self._items[snapshot["snapshot_id"]] = snapshot
            self._items.move_to_end(snapshot["snapshot_id"])
            # Evict least recently used snapshots by count and by total parsed rows,
            # always keeping the newest one.
            while len(self._items) > 1 and (
                len(self._items) > self.capacity or self._total_rows() > self.max_rows
            ):
                self._items.popitem(last=False)

    def _total_rows(self) -> int:
        return sum(len(item["parsed"]["rows"]) for item in self._items.values())

    def get(self, snapshot_id: str) -> dict[str, Any] | None:
        with self._lock:
            snapshot = self._items.get(snapshot_id)
            if snapshot is not None:
                self._items.move_to_end(snapshot_id)
            return snapshot

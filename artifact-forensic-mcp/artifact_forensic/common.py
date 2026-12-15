"""Time, decoding, bounded-text, and bounded tool-output readers."""

from __future__ import annotations

import csv
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from artifact_forensic.limits import (
    MAX_CSV_COLUMNS,
    MAX_CSV_LINE_CHARS,
    MAX_JSONL_LINE_BYTES,
    MAX_PARSE_ERRORS,
    MAX_TEXT_FIELD,
)
from artifact_forensic.selection import RowSelection, page_summary


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def decode_output(output: bytes) -> str:
    if not output:
        return ""
    if output.startswith((b"\xff\xfe", b"\xfe\xff")):
        return output.decode("utf-16", errors="replace").lstrip(chr(0xFEFF))
    for encoding in ("utf-8-sig", "utf-8", "cp950", "cp1252"):
        try:
            return output.decode(encoding)
        except UnicodeError:
            continue
    return output.decode("utf-8", errors="replace")


# A scanner that finds malicious text in a tool's output first denies access to the file
# and removes it a few seconds later. A harmless file is free again before that.
OUTPUT_WAIT_SECONDS = 10.0


class OutputBlockedError(OSError):
    """Another program keeps or removed the output file that an analyzer just wrote."""

    def __init__(self, name: str, state: str) -> None:
        super().__init__(f"{name} output state: {state}")
        self.blocked = {"name": name, "state": state}


def wait_for_output(path: Path, deadline: float | None = None, *, observed: bool = False) -> None:
    """Return when ``path`` can be read; raise OutputBlockedError when it stays locked or vanishes."""
    if deadline is None:
        deadline = time.monotonic() + OUTPUT_WAIT_SECONDS
    denied = False
    while True:
        try:
            with open(path, "rb"):
                return
        except FileNotFoundError:
            raise OutputBlockedError(path.name, "removed" if denied or observed else "missing") from None
        except PermissionError:
            denied = True
        if denied and time.monotonic() >= deadline:
            raise OutputBlockedError(path.name, "locked")
        time.sleep(0.25)


def output_blocked_message(label: str, blocked: list[dict[str, str]], work_dir: Path) -> str:
    names = ", ".join(f"{item['name']} ({item['state']})" for item in blocked[:5])
    if all(item["state"] == "missing" for item in blocked):
        return (
            f"{label} output is missing: {names}. The cause is unknown; antivirus is one possibility, "
            "so check its history. This result is incomplete, never evidence of absence."
        )
    return (
        f"Another program on this analysis host, most likely the antivirus, blocked the output of {label}: "
        f"{names}. The source evidence is unchanged, but this result is incomplete and never shows that "
        "activity did not occur. Antivirus reacts to malicious text in the output, so treat this artifact as a "
        "priority lead and check the antivirus history of the analysis host. To read it, the operator can "
        f"exclude only the work folder {work_dir} from real-time scanning on a dedicated analysis host."
    )


def _bounded_lines(handle: Any) -> Iterator[str]:
    """Yield lines for csv.reader, refusing one longer than MAX_CSV_LINE_CHARS."""
    while True:
        line = handle.readline(MAX_CSV_LINE_CHARS + 1)
        if not line:
            return
        if len(line) > MAX_CSV_LINE_CHARS:
            raise csv.Error(f"a CSV line exceeded {MAX_CSV_LINE_CHARS} characters")
        yield line


def _rewrite_path_value(value: str, pairs: tuple[tuple[str, str], ...]) -> str:
    """Rewrite a CSV cell when it equals or starts with a private copy path."""
    # Import locally: hive_text also uses this module's bounded-text helper.
    from artifact_forensic.hive_text import _replacement_pattern

    ordered = sorted(((key, public) for key, public in pairs if key),
                     key=lambda item: len(item[0]), reverse=True)
    if not ordered:
        return value
    match = _replacement_pattern(tuple(key for key, _ in ordered)).match(value)
    if match and (match.end() == len(value) or value[match.end()] in ("\\", "/")):
        return ordered[(match.lastindex or 1) - 1][1] + value[match.end():]
    return value



def read_csv_outputs(
    run_dir: Path,
    max_records: int,
    selection: RowSelection | None = None,
    time_budget_seconds: float | None = None,
    observed_outputs: list[str] | None = None,
    column_path_rewrites: tuple[frozenset[str], tuple[tuple[str, str], ...]] | None = None,
) -> dict[str, Any]:
    """Read bounded rows from one or more EZ Tools CSV outputs.

    ``selection`` filters rows (any term in any value), projects fields, and skips
    the first ``offset`` matching rows; counts cover every row read. Lines are length
    bounded and only the first MAX_CSV_COLUMNS columns are kept. When
    ``column_path_rewrites`` is provided as ``(casefolded_columns, prefix_pairs)``,
    matching source-path columns are rewritten before filtering and paging while
    other columns stay untouched. When ``time_budget_seconds`` runs out the scan
    stops and ``scan_complete`` is False, so the counts are lower bounds.
    ``output_blocked`` lists files another program took away.
    """
    selection = selection or RowSelection()
    deadline = None if time_budget_seconds is None else time.monotonic() + time_budget_seconds
    rewrite_columns, rewrite_pairs = column_path_rewrites or (frozenset(), ())
    output_files = sorted(
        set(run_dir.glob("*.csv")) | {run_dir / name for name in (observed_outputs or [])
                                     if Path(name).name == name and name.lower().endswith(".csv")},
        key=lambda item: item.name.lower(),
    )
    records: list[dict[str, Any]] = []
    shortened_rows: list[int] = []
    errors: list[str] = []
    record_count = 0
    matched = 0
    scan_complete = True
    seen_fields: set[str] = {"source_csv"}
    file_summaries: list[dict[str, Any]] = []
    blocked: list[dict[str, str]] = []
    blocked_deadline = time.monotonic() + OUTPUT_WAIT_SECONDS
    for path in output_files:
        if not scan_complete:
            break
        try:
            wait_for_output(path, blocked_deadline, observed=True)
            file_summaries.append({"name": path.name, "size_bytes": path.stat().st_size})
            with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as handle:
                reader = csv.reader(_bounded_lines(handle))
                header = next(reader, None)
                fields = [str(field) for field in (header or [])[:MAX_CSV_COLUMNS]]
                seen_fields.update(field.casefold() for field in fields)
                rewrite_indexes = (
                    [idx for idx, field in enumerate(fields) if field.casefold() in rewrite_columns]
                    if rewrite_columns and rewrite_pairs
                    else []
                )
                for row in reader:
                    if deadline is not None and record_count % 1024 == 0 and time.monotonic() > deadline:
                        scan_complete = False
                        break
                    record_count += 1
                    values = list(row[: len(fields)])
                    for idx in rewrite_indexes:
                        if idx < len(values):
                            values[idx] = _rewrite_path_value(values[idx], rewrite_pairs)
                    if not selection.matches_values(values):
                        continue
                    matched += 1
                    if matched <= selection.offset or len(records) >= max_records:
                        continue
                    padded: list[str | None] = [*values, *([None] * (len(fields) - len(values)))]
                    projected = selection.project(
                        {field: _bounded_text(value) for field, value in zip(fields, padded, strict=True)}
                    )
                    cut = {
                        field
                        for field, value in zip(fields, padded, strict=True)
                        if value is not None and len(str(value)) > MAX_TEXT_FIELD
                    }
                    if cut.intersection(projected):
                        shortened_rows.append(len(records))
                    records.append({"source_csv": path.name, **projected})
        except OutputBlockedError as exc:
            blocked.append(exc.blocked)
        except (OSError, csv.Error) as exc:
            if len(errors) < MAX_PARSE_ERRORS:
                errors.append(f"{path.name}: {exc}")
    if blocked:
        scan_complete = False
    summary = page_summary(matched, selection, len(records))
    return {
        "output_files": file_summaries,
        "record_count": record_count,
        "returned_record_count": len(records),
        **summary,
        "scan_complete": scan_complete,
        "output_blocked": blocked,
        "unknown_fields": selection.unknown_fields(seen_fields),
        "records": records,
        # Indexes into records of rows with a value cut to MAX_TEXT_FIELD characters.
        "shortened_record_indexes": shortened_rows,
        "parse_errors": errors,
        "truncated": matched > selection.offset + len(records) or not scan_complete,
    }


def _bounded_text(value: Any, limit: int = MAX_TEXT_FIELD) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "...[TRUNCATED]"


def _bounded_list(value: Any, limit: int = 50) -> list[Any]:
    if value is None:
        return []
    rows = value if isinstance(value, list) else [value]
    bounded: list[Any] = []
    for row in rows[:limit]:
        if isinstance(row, (str, int, float, bool)) or row is None:
            bounded.append(_bounded_text(row))
        elif isinstance(row, dict):
            bounded.append({str(k): _bounded_text(v) for k, v in list(row.items())[:20]})
        else:
            bounded.append(_bounded_text(row))
    return bounded


def _bounded_metadata(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _bounded_text(item) for key, item in list(value.items())[:50]}
    if isinstance(value, list):
        return _bounded_list(value, 50)
    return _bounded_text(value)


def _match_count(value: Any) -> int:
    if isinstance(value, (list, dict, tuple, set)):
        return len(value)
    return 1 if value else 0


MAX_TRACKED_RULE_TITLES = 1000
MAX_TRACKED_SEVERE_RULE_TITLES = 1000
MAX_RETURNED_RULE_TITLES = 50
MAX_SEVERE_RULE_TITLES = 200
SEVERE_LEVELS = frozenset({"crit", "critical", "high"})
# rule_title_counts sits beside the page of records, which has its own budget; keep the
# two together under the client's result size.
MAX_RULE_TITLE_COUNTS_CHARS = 12_000
PROTECTED_BUSIEST_TITLES = 10


def _fit_rule_titles(
    chosen: list[tuple[tuple[str, str], int]],
) -> list[tuple[tuple[str, str], int]]:
    """Drop the rarest titles, other levels before high and critical, to fit the size cap."""

    def size(items: list[tuple[tuple[str, str], int]]) -> int:
        return sum(len(json.dumps([title, level, count])) + 40 for (title, level), count in items)

    kept = list(chosen)
    busiest = {key for key, _ in sorted(chosen, key=lambda item: -item[1])[:PROTECTED_BUSIEST_TITLES]}

    def is_severe(key: tuple[str, str]) -> bool:
        return key[1].casefold() in SEVERE_LEVELS

    # Drop order: titles outside the busiest few (other levels, then high and critical),
    # then the busiest few (other levels, then high and critical).
    passes = (
        lambda key: not is_severe(key) and key not in busiest,
        lambda key: is_severe(key) and key not in busiest,
        lambda key: not is_severe(key),
        lambda key: True,
    )
    for droppable in passes:
        while kept and size(kept) > MAX_RULE_TITLE_COUNTS_CHARS:
            candidates = [index for index, (key, _) in enumerate(kept) if droppable(key)]
            if not candidates:
                break
            rarest = min(candidates, key=lambda index: (kept[index][1], -index))
            del kept[rarest]
    return kept


class RuleTitleCounter:
    """Count matching rows per (rule title, level), over every row, not only returned ones.

    High and critical titles have their own tracking space, so a flood of other titles
    cannot crowd out a rare severe one.
    """

    def __init__(self) -> None:
        self.counts: dict[tuple[str, str], int] = {}
        self.severe_tracked = 0
        self.other_tracked = 0
        self.overflow_rows = 0
        self.severe_overflow_rows = 0
        self.rows_without_title = 0

    def add(self, row: dict[str, Any]) -> None:
        title = row.get("RuleTitle")
        if title is None:
            self.rows_without_title += 1
            return
        key = (str(_bounded_text(title, 300)), str(_bounded_text(row.get("Level"), 40) or ""))
        if key in self.counts:
            self.counts[key] += 1
            return
        severe = key[1].casefold() in SEVERE_LEVELS
        if severe and self.severe_tracked < MAX_TRACKED_SEVERE_RULE_TITLES:
            self.severe_tracked += 1
        elif not severe and self.other_tracked < MAX_TRACKED_RULE_TITLES:
            self.other_tracked += 1
        else:
            self.overflow_rows += 1
            self.severe_overflow_rows += int(severe)
            return
        self.counts[key] = 1

    def summary(self) -> dict[str, Any]:
        """The busiest titles, plus high and critical titles however rare."""
        ranked = sorted(self.counts.items(), key=lambda item: (-item[1], item[0]))
        chosen = ranked[:MAX_RETURNED_RULE_TITLES]
        chosen_keys = {key for key, _ in chosen}
        severe = [
            item
            for item in ranked
            if item[0][1].casefold() in SEVERE_LEVELS and item[0] not in chosen_keys
        ]
        chosen += severe[:MAX_SEVERE_RULE_TITLES]
        chosen = _fit_rule_titles(chosen)
        severe_total = sum(1 for key in self.counts if key[1].casefold() in SEVERE_LEVELS)
        severe_listed = sum(1 for key, _ in chosen if key[1].casefold() in SEVERE_LEVELS)
        return {
            "rule_title_counts": [
                {"rule_title": title, "level": level or None, "count": count}
                for (title, level), count in chosen
            ],
            # A lower bound when rows were left untracked (untracked_rule_title_rows > 0).
            "distinct_rule_title_count": len(self.counts),
            "untracked_rule_title_rows": self.overflow_rows,
            "severe_rule_titles_listed": severe_listed,
            "severe_rule_titles_complete": severe_listed == severe_total
            and self.severe_overflow_rows == 0,
            "rows_without_rule_title": self.rows_without_title,
            # Rows without a title have none to list, so they do not make the list incomplete.
            "rule_title_count_complete": self.overflow_rows == 0 and len(chosen) == len(self.counts),
        }


def read_jsonl(
    path: Path,
    max_records: int,
    selection: RowSelection | None = None,
    *,
    observed: bool = False,
) -> dict[str, Any]:
    """Read bounded JSON object rows; ``selection`` works as in read_csv_outputs."""
    selection = selection or RowSelection()
    records: list[dict[str, Any]] = []
    errors: list[str] = []
    valid_count = 0
    matched = 0
    line_count = 0
    seen_fields: set[str] = set()
    title_counter = RuleTitleCounter()
    wait_for_output(path, observed=observed)
    with open(path, "rb") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            line_count += 1
            if not raw_line.strip():
                continue
            if len(raw_line) > MAX_JSONL_LINE_BYTES:
                if len(errors) < MAX_PARSE_ERRORS:
                    errors.append(f"line {line_number} exceeded the {MAX_JSONL_LINE_BYTES}-byte limit")
                continue
            try:
                row = json.loads(raw_line.decode("utf-8-sig"))
            except (UnicodeError, json.JSONDecodeError) as exc:
                if len(errors) < MAX_PARSE_ERRORS:
                    errors.append(f"line {line_number}: {exc}")
                continue
            if not isinstance(row, dict):
                if len(errors) < MAX_PARSE_ERRORS:
                    errors.append(f"line {line_number}: expected a JSON object")
                continue
            valid_count += 1
            if selection.fields:
                seen_fields.update(str(key).casefold() for key in row)
            if not selection.matches_json(row):
                continue
            matched += 1
            title_counter.add(row)
            if matched <= selection.offset or len(records) >= max_records:
                continue
            records.append(selection.project(row))
    summary = page_summary(matched, selection, len(records))
    return {
        "line_count": line_count,
        "record_count": valid_count,
        "returned_record_count": len(records),
        **summary,
        "unknown_fields": selection.unknown_fields(seen_fields),
        **title_counter.summary(),
        "records": records,
        "parse_errors": errors,
        "truncated": matched > selection.offset + len(records),
    }

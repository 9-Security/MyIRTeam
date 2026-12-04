"""Time, decoding, bounded-text, and bounded tool-output readers."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from artifact_forensic.limits import MAX_CSV_COLUMNS, MAX_JSONL_LINE_BYTES, MAX_PARSE_ERRORS, MAX_TEXT_FIELD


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


def read_csv_outputs(run_dir: Path, max_records: int) -> dict[str, Any]:
    """Read bounded rows from one or more EZ Tools CSV outputs."""
    output_files = sorted(run_dir.glob("*.csv"), key=lambda item: item.name.lower())
    records: list[dict[str, Any]] = []
    errors: list[str] = []
    record_count = 0
    file_summaries: list[dict[str, Any]] = []
    for path in output_files:
        try:
            size = path.stat().st_size
            with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as handle:
                reader = csv.DictReader(handle)
                fields = list(reader.fieldnames or [])[:MAX_CSV_COLUMNS]
                for row in reader:
                    record_count += 1
                    if len(records) < max_records:
                        records.append(
                            {
                                "source_csv": path.name,
                                **{
                                    str(field): _bounded_text(row.get(field))
                                    for field in fields
                                },
                            }
                        )
            file_summaries.append({"name": path.name, "size_bytes": size})
        except (OSError, csv.Error) as exc:
            if len(errors) < MAX_PARSE_ERRORS:
                errors.append(f"{path.name}: {exc}")
    return {
        "output_files": file_summaries,
        "record_count": record_count,
        "returned_record_count": len(records),
        "records": records,
        "parse_errors": errors,
        "truncated": record_count > len(records),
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


def read_jsonl(path: Path, max_records: int) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    errors: list[str] = []
    valid_count = 0
    line_count = 0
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
            if len(records) < max_records:
                records.append(row)
    return {
        "line_count": line_count,
        "record_count": valid_count,
        "returned_record_count": len(records),
        "records": records,
        "parse_errors": errors,
        "truncated": valid_count > len(records),
    }

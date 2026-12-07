"""Offline verification of ledger files and external anchors."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .canonical import GENESIS_PREV_HASH, record_digest


def parse_anchor(text: str) -> tuple[int, str]:
    """Parse an external anchor written as ``SEQ:PREV_RECORD_HASH``."""
    seq_text, separator, digest = str(text).strip().partition(":")
    digest = digest.strip().lower()
    try:
        seq = int(seq_text)
    except ValueError:
        seq = -1
    if (
        not separator
        or seq < 1
        or len(digest) != 64
        or any(char not in "0123456789abcdef" for char in digest)
    ):
        raise ValueError(
            f"anchor {text!r} must be SEQ:PREV_RECORD_HASH with SEQ >= 1 and a 64-hex SHA-256"
        )
    return seq, digest


def verify_ledger_file(
    path: Path,
    anchors: list[tuple[int, str]] | None = None,
) -> dict[str, Any]:
    """Verify sequence, hash chain, and record digests of one ledger file.

    ``anchors`` are ``(seq, prev_record_hash)`` pairs copied from ledger
    references of responses kept outside this host. Each anchor requires
    record ``seq - 1`` to exist with exactly that ``record_hash``. The chain
    alone detects edits only when the writer cannot recompute it; an anchor
    also detects a file rewritten with recomputed hashes.
    """
    errors: list[str] = []
    record_hashes: dict[int, str] = {}
    records = 0
    session_id: str | None = None
    prev_hash = GENESIS_PREV_HASH
    try:
        handle = open(path, "rb")
    except OSError as exc:
        return {"path": str(path), "status": "INVALID", "records": 0, "errors": [str(exc)]}
    with handle:
        for line_number, raw_line in enumerate(handle, start=1):
            if not raw_line.strip():
                errors.append(f"line {line_number}: empty line")
                continue
            try:
                record = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                errors.append(f"line {line_number}: invalid JSON ({exc})")
                break
            if not isinstance(record, dict):
                errors.append(f"line {line_number}: record is not an object")
                break
            expected_seq = records
            seq = record.get("seq")
            # bool is an int subclass: JSON true/false must not stand in for 1/0.
            if type(seq) is not int or seq != expected_seq:
                errors.append(
                    f"line {line_number}: seq {record.get('seq')!r} != expected {expected_seq}"
                )
            if records == 0:
                if record.get("type") != "session_start":
                    errors.append("line 1: first record is not session_start")
                session_id = record.get("session_id")
            elif record.get("session_id") != session_id:
                errors.append(f"line {line_number}: session_id changed within one ledger")
            if record.get("prev_hash") != prev_hash:
                errors.append(f"line {line_number}: prev_hash does not match previous record")
            actual = record_digest(record)
            if record.get("record_hash") != actual:
                errors.append(f"line {line_number}: record_hash mismatch")
            prev_hash = str(record.get("record_hash"))
            record_hashes[records] = prev_hash
            records += 1
    if records == 0 and not errors:
        errors.append("ledger is empty")
    anchor_list = list(anchors or [])
    for anchor_seq, anchor_hash in anchor_list:
        recorded = record_hashes.get(anchor_seq - 1)
        if recorded is None:
            errors.append(
                f"anchor seq {anchor_seq}: record {anchor_seq - 1} is missing from the ledger"
            )
        elif recorded != anchor_hash:
            errors.append(
                f"anchor seq {anchor_seq}: record {anchor_seq - 1} hash does not match the "
                "external anchor (the ledger was rewritten or belongs to another session)"
            )
    return {
        "path": str(path),
        "status": "VALID" if not errors else "INVALID",
        "session_id": session_id,
        "records": records,
        "last_record_hash": prev_hash if records else None,
        "anchors_checked": len(anchor_list),
        "errors": errors,
    }


def find_ledger_record(path: Path, evidence_id: str) -> dict[str, Any] | None:
    """Return the tool_call record for one evidence_id, if present."""
    with open(path, "rb") as handle:
        for raw_line in handle:
            try:
                record = json.loads(raw_line)
            except json.JSONDecodeError:
                continue
            if isinstance(record, dict) and record.get("evidence_id") == evidence_id:
                return record
    return None

"""Canonical encoding, digests, and argument bounding for ledger records."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from typing import Any


LEDGER_SCHEMA_VERSION = "1.0"
GENESIS_PREV_HASH = "0" * 64
MAX_ARGUMENT_STRING = 4096
MAX_ARGUMENT_ITEMS = 100
MAX_ERROR_MESSAGE = 2048


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_json_bytes(value: Any) -> bytes:
    """Deterministic JSON encoding used for every digest in the ledger."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def record_digest(record: dict[str, Any]) -> str:
    """SHA-256 of a record's canonical JSON without its ``record_hash`` field."""
    body = {key: value for key, value in record.items() if key != "record_hash"}
    return sha256_hex(canonical_json_bytes(body))


def bound_value(value: Any, depth: int = 0) -> Any:
    """Bound argument values so a ledger line stays small and JSON-safe."""
    if depth > 4:
        return "[TRUNCATED depth]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        if len(value) <= MAX_ARGUMENT_STRING:
            return value
        digest = sha256_hex(value.encode("utf-8", errors="replace"))
        return value[:MAX_ARGUMENT_STRING] + f"...[TRUNCATED len={len(value)} sha256={digest}]"
    if isinstance(value, (list, tuple)):
        items = [bound_value(item, depth + 1) for item in list(value)[:MAX_ARGUMENT_ITEMS]]
        if len(value) > MAX_ARGUMENT_ITEMS:
            items.append(f"[TRUNCATED {len(value) - MAX_ARGUMENT_ITEMS} more item(s)]")
        return items
    if isinstance(value, dict):
        bounded: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= MAX_ARGUMENT_ITEMS:
                bounded["__truncated__"] = f"{len(value) - MAX_ARGUMENT_ITEMS} more key(s)"
                break
            bounded[str(key)] = bound_value(item, depth + 1)
        return bounded
    return bound_value(str(value), depth + 1)

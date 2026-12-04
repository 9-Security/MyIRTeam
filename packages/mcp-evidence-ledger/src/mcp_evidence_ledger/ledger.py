"""Append-only, hash-chained JSONL ledger owned by one server process."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import platform
import socket
import sys
import threading
from typing import Any
import uuid

from .adapters import PlainResponseAdapter, ResponseAdapter
from .canonical import (
    GENESIS_PREV_HASH,
    LEDGER_SCHEMA_VERSION,
    MAX_ERROR_MESSAGE,
    bound_value,
    canonical_json_bytes,
    record_digest,
    sha256_hex,
    utc_now,
)


class Ledger:
    """Hash-chained JSONL ledger owned by one server process.

    Design rules:

    - One ledger file per process session. Concurrent processes never write to
      the same file, so a chain is never interleaved.
    - The ledger records *that* a response was produced and its digest; it
      does not duplicate the response payload.
    - A write failure never blocks the tool call. The adapter makes the gap
      visible in the response instead (``mark_failure``).
    """

    def __init__(
        self,
        server_id: str,
        server_version: str | None = None,
        *,
        root: Path,
        enabled: bool = True,
        adapter: ResponseAdapter | None = None,
    ) -> None:
        self.server_id = server_id
        self.server_version = server_version
        self.enabled = enabled
        self.root = Path(root).resolve()
        self.adapter: ResponseAdapter = adapter if adapter is not None else PlainResponseAdapter()
        self.session_id = "ledger_" + uuid.uuid4().hex
        self._lock = threading.Lock()
        self._path: Path | None = None
        self._next_seq = 0
        self._prev_hash = GENESIS_PREV_HASH
        self._rotated_from: dict[str, Any] | None = None
        self.last_error: str | None = None

    @property
    def path(self) -> Path | None:
        return self._path

    def _session_path(self) -> Path:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        day = stamp[:8]
        name = f"{stamp}-{os.getpid()}-{self.session_id[-12:]}.jsonl"
        return self.root / self.server_id / day / name

    @staticmethod
    def _write_line(handle: Any, line: bytes) -> None:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())

    def _append(self, record: dict[str, Any]) -> None:
        """Append one record atomically from the chain's point of view.

        A failed write is rolled back to the previous file size so a partial
        line can never merge with the next record. If the rollback itself
        fails, the session file is abandoned and the next record starts a new
        session file whose genesis names the abandoned one.
        """
        assert self._path is not None
        line = canonical_json_bytes(record) + b"\n"
        size_before = self._path.stat().st_size
        try:
            with open(self._path, "ab") as handle:
                self._write_line(handle, line)
        except OSError:
            try:
                os.truncate(self._path, size_before)
            except OSError:
                self._rotate("partial write could not be rolled back")
            raise

    def _rotate(self, reason: str) -> None:
        self._rotated_from = {
            "ledger_file": self._path.name if self._path else None,
            "session_id": self.session_id,
            "last_seq": self._next_seq - 1,
            "last_record_hash": self._prev_hash,
            "reason": reason,
        }
        self.session_id = "ledger_" + uuid.uuid4().hex
        self._path = None
        self._next_seq = 0
        self._prev_hash = GENESIS_PREV_HASH

    def _ensure_session(self) -> None:
        """Create the session file and write its genesis record once."""
        if self._path is not None:
            return
        path = self._session_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        # "x" guarantees this process never appends to another session's chain.
        with open(path, "xb"):
            pass
        self._path = path
        genesis: dict[str, Any] = {
            "ledger_schema_version": LEDGER_SCHEMA_VERSION,
            "type": "session_start",
            "session_id": self.session_id,
            "seq": 0,
            "recorded_at_utc": utc_now(),
            "server_id": self.server_id,
            "server_version": self.server_version,
            "host": socket.gethostname(),
            "pid": os.getpid(),
            "platform": platform.platform(),
            "python_version": sys.version.split()[0],
            "rotated_from": self._rotated_from,
            "prev_hash": GENESIS_PREV_HASH,
        }
        genesis["record_hash"] = record_digest(genesis)
        try:
            self._append(genesis)
        except OSError:
            # Do not leave one empty session file behind per failed call.
            self._path = None
            try:
                path.unlink()
            except OSError:
                pass
            raise
        self._rotated_from = None
        self._next_seq = 1
        self._prev_hash = genesis["record_hash"]

    def seal(
        self,
        *,
        tool: str,
        arguments: dict[str, Any],
        started_at_utc: str,
        duration_ms: int,
        response: Any,
    ) -> Any:
        """Record one completed tool call and return the (annotated) response.

        When the adapter attaches a ledger reference, it is attached before
        hashing, so ``result_sha256`` covers exactly what the caller receives.
        The reference carries ``prev_record_hash``, the chain head before this
        record: kept outside the host, it anchors every earlier record.
        """
        if not self.enabled:
            return response
        with self._lock:
            try:
                self._ensure_session()
            except OSError as exc:
                return self._mark_failure(response, f"Unable to open evidence ledger: {exc}")

            seq = self._next_seq
            attached = self.adapter.attach_ref(
                response,
                {
                    "session_id": self.session_id,
                    "seq": seq,
                    "ledger_file": self._path.name if self._path else None,
                    "prev_record_hash": self._prev_hash,
                },
            )
            description = self.adapter.describe(response)
            response_bytes = canonical_json_bytes(response)
            record: dict[str, Any] = {
                "ledger_schema_version": LEDGER_SCHEMA_VERSION,
                "type": "tool_call",
                "session_id": self.session_id,
                "seq": seq,
                "recorded_at_utc": utc_now(),
                "server_id": self.server_id,
                "tool": f"{self.server_id}/{tool}",
                "arguments": bound_value(arguments),
                "started_at_utc": started_at_utc,
                "duration_ms": duration_ms,
                "status": description.get("status") or "UNKNOWN",
                "evidence_id": description.get("evidence_id"),
                "snapshot_id": description.get("snapshot_id"),
                "result_sha256": sha256_hex(response_bytes),
                "result_bytes": len(response_bytes),
                "prev_hash": self._prev_hash,
            }
            record["record_hash"] = record_digest(record)
            try:
                self._append(record)
            except OSError as exc:
                if attached:
                    self.adapter.detach_ref(response)
                return self._mark_failure(response, f"Unable to append evidence ledger record: {exc}")
            self._next_seq = seq + 1
            self._prev_hash = record["record_hash"]
            self.last_error = None
            return response

    def record_exception(
        self,
        *,
        tool: str,
        arguments: dict[str, Any],
        started_at_utc: str,
        duration_ms: int,
        exc: BaseException,
    ) -> None:
        """Record an unhandled tool exception; never raises."""
        if not self.enabled:
            return
        with self._lock:
            try:
                self._ensure_session()
                record: dict[str, Any] = {
                    "ledger_schema_version": LEDGER_SCHEMA_VERSION,
                    "type": "tool_exception",
                    "session_id": self.session_id,
                    "seq": self._next_seq,
                    "recorded_at_utc": utc_now(),
                    "server_id": self.server_id,
                    "tool": f"{self.server_id}/{tool}",
                    "arguments": bound_value(arguments),
                    "started_at_utc": started_at_utc,
                    "duration_ms": duration_ms,
                    "status": "EXCEPTION",
                    "exception_type": type(exc).__name__,
                    "exception_message": str(exc)[:MAX_ERROR_MESSAGE],
                    "prev_hash": self._prev_hash,
                }
                record["record_hash"] = record_digest(record)
                self._append(record)
                self._next_seq += 1
                self._prev_hash = record["record_hash"]
            except OSError as write_exc:
                self.last_error = str(write_exc)

    def _mark_failure(self, response: Any, message: str) -> Any:
        self.last_error = message
        return self.adapter.mark_failure(response, message)

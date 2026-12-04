"""Append-only, hash-chained evidence ledger for MCP tool calls.

Every evidence-server tool call is recorded as one JSON line: tool, bounded
arguments, UTC timing, response status, evidence/snapshot IDs, and the SHA-256
of the exact response returned to the calling AI agent. Each record carries the
SHA-256 of the previous record, so deleting, reordering, or editing a record is
detectable with ``verify_ledger_file``.

Design rules:

- One ledger file per server process (session). Concurrent server processes
  never write to the same file, so the chain is never interleaved.
- The ledger records *that* evidence was produced and its digest; it does not
  duplicate the evidence payload.
- A ledger write failure never blocks evidence collection. The response gains a
  ``LEDGER_WRITE_FAILED`` limitation instead, so the gap is visible to the
  analyst rather than silent.
- The ledger is not a report. Dialog reports still stay in chat; the ledger is
  chain-of-custody metadata written by the server, not by the AI agent.

Environment:

- ``MYIRTEAM_LEDGER``: ``on`` (default) or ``off``.
- ``MYIRTEAM_LEDGER_ROOT``: ledger directory. Relative paths resolve from the
  project root. Default: ``<project>/cases/ledger``.

Verification (outside an investigation)::

    python -m myirteam_common.ledger verify <ledger.jsonl> [...]
"""

from __future__ import annotations

from datetime import datetime, timezone
import functools
import hashlib
import inspect
import json
import os
from pathlib import Path
import platform
import socket
import sys
import threading
import time
from typing import Any, Callable
import uuid

from myirteam_common.evidence import is_disabled_legacy_request, legacy_disabled_envelope
from myirteam_common.transport import is_evidence_envelope, to_tool_result


LEDGER_SCHEMA_VERSION = "1.0"
ENV_LEDGER_MODE = "MYIRTEAM_LEDGER"
ENV_LEDGER_ROOT = "MYIRTEAM_LEDGER_ROOT"
DEFAULT_LEDGER_RELATIVE_ROOT = Path("cases") / "ledger"
GENESIS_PREV_HASH = "0" * 64
MAX_ARGUMENT_STRING = 4096
MAX_ARGUMENT_ITEMS = 100
MAX_ERROR_MESSAGE = 2048
PROJECT_ROOT = Path(__file__).resolve().parent.parent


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


def _ledger_enabled_from_env() -> bool:
    raw = os.environ.get(ENV_LEDGER_MODE, "on").strip().lower()
    return raw not in {"0", "off", "false", "no", "disabled"}


def _ledger_root_from_env(project_root: Path) -> Path:
    raw = os.environ.get(ENV_LEDGER_ROOT, "").strip()
    candidate = Path(raw) if raw else DEFAULT_LEDGER_RELATIVE_ROOT
    if not candidate.is_absolute():
        candidate = project_root / candidate
    return candidate.resolve()


def _is_evidence_envelope(value: Any) -> bool:
    return is_evidence_envelope(value)


def _response_status(response: Any) -> str:
    if _is_evidence_envelope(response):
        return str(response.get("status") or "UNKNOWN")
    if isinstance(response, dict):
        if response.get("error"):
            return "FAILED"
        explicit = str(response.get("status") or "").upper()
        if explicit:
            return explicit
    if isinstance(response, str) and response.strip().lower().startswith("error:"):
        return "FAILED"
    return "UNKNOWN"


class EvidenceLedger:
    """Hash-chained JSONL ledger owned by one MCP server process."""

    def __init__(
        self,
        server_id: str,
        server_version: str | None = None,
        *,
        root: Path | None = None,
        enabled: bool | None = None,
        project_root: Path = PROJECT_ROOT,
    ) -> None:
        self.server_id = server_id
        self.server_version = server_version
        self.enabled = _ledger_enabled_from_env() if enabled is None else enabled
        self.root = (root.resolve() if root is not None else _ledger_root_from_env(project_root))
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

        For Evidence Envelope responses, ``provenance.ledger_ref`` is attached
        before hashing, so ``result_sha256`` covers exactly what the agent sees.
        """
        if not self.enabled:
            return response
        with self._lock:
            try:
                self._ensure_session()
            except OSError as exc:
                return self._mark_failure(response, f"Unable to open evidence ledger: {exc}")

            seq = self._next_seq
            envelope = _is_evidence_envelope(response)
            if envelope:
                # prev_record_hash is the chain head before this record. Once
                # the response leaves the host (chat transcript, ticket, SIEM)
                # it anchors every earlier record: rewriting the local file,
                # even with recomputed hashes, cannot reproduce this value.
                response["provenance"]["ledger_ref"] = {
                    "session_id": self.session_id,
                    "seq": seq,
                    "ledger_file": self._path.name if self._path else None,
                    "prev_record_hash": self._prev_hash,
                }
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
                "status": _response_status(response),
                "evidence_id": response.get("evidence_id") if envelope else None,
                "snapshot_id": response.get("snapshot_id") if envelope else None,
                "result_sha256": sha256_hex(response_bytes),
                "result_bytes": len(response_bytes),
                "prev_hash": self._prev_hash,
            }
            record["record_hash"] = record_digest(record)
            try:
                self._append(record)
            except OSError as exc:
                if envelope:
                    response["provenance"].pop("ledger_ref", None)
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
        if _is_evidence_envelope(response):
            response["limitations"].append(
                {
                    "code": "LEDGER_WRITE_FAILED",
                    "message": message,
                    "impact": (
                        "This response has no chain-of-custody ledger record; "
                        "record the gap in the investigation report."
                    ),
                }
            )
        return response


def _bind_arguments(signature: inspect.Signature, args: tuple, kwargs: dict) -> dict[str, Any]:
    try:
        bound = signature.bind_partial(*args, **kwargs)
        bound.apply_defaults()
        values = dict(bound.arguments)
    except TypeError:
        values = {"args": list(args), **kwargs}
    # MCP Context objects are transport state, not evidence parameters.
    return {
        name: value
        for name, value in values.items()
        if type(value).__name__ != "Context"
    }


def _legacy_refusal(
    ledger: EvidenceLedger, tool_name: str, arguments: dict[str, Any]
) -> dict[str, Any] | None:
    """Refuse a legacy request before the tool runs unless legacy is enabled.

    No host or evidence access happens for a refused request.
    """
    if "response_format" not in arguments:
        return None
    if not is_disabled_legacy_request(arguments["response_format"]):
        return None
    return legacy_disabled_envelope(tool=f"{ledger.server_id}/{tool_name}")


def audited(ledger: EvidenceLedger) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator that seals every call of an MCP tool into ``ledger``.

    After sealing, Evidence Envelopes are returned as MCP structured content
    (see ``myirteam_common.transport``); the ledger ``result_sha256`` is the
    SHA-256 of the canonical JSON of that structured content.

    A ``response_format="legacy"`` request is refused before the tool runs
    unless the operator explicitly enabled legacy output
    (``MYIRTEAM_LEGACY_RESPONSE_FORMAT=on``); the refusal is sealed like any
    other call.

    Apply it below ``@mcp.tool(...)`` so FastMCP registers the audited wrapper.
    ``functools.wraps`` keeps the original signature and docstring, which
    FastMCP resolves through ``__wrapped__``.
    """

    def decorator(function: Callable[..., Any]) -> Callable[..., Any]:
        signature = inspect.signature(function)
        tool_name = function.__name__

        if inspect.iscoroutinefunction(function):

            @functools.wraps(function)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                arguments = _bind_arguments(signature, args, kwargs)
                started = utc_now()
                clock = time.perf_counter()
                refusal = _legacy_refusal(ledger, tool_name, arguments)
                if refusal is not None:
                    return to_tool_result(
                        ledger.seal(
                            tool=tool_name,
                            arguments=arguments,
                            started_at_utc=started,
                            duration_ms=0,
                            response=refusal,
                        )
                    )
                try:
                    response = await function(*args, **kwargs)
                except Exception as exc:
                    ledger.record_exception(
                        tool=tool_name,
                        arguments=arguments,
                        started_at_utc=started,
                        duration_ms=int((time.perf_counter() - clock) * 1000),
                        exc=exc,
                    )
                    raise
                return to_tool_result(
                    ledger.seal(
                        tool=tool_name,
                        arguments=arguments,
                        started_at_utc=started,
                        duration_ms=int((time.perf_counter() - clock) * 1000),
                        response=response,
                    )
                )

            return async_wrapper

        @functools.wraps(function)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            arguments = _bind_arguments(signature, args, kwargs)
            started = utc_now()
            clock = time.perf_counter()
            refusal = _legacy_refusal(ledger, tool_name, arguments)
            if refusal is not None:
                return to_tool_result(
                    ledger.seal(
                        tool=tool_name,
                        arguments=arguments,
                        started_at_utc=started,
                        duration_ms=0,
                        response=refusal,
                    )
                )
            try:
                response = function(*args, **kwargs)
            except Exception as exc:
                ledger.record_exception(
                    tool=tool_name,
                    arguments=arguments,
                    started_at_utc=started,
                    duration_ms=int((time.perf_counter() - clock) * 1000),
                    exc=exc,
                )
                raise
            return to_tool_result(
                ledger.seal(
                    tool=tool_name,
                    arguments=arguments,
                    started_at_utc=started,
                    duration_ms=int((time.perf_counter() - clock) * 1000),
                    response=response,
                )
            )

        return wrapper

    return decorator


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

    ``anchors`` are ``(seq, prev_record_hash)`` pairs copied from
    ``provenance.ledger_ref`` of responses kept outside this host. Each anchor
    requires record ``seq - 1`` to exist with exactly that ``record_hash``.
    The chain alone detects edits only when the attacker cannot recompute it;
    an anchor also detects a file rewritten with recomputed hashes.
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
            if record.get("seq") != expected_seq:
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


USAGE = (
    "usage: python -m myirteam_common.ledger verify <ledger.jsonl> [...]\n"
    "       python -m myirteam_common.ledger verify <ledger.jsonl> --anchor SEQ:PREV_RECORD_HASH [...]"
)


def _main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[0] != "verify":
        print(USAGE, file=sys.stderr)
        return 2
    paths: list[str] = []
    anchors: list[tuple[int, str]] = []
    remaining = list(argv[1:])
    while remaining:
        item = remaining.pop(0)
        if item == "--anchor":
            if not remaining:
                print("--anchor needs a SEQ:PREV_RECORD_HASH value\n" + USAGE, file=sys.stderr)
                return 2
            try:
                anchors.append(parse_anchor(remaining.pop(0)))
            except ValueError as exc:
                print(str(exc), file=sys.stderr)
                return 2
        else:
            paths.append(item)
    if not paths or (anchors and len(paths) != 1):
        print("anchors apply to exactly one ledger file\n" + USAGE, file=sys.stderr)
        return 2
    exit_code = 0
    for raw_path in paths:
        result = verify_ledger_file(Path(raw_path), anchors)
        print(json.dumps(result, ensure_ascii=False))
        if result["status"] != "VALID":
            exit_code = 1
    return exit_code


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))

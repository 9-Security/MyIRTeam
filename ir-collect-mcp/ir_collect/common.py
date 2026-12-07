"""Time, hashing, decoding, JSON reading, evidence IDs, and PE version lookup."""

from __future__ import annotations

import hashlib
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ir_collect.limits import EVIDENCE_ID_RE


# --------------------------------------------------------------------------- #
# Helpers (pure, unit-testable without the exe)
# --------------------------------------------------------------------------- #
def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def decode_output(output: bytes) -> str:
    """Best-effort decode of tool stdout/stderr (used only for error text)."""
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


def pe_file_version(path: Path) -> str | None:
    """Read a Windows PE FileVersion (e.g. '0.24.2.0') via ctypes; None off Windows
    or on any failure. Used so get_ircollect_info can report a version despite the
    winexe stdout being unreadable headless."""
    # sys.platform (not os.name) lets type checkers skip the Windows-only
    # ctypes.windll access below on other platforms without an ignore comment.
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        ver = ctypes.windll.version
        size = ver.GetFileVersionInfoSizeW(str(path), None)
        if not size:
            return None
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(str(path), 0, size, buf):
            return None
        lp = ctypes.c_void_p()
        ln = wintypes.UINT()
        if not ver.VerQueryValueW(buf, "\\", ctypes.byref(lp), ctypes.byref(ln)):
            return None
        fixed = ctypes.cast(lp, ctypes.POINTER(ctypes.c_uint32 * 13)).contents
        ms, ls = fixed[2], fixed[3]
        return f"{(ms >> 16) & 0xFFFF}.{ms & 0xFFFF}.{(ls >> 16) & 0xFFFF}.{ls & 0xFFFF}"
    except Exception:
        return None


def safe_evidence_id(evidence_id: str) -> str:
    """Validate/normalize an evidence id used as the ZIP basename. Empty -> generated.
    Rejects path separators, traversal, and unsafe characters."""
    eid = (evidence_id or "").strip()
    if not eid:
        return "triage_" + uuid.uuid4().hex[:8]
    if not EVIDENCE_ID_RE.match(eid):
        raise ValueError("evidence_id must be 1-64 chars of letters/digits/dot/dash/underscore, "
                         "with no path separators.")
    return eid


def read_json_file(path: Path, max_bytes: int) -> Any:
    """Parse a JSON file no larger than ``max_bytes`` (parsing costs several times its size)."""
    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(f"JSON file is {size} bytes; the limit is {max_bytes}.")
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except RecursionError as exc:
        raise ValueError("JSON is nested too deeply to parse.") from exc

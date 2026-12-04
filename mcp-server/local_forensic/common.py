"""Host identifier, time, output decoding, and hashing."""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path


def current_host_identifier() -> str:
    return os.environ.get("COMPUTERNAME", "CURRENT_HOST") or "CURRENT_HOST"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def decode_output(output: bytes) -> str:
    """Decode text produced by Windows and Sysinternals tools."""
    if not output:
        return ""

    if output.startswith((b"\xff\xfe", b"\xfe\xff")):
        return output.decode("utf-16", errors="replace").lstrip("\ufeff")

    sample = output[:512]
    if sample and sample.count(b"\x00") / len(sample) > 0.20:
        return output.decode("utf-16-le", errors="replace").lstrip("\ufeff")

    for encoding in ("utf-8-sig", "utf-8", "cp950", "cp1252"):
        try:
            return output.decode(encoding)
        except UnicodeError:
            continue

    return output.decode("utf-8", errors="replace")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

"""Host identifier, time, output decoding, and hashing."""

from __future__ import annotations

import ctypes
import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import threading
import time
from typing import Any

CAPTURE_CHUNK_BYTES = 65536
MAX_CAPTURED_STDERR_BYTES = 1024 * 1024


def current_host_identifier() -> str:
    return os.environ.get("COMPUTERNAME", "CURRENT_HOST") or "CURRENT_HOST"


def is_elevated() -> bool:
    """True when this process runs as administrator, or when Windows cannot tell."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined,unused-ignore]
    except (AttributeError, OSError):
        return True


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


def _pump(stream: Any, buffer: bytearray, limit: int, over: threading.Event) -> None:
    """Copy ``stream`` into ``buffer`` up to ``limit`` bytes, then signal and stop."""
    try:
        while True:
            chunk = stream.read(CAPTURE_CHUNK_BYTES)
            if not chunk:
                return
            room = limit - len(buffer)
            if len(chunk) > room:
                buffer.extend(chunk[: max(room, 0)])
                over.set()
                return
            buffer.extend(chunk)
    finally:
        stream.close()


def bounded_capture(cmd: list[str], timeout_seconds: float, max_stdout_bytes: int) -> dict[str, Any]:
    """Run ``cmd`` keeping at most ``max_stdout_bytes`` of stdout in memory.

    The process is killed as soon as its output passes the limit or the time
    runs out, so a tool writing attacker-sized output cannot exhaust memory.
    Raises OSError if the process cannot start.
    """
    process = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    stdout = bytearray()
    stderr = bytearray()
    over = threading.Event()
    pumps = [
        threading.Thread(target=_pump, args=(process.stdout, stdout, max_stdout_bytes, over), daemon=True),
        threading.Thread(target=_pump, args=(process.stderr, stderr, MAX_CAPTURED_STDERR_BYTES, threading.Event()),
                         daemon=True),
    ]
    for pump in pumps:
        pump.start()
    deadline = time.monotonic() + timeout_seconds
    timed_out = False
    while process.poll() is None:
        if over.is_set():
            process.kill()
            break
        if time.monotonic() >= deadline:
            timed_out = True
            process.kill()
            break
        time.sleep(0.02)
    returncode = process.wait(timeout=10)
    for pump in pumps:
        pump.join(timeout=5)
    return {
        "returncode": returncode,
        "stdout": bytes(stdout),
        "stderr": bytes(stderr),
        "timed_out": timed_out,
        "output_limited": over.is_set(),
    }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

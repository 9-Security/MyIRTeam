"""Hash files through handles that stay open, so the hashed file is the file used.

On Windows each file is opened with FILE_SHARE_READ only. While the handle is
open no other process can open the file for writing, rename it, delete it or
replace it, but the loader can still map it to execute (execute access is
checked as read access for sharing). Elsewhere the files are opened plainly and
a small race window remains between the hash and the use.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import sys
from typing import BinaryIO

CHUNK_BYTES = 1024 * 1024


def open_shared_read(path: Path) -> BinaryIO:
    """Open ``path`` for reading; on Windows, deny writers and deleters while open."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes
        import msvcrt

        generic_read = 0x80000000
        file_share_read = 0x00000001
        open_existing = 3
        file_attribute_normal = 0x00000080
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create_file = kernel32.CreateFileW
        create_file.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        create_file.restype = wintypes.HANDLE
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [wintypes.HANDLE]
        close_handle.restype = wintypes.BOOL
        raw = create_file(
            str(path), generic_read, file_share_read, None, open_existing, file_attribute_normal, None
        )
        invalid = wintypes.HANDLE(-1).value
        if raw is None or raw == invalid:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            fd = msvcrt.open_osfhandle(raw, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        except OSError:
            close_handle(raw)
            raise
        return os.fdopen(fd, "rb")
    return open(path, "rb")


def sha256_stream(handle: BinaryIO) -> str:
    digest = hashlib.sha256()
    for chunk in iter(lambda: handle.read(CHUNK_BYTES), b""):
        digest.update(chunk)
    return digest.hexdigest()


def tree_listing_digest(entries: list[tuple[str, str]]) -> str:
    """Digest of (relative path, SHA-256) pairs, as bootstrap_lib.tree_digest computes it."""
    outer = hashlib.sha256()
    for rel, file_hash in sorted(entries, key=lambda item: item[0].casefold()):
        outer.update(f"{rel}\0{file_hash}\n".encode("utf-8"))
    return outer.hexdigest()


class HeldFiles:
    """Files hashed through handles kept open until ``close``."""

    def __init__(self) -> None:
        self._handles: list[BinaryIO] = []

    def hash(self, path: Path) -> str:
        handle = open_shared_read(path)
        self._handles.append(handle)
        return sha256_stream(handle)

    def tree_digest(self, directory: Path) -> str:
        """Hash and hold every file under ``directory``; same digest as bootstrap_lib.tree_digest."""
        entries = []
        for path in directory.rglob("*"):
            if path.is_file():
                rel = str(path.relative_to(directory)).replace("\\", "/")
                entries.append((rel, self.hash(path)))
        return tree_listing_digest(entries)

    def close(self) -> None:
        handles, self._handles = self._handles, []
        for handle in handles:
            handle.close()

    def __enter__(self) -> HeldFiles:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

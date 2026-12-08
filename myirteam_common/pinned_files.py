"""Hash files through handles that stay open, so the hashed file is the file used.

On Windows each file and directory is opened with FILE_SHARE_READ only and
without following reparse points; a symbolic link, junction or other reparse
point is refused. While the handles are open no other process can write,
rename, delete or replace the held files or directories, but the loader can
still map a held file to execute (execute access is checked as read access for
sharing). ``final_path`` gives the path the held executable really has, so a
caller can run that path instead of one that passes through a link.

Elsewhere links are refused when opening and the files are opened plainly; a
small race window remains between the hash and the use.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import sys
from typing import Any, BinaryIO

CHUNK_BYTES = 1024 * 1024
_GENERIC_READ = 0x80000000
_FILE_READ_ATTRIBUTES = 0x0080
_FILE_SHARE_READ = 0x00000001
_OPEN_EXISTING = 3
_FILE_ATTRIBUTE_NORMAL = 0x00000080
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000


class ReparsePointError(OSError):
    """A path that must be a plain file or directory is a link or other reparse point."""


def _kernel32() -> Any:
    assert sys.platform == "win32"
    import ctypes
    from ctypes import wintypes

    win_dll: Any = getattr(ctypes, "WinDLL")  # noqa: B009
    kernel32 = win_dll("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, wintypes.LPVOID]
    kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    kernel32.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
    ]
    kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    return kernel32


def _last_error() -> OSError:
    """The calling thread's last Windows error as an OSError (ctypes.WinError is Windows-only)."""
    import ctypes

    win_error: Any = getattr(ctypes, "WinError")  # noqa: B009
    get_last_error: Any = getattr(ctypes, "get_last_error")  # noqa: B009
    error: OSError = win_error(get_last_error())
    return error


def _win_open(path: Path, access: int, flags: int) -> int:
    """A raw handle to ``path`` itself (reparse points not followed); refused if it is one."""
    from ctypes import wintypes

    kernel32 = _kernel32()
    raw = kernel32.CreateFileW(
        str(path), access, _FILE_SHARE_READ, None, _OPEN_EXISTING,
        flags | _FILE_FLAG_OPEN_REPARSE_POINT, None,
    )
    if raw is None or raw == wintypes.HANDLE(-1).value:
        raise _last_error()
    info = (wintypes.DWORD * 13)()  # BY_HANDLE_FILE_INFORMATION; attributes first
    if not kernel32.GetFileInformationByHandle(raw, info):
        error = _last_error()
        kernel32.CloseHandle(raw)
        raise error
    if info[0] & _FILE_ATTRIBUTE_REPARSE_POINT:
        kernel32.CloseHandle(raw)
        raise ReparsePointError(f"refusing a link or reparse point: {path}")
    return int(raw)


def open_shared_read(path: Path) -> BinaryIO:
    """Open the plain file ``path`` for reading; on Windows, deny writers and deleters while open."""
    if sys.platform == "win32":
        import msvcrt

        raw = _win_open(path, _GENERIC_READ, _FILE_ATTRIBUTE_NORMAL)
        try:
            fd = msvcrt.open_osfhandle(raw, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        except OSError:
            _kernel32().CloseHandle(raw)
            raise
        return os.fdopen(fd, "rb")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    return os.fdopen(fd, "rb")


def final_path(handle: BinaryIO, path: Path) -> Path:
    """The real path of the open file ``handle`` (opened from ``path``), links on the way resolved.

    On Windows this asks the handle itself; elsewhere it resolves ``path``.
    """
    if sys.platform != "win32":
        return Path(os.path.realpath(path))
    assert sys.platform == "win32"
    import ctypes
    import msvcrt

    kernel32 = _kernel32()
    raw = msvcrt.get_osfhandle(handle.fileno())
    size = 1024
    while True:
        buffer = ctypes.create_unicode_buffer(size)
        length = kernel32.GetFinalPathNameByHandleW(raw, buffer, size, 0)
        if length == 0:
            raise _last_error()
        if length < size:
            break
        size = length + 1
    text = buffer.value
    if text.startswith("\\\\?\\UNC\\"):
        return Path("\\\\" + text[8:])
    return Path(text[4:] if text.startswith("\\\\?\\") else text)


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


def _is_link(entry: os.DirEntry[str]) -> bool:
    # DirEntry.is_junction is Python 3.12+; the attribute check below covers 3.11.
    if entry.is_symlink() or getattr(entry, "is_junction", lambda: False)():
        return True
    attributes = getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0)
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


class HeldFiles:
    """Files and directories checked through handles kept open until ``close``."""

    def __init__(self) -> None:
        self._handles: list[BinaryIO] = []
        self._dir_handles: list[int] = []
        self.paths: dict[Path, Path] = {}

    def hash(self, path: Path) -> str:
        handle = open_shared_read(path)
        self._handles.append(handle)
        self.paths[path] = final_path(handle, path)
        return sha256_stream(handle)

    def hold_directory(self, path: Path) -> None:
        """Keep ``path`` from being renamed, deleted or replaced; refuse a link or junction."""
        if sys.platform == "win32":
            self._dir_handles.append(_win_open(path, _FILE_READ_ATTRIBUTES, _FILE_FLAG_BACKUP_SEMANTICS))
        elif os.path.islink(path):
            raise ReparsePointError(f"refusing a link: {path}")

    def listing(self, directory: Path, recursive: bool) -> set[str]:
        """Relative names under ``directory`` (to notice files added while a tool ran)."""
        names: set[str] = set()
        pending = [directory]
        while pending:
            current = pending.pop()
            with os.scandir(current) as scan:
                for entry in scan:
                    path = Path(entry.path)
                    names.add(str(path.relative_to(directory)).replace("\\", "/"))
                    if recursive and entry.is_dir(follow_symlinks=False) and not _is_link(entry):
                        pending.append(path)
        return names

    def tree_digest(self, directory: Path) -> str:
        """Hash and hold every file under ``directory``; same digest as bootstrap_lib.tree_digest.

        Links and other reparse points anywhere in the tree are refused rather
        than followed or skipped, and every directory is held too.
        """
        entries: list[tuple[str, str]] = []
        pending = [directory]
        while pending:
            current = pending.pop()
            self.hold_directory(current)
            with os.scandir(current) as scan:
                children = list(scan)
            for entry in children:
                path = Path(entry.path)
                if _is_link(entry):
                    raise ReparsePointError(f"refusing a link or reparse point: {path}")
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
                elif entry.is_file(follow_symlinks=False):
                    rel = str(path.relative_to(directory)).replace("\\", "/")
                    entries.append((rel, self.hash(path)))
        return tree_listing_digest(entries)

    def close(self) -> None:
        handles, self._handles = self._handles, []
        for handle in handles:
            handle.close()
        dir_handles, self._dir_handles = self._dir_handles, []
        if dir_handles and sys.platform == "win32":
            kernel32 = _kernel32()
            for raw in dir_handles:
                kernel32.CloseHandle(raw)

    def __enter__(self) -> HeldFiles:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

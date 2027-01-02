"""Read ZIP member names the same way on Windows and on Linux.

ZIP writers on Windows (IR_Collect collection ZIPs up to v0.33.0 among them)
may separate folders with a backslash: ``JumpLists\\x.lnk``, with the folder
entry ``JumpLists\\``. On Windows, ``zipfile`` turns ``\\`` into ``/`` in
``ZipInfo.filename`` because ``os.sep`` is ``\\``; on Linux it keeps the name,
and ``ZipInfo.is_dir()`` only looks for a trailing ``/``. Readers therefore
start from the stored name (``ZipInfo.orig_filename``) and apply the rule of
the IR_Collect engine's archive intake on every OS:

* a name that ends with ``/``, or with ``\\`` and has no content, is a folder;
* a file name that ends with ``\\`` is a Linux file name and stays as it is;
* otherwise ``\\`` reads as ``/``, unless that reading creates a ``..``
  segment that the stored name did not have; then the stored name stays.

The result is a member name, not a safe path: each caller still applies its
own absolute-path, traversal, and Windows-name checks to it.

This file is kept identical in ``ir_collect`` and ``artifact_forensic``
(tests/test_zip_backslash_names.py checks it).
"""

from __future__ import annotations

import struct
import zipfile


def zip_name_is_directory(raw_name: str, file_size: int) -> bool:
    """True for a folder entry: a trailing ``/``, or a trailing ``\\`` without content."""
    return raw_name.endswith("/") or (raw_name.endswith("\\") and file_size == 0)


def _has_parent_segment(name: str) -> bool:
    return ".." in name.split("/")


def normalize_zip_name(raw_name: str, is_directory: bool) -> str:
    """The ``/`` form of a stored member name, as the engine reads it."""
    if not is_directory and raw_name.endswith("\\"):
        return raw_name
    slashed = raw_name.replace("\\", "/")
    if _has_parent_segment(slashed) and not _has_parent_segment(raw_name):
        return raw_name
    return slashed


def _unicode_path_name(info: zipfile.ZipInfo) -> str | None:
    """The Unicode Path extra field (0x7075) name that ``zipfile`` accepted.

    ``zipfile`` checks the field's version and CRC and then sets ``filename``
    from it, rewriting ``\\`` on Windows. The field is read again here so the
    backslashes survive; only a candidate that gives ``zipfile``'s own name is
    taken, so a field ``zipfile`` refused cannot supply the name.
    """
    found = None
    extra = info.extra
    while len(extra) >= 4:
        field_type, length = struct.unpack("<HH", extra[:4])
        data = extra[4 : 4 + length]
        extra = extra[4 + length :]
        if field_type != 0x7075 or len(data) <= 5 or data[0] != 1:
            continue
        try:
            name = data[5:].decode("utf-8")
        except UnicodeDecodeError:
            continue
        if zipfile.ZipInfo(name).filename == info.filename:
            found = name.split("\x00", 1)[0]
    return found


def _stored_name(info: zipfile.ZipInfo) -> str:
    """The member name before ``zipfile`` rewrote ``\\`` on Windows.

    Like ``ZipInfo.filename``, it ends at the first NUL character. When
    ``zipfile`` took the name from the Unicode Path extra field (Python 3.12
    and later), that field's name is used instead of ``orig_filename``.
    """
    stored = info.orig_filename.split("\x00", 1)[0]
    if info.filename == zipfile.ZipInfo(stored).filename:
        return stored
    unicode_name = _unicode_path_name(info)
    return info.filename if unicode_name is None else unicode_name


def zip_member_name(info: zipfile.ZipInfo) -> tuple[str, bool]:
    """The normalized name of a member and whether it is a folder.

    A name that keeps a ``..`` segment (see ``normalize_zip_name``) is still
    refused by the callers' traversal checks, which also split on ``\\``.
    """
    raw_name = _stored_name(info)
    is_directory = zip_name_is_directory(raw_name, info.file_size)
    return normalize_zip_name(raw_name, is_directory), is_directory

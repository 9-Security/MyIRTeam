"""Discover EVTX files under a validation dataset directory (stdlib only)."""

from __future__ import annotations

import os
import stat
from pathlib import Path

_REPARSE_TAGS = {
    getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
    getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
}


def _is_symlink_or_junction(path: Path) -> bool:
    """True for a symlink or an NTFS junction (also on Python 3.11, which lacks is_junction)."""
    try:
        info = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(info.st_mode):
        return True
    attributes = getattr(info, "st_file_attributes", 0)
    reparse_point = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    if attributes & reparse_point:
        return getattr(info, "st_reparse_tag", 0) in _REPARSE_TAGS
    return False


def iter_dataset_evtx(dataset_dir: Path) -> list[Path]:
    """List ``.evtx`` files under ``dataset_dir``, sorted, without following links."""
    root = dataset_dir.resolve()
    found: list[Path] = []

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [name for name in dirnames if not _is_symlink_or_junction(current / name)]

        for name in filenames:
            if not name.lower().endswith(".evtx"):
                continue
            candidate = current / name
            if _is_symlink_or_junction(candidate) or not candidate.is_file():
                continue
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if not resolved.is_relative_to(root):
                continue
            found.append(candidate)

    return sorted(found)

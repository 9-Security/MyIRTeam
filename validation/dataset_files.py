"""Discover EVTX files under a validation dataset directory (stdlib only)."""

from __future__ import annotations

import os
from pathlib import Path


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction) and is_junction():
        return True
    return False


def iter_dataset_evtx(dataset_dir: Path) -> list[Path]:
    """List ``.evtx`` files under ``dataset_dir``, sorted, with traversal guards."""
    root = dataset_dir.resolve()
    found: list[Path] = []

    for dirpath, dirnames, filenames in os.walk(dataset_dir, followlinks=False):
        current = Path(dirpath)
        if _is_symlink_or_junction(current):
            dirnames.clear()
            continue

        dirnames[:] = [
            name
            for name in dirnames
            if not _is_symlink_or_junction(current / name)
        ]

        for name in filenames:
            if not name.lower().endswith(".evtx"):
                continue
            candidate = current / name
            if _is_symlink_or_junction(candidate):
                continue
            if not candidate.is_file():
                continue
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if not resolved.is_relative_to(root):
                continue
            found.append(candidate)

    return sorted(found)

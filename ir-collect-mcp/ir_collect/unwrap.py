"""Put the collection at the top of an extracted archive.

IR_Collect reads some sources, such as persistence files, only from a
collection at the top of the evidence folder. It enters a single wrapper
folder by itself, but not when ``__longpath__`` lies next to that folder, and
then those sources are missing. The extraction folder belongs to this server,
so the content of the wrapper is moved up one level instead.

The entry index tells the engine where relocated files came from. It has the
format of the engine's own ``uac_archive_entries.csv``; engines before 0.28
ignore it.

Both steps only improve the analysis. When one fails, for example because a
scanner holds a file, the extracted files stay as they were and the result
carries a warning.
"""

from __future__ import annotations

import csv
import unicodedata
from pathlib import Path
from typing import Any

from ir_collect.layout import IR_COLLECT_MARKERS, UAC_MARKERS
from ir_collect.members import LONG_PATH_DIR, MemberNamer, shown_name

ENTRY_INDEX_NAME = "uac_archive_entries.csv"
_INDEX_COLUMNS = ("OriginalPath", "ExtractedPath", "EntryType", "LinkTarget", "SizeBytes", "Status")
_COLLECTION_NAMES = IR_COLLECT_MARKERS | UAC_MARKERS | {"[root]"}


def _index_text(value: str) -> str:
    """Encode ``%`` and control characters, so that each entry is one line."""
    return "".join(f"%{ord(c):04X}" if c == "%" or unicodedata.category(c) == "Cc" else c for c in value)


def _move_up(dest: Path, wrapper: Path) -> None:
    """Move the content of ``wrapper`` into ``dest``, or leave everything as it was.

    Raises OSError when nothing changed, and RuntimeError when the old state
    could not be restored.
    """
    # Moved aside first: the wrapper may contain an item with its own name.
    aside = dest.parent / (dest.name + "_wrapper")
    wrapper.rename(aside)
    moved: list[Path] = []
    try:
        for item in list(aside.iterdir()):
            item.rename(dest / item.name)
            moved.append(item)
        aside.rmdir()
    except OSError as exc:
        try:
            for item in reversed(moved):
                (dest / item.name).rename(item)
            aside.rename(wrapper)
        except OSError as undo:
            raise RuntimeError(f"a partly moved wrapper folder could not be restored: {undo.strerror}") from exc
        raise


def _is_collection(folder: Path) -> bool:
    return any(item.name.casefold() in _COLLECTION_NAMES for item in folder.iterdir())


def _nested_collection(folders: list[Path]) -> bool:
    """Whether a collection starts one or two levels below the top."""
    return any(
        _is_collection(folder) or any(_is_collection(sub) for sub in folder.iterdir() if sub.is_dir())
        for folder in folders
    )


def _remove_wrapper(dest: Path, namer: MemberNamer, warnings: list[str]) -> str | None:
    if _is_collection(dest):
        return None
    others = [item for item in dest.iterdir() if item.name != LONG_PATH_DIR]
    # Relocated members may belong to a folder that does not exist on disk.
    if (
        len(others) == 1
        and others[0].is_dir()
        and namer.relocated_folders() == {others[0].name}
        and _is_collection(others[0])
        and not any(item.name.casefold() == LONG_PATH_DIR for item in others[0].iterdir())
    ):
        _move_up(dest, others[0])
        namer.drop_top_folder(others[0].name)
        return others[0].name
    if _nested_collection([item for item in others if item.is_dir()]):
        warnings.append(
            "The collection is not at the top of the archive, so sources that are read only from there "
            "may be missing, such as persistence and process links. Extract it and analyze its folder."
        )
    return None


def add_to_entry_index(dest: Path, relocated: list[tuple[str, str]], status: str) -> None:
    """Add relocated files to the index of a folder copy, which may have one from an extraction.

    The engine accepts a row only when the folder name is the hash of the original
    path, so rows that were already there cannot claim these files.
    """
    index = dest / ENTRY_INDEX_NAME
    is_new = not index.exists()
    with open(index, "a", encoding="utf-8", errors="replace", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        if is_new:
            writer.writerow(_INDEX_COLUMNS)
        else:
            handle.write("\n")
        for original, relative in relocated:
            writer.writerow((_index_text(original), relative, "file", "", "", status))


def _write_index(dest: Path, namer: MemberNamer, status: str, warnings: list[str]) -> None:
    if any(item.name.casefold() == ENTRY_INDEX_NAME for item in dest.iterdir()):
        warnings.append(f"The archive has its own {ENTRY_INDEX_NAME}; original paths of relocated files are not mapped.")
        return
    with open(dest / ENTRY_INDEX_NAME, "x", encoding="utf-8", errors="replace", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(_INDEX_COLUMNS)
        for original, relative in namer.relocated:
            writer.writerow((_index_text(original), relative, "file", "", "", status))
    if namer.unindexed_count:
        warnings.append(f"{namer.unindexed_count} relocated files are not in the index, because their original paths exceed its size limits.")


def unwrap_collection(dest: Path, namer: MemberNamer) -> dict[str, Any]:
    """Move a single wrapper folder's content up and write the entry index.

    Does nothing when no member was relocated. Raises ValueError only when a
    failed move could not be undone, because a partly moved collection must
    not be analyzed.
    """
    warnings: list[str] = []
    removed = None
    if namer.relocated_folders():
        try:
            removed = _remove_wrapper(dest, namer, warnings)
        except OSError as exc:
            warnings.append(
                "The folder around the collection could not be removed, so persistence and process links "
                f"may be missing: {exc.strerror}"
            )
        except RuntimeError as exc:
            raise ValueError(str(exc)) from exc
        try:
            _write_index(dest, namer, "renamed-for-windows" + (";in-wrapper" if removed else ""), warnings)
        except OSError as exc:
            warnings.append(f"The index of relocated files is incomplete: {exc.strerror}")
    return {
        "removed_wrapper_folder": shown_name(removed) if removed else None,
        "layout_warnings": warnings,
    }

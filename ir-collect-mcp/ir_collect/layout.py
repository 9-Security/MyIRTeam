"""Name-based classification of the collector layout of an evidence tree.

IR_Collect builds facts only from its own output files and from UAC collections.
A package from another collector (KAPE, Velociraptor, CyLR, a manual copy) gets
an empty or sparse engine result even when it holds useful raw artifacts. This
module reports which layout markers are present, and which subtrees carry none,
so that the workflow can route such input to artifact-forensic instead. It reads
file names only, never file contents, and its result is routing metadata, not a
statement about the evidence.
"""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
from typing import Any
import zipfile

from ir_collect.config import is_link_or_junction
from ir_collect.zipguard import open_bounded_zip

# File names that only IR_Collect writes (its collection coverage report and its
# system information snapshot), compared case-insensitively.
IR_COLLECT_MARKERS = frozenset({
    "collection_coverage.json",
    "system_info.txt",
    "system_info_basic.txt",
    "system_info_full.txt",
})
# The metadata log that UAC (Unix-like Artifacts Collector) writes.
UAC_MARKERS = frozenset({"uac.log"})
MAX_LAYOUT_SCAN_FILES = 100_000
# Central-directory entries (files and directories) read for classification.
MAX_LAYOUT_ZIP_ENTRIES = 250_000
MAX_REPORTED_MARKERS = 20

LAYOUT_IR_COLLECT = "ir_collect"
LAYOUT_UAC = "uac"
LAYOUT_MIXED = "mixed"
LAYOUT_UNRECOGNIZED = "unrecognized"
LAYOUT_UNDETERMINED = "undetermined"

_NOTES = {
    LAYOUT_IR_COLLECT: "IR_Collect output markers were observed; engine facts cover this input.",
    LAYOUT_UAC: (
        "A UAC metadata log name was observed; the engine has a UAC intake for this input. "
        "artifact-forensic has no Unix raw-artifact parsers, so a UAC collection without "
        "engine facts is a coverage limitation."
    ),
    LAYOUT_MIXED: (
        "IR_Collect or UAC markers were observed, but the subtrees in unmarked_subtrees carry "
        "no marker. Engine facts cover only the marked part; analyze the raw artifacts in the "
        "unmarked subtrees with artifact-forensic."
    ),
    LAYOUT_UNRECOGNIZED: (
        "No IR_Collect or UAC layout marker was observed. The engine builds facts only from "
        "IR_Collect output and UAC collections, so an empty or sparse engine result for this "
        "input is a coverage limitation, not evidence that activity did not occur. Analyze the "
        "raw artifacts with artifact-forensic."
    ),
    LAYOUT_UNDETERMINED: (
        "The layout could not be determined because the scan was incomplete. Treat engine "
        "coverage as unknown and analyze the raw artifacts with artifact-forensic."
    ),
}


def _is_link_or_junction(path: Path) -> bool:
    return is_link_or_junction(path)


def _parent_parts(relative: str) -> tuple[str, ...]:
    return PurePosixPath(relative).parent.parts if "/" in relative else ()


def _unmarked_subtrees(relatives: list[str], marker_dirs: set[tuple[str, ...]]) -> tuple[list[str], int]:
    """Find files outside every marker's directory and outside its ancestors.

    A marker covers the files in its own directory and below. Loose files in a
    directory that holds marked subtrees (a case README, for example) are not
    counted. Each uncovered file is reported under its highest directory that is
    neither a marker directory nor an ancestor of one.
    """
    ancestors = {d[:depth] for d in marker_dirs for depth in range(len(d))}
    subtrees: set[str] = set()
    uncovered = 0
    for relative in relatives:
        parts = _parent_parts(relative)
        if parts in ancestors:
            continue
        if any(parts[:depth] in marker_dirs for depth in range(len(parts) + 1)):
            continue
        uncovered += 1
        for depth in range(1, len(parts) + 1):
            if parts[:depth] not in ancestors:
                subtrees.add("/".join(parts[:depth]))
                break
    return sorted(subtrees), uncovered


def _classify_names(relatives: list[str], truncated: bool, scan_errors: list[str]) -> dict[str, Any]:
    ir_markers: list[str] = []
    uac_markers: list[str] = []
    marker_dirs: set[tuple[str, ...]] = set()
    for relative in relatives:
        lowered = PurePosixPath(relative).name.lower()
        if lowered in IR_COLLECT_MARKERS or lowered in UAC_MARKERS:
            marker_dirs.add(_parent_parts(relative))
            bucket = ir_markers if lowered in IR_COLLECT_MARKERS else uac_markers
            if len(bucket) < MAX_REPORTED_MARKERS:
                bucket.append(relative)

    subtrees, uncovered = _unmarked_subtrees(relatives, marker_dirs) if marker_dirs else ([], 0)
    if marker_dirs and uncovered:
        kind = LAYOUT_MIXED
    elif ir_markers:
        kind = LAYOUT_IR_COLLECT
    elif uac_markers:
        kind = LAYOUT_UAC
    elif truncated or scan_errors:
        kind = LAYOUT_UNDETERMINED
    else:
        kind = LAYOUT_UNRECOGNIZED
    return {
        "kind": kind,
        "ir_collect_markers": sorted(ir_markers),
        "uac_markers": sorted(uac_markers),
        "unmarked_subtrees": subtrees[:MAX_REPORTED_MARKERS],
        "unmarked_file_count": uncovered,
        "scanned_file_count": len(relatives),
        "truncated": truncated,
        "scan_errors": scan_errors,
        "basis": "file names only; file contents were not read",
        "note": _NOTES[kind],
    }


def classify_input_layout(root: Path, max_files: int = MAX_LAYOUT_SCAN_FILES) -> dict[str, Any]:
    """Report the collector layout of the folder ``root`` from file names alone.

    The walk does not follow symbolic links or junctions and stops after
    ``max_files`` files. A truncated or failed walk without a marker yields
    ``undetermined`` rather than ``unrecognized``.
    """
    scan_errors: list[str] = []

    def record_error(exc: OSError) -> None:
        if len(scan_errors) < 5:
            scan_errors.append(f"{type(exc).__name__}: {exc.filename or exc}")

    relatives: list[str] = []
    truncated = False
    for current, directory_names, file_names in os.walk(root, onerror=record_error, followlinks=False):
        current_path = Path(current)
        directory_names[:] = [d for d in directory_names if not _is_link_or_junction(current_path / d)]
        for file_name in file_names:
            if len(relatives) >= max_files:
                truncated = True
                break
            relatives.append((current_path / file_name).relative_to(root).as_posix())
        if truncated:
            break
    return _classify_names(relatives, truncated, scan_errors)


def classify_zip_layout(zip_path: Path, max_files: int = MAX_LAYOUT_SCAN_FILES) -> dict[str, Any]:
    """Report the collector layout of a ZIP from its member names, without extracting.

    This works even when the ZIP later fails extraction limits, so the result can
    route the ZIP to member-level analysis.
    """
    try:
        # Bounded like extraction: a ZIP declaring millions of members is refused
        # before zipfile builds its member list (GHSA-gxv7-28pj-jx52). The bound
        # counts directory entries too and stays above max_files, so a large
        # collection still gets a truncated classification.
        with open_bounded_zip(zip_path, max_members=max(2 * max_files, MAX_LAYOUT_ZIP_ENTRIES)) as archive:
            infos = archive.infolist()
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        return _classify_names([], False, [f"{type(exc).__name__}: {exc}"])
    names = [
        "/".join(part for part in info.filename.replace("\\", "/").split("/") if part)
        for info in infos
        if not info.is_dir()
    ]
    names = [name for name in names if name]
    truncated = len(names) > max_files
    return _classify_names(names[:max_files], truncated, [])


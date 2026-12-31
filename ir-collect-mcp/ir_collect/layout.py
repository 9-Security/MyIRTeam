"""Name-based classification of the collector layout of an evidence tree.

IR_Collect builds facts from its own output files, from UAC collections, and from
Windows files under their original paths (KAPE, Velociraptor, CyLR, a manual copy).
Any other package gets an empty or sparse engine result even when it holds useful
raw artifacts. This module reports which layout is present, and which subtrees carry
no marker, so that the workflow can route them to artifact-forensic instead. It reads
file names only, never file contents, and its result is routing metadata, not a
statement about the evidence.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
import zipfile

from ir_collect.config import is_link_or_junction
from ir_collect.zipguard import open_bounded_zip
from ir_collect.zipnames import zip_member_name

# Layout hints compared case-insensitively, not proof of engine intake. The engine
# recognizes collection_coverage.json or EventLogs/*.evtx, not system_info alone.
IR_COLLECT_MARKERS = frozenset({
    "collection_coverage.json",
    "system_info.txt",
    "system_info_basic.txt",
    "system_info_full.txt",
})
# The metadata log that UAC (Unix-like Artifacts Collector) writes.
UAC_MARKERS = frozenset({"uac.log"})
# The artifact paths by which the engine recognizes a Windows installation. A lone
# $MFT is not enough here: the engine needs its drive folder to place it.
_WINDOWS_ARTIFACT = re.compile(
    r"(?:^|/)windows/(?:system32/winevt/logs/[^/]+\.evtx|prefetch/[^/]+\.pf|system32/config/system"
    r"|system32/sru/srudb\.dat|appcompat/programs/amcache\.hve)\Z",
    re.IGNORECASE,
)
MAX_LAYOUT_SCAN_FILES = 100_000
# Central-directory entries (files and directories) read for classification.
MAX_LAYOUT_ZIP_ENTRIES = 250_000
MAX_REPORTED_MARKERS = 20

LAYOUT_IR_COLLECT = "ir_collect"
LAYOUT_UAC = "uac"
LAYOUT_MIXED = "mixed"
LAYOUT_WINDOWS_TREE = "windows_tree"
LAYOUT_UNRECOGNIZED = "unrecognized"
LAYOUT_UNDETERMINED = "undetermined"

_NOTES = {
    LAYOUT_IR_COLLECT: (
        "IR_Collect layout markers were observed; verify engine coverage from returned facts "
        "and load warnings. A system_info snapshot alone does not establish engine intake."
    ),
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
    LAYOUT_WINDOWS_TREE: (
        "Windows files under their original paths were observed, as KAPE, Velociraptor, CyLR, or "
        "a manual copy leave them. The engine reads selected event logs, Prefetch, $MFT, and SRUM "
        "of one Windows installation; its load warnings name unread logs and other installations. "
        "It runs no Sigma rules, so always run Hayabusa on the event logs with artifact-forensic, "
        "and analyze registry hives, Amcache, scheduled tasks, and other unread artifacts there."
    ),
    LAYOUT_UNRECOGNIZED: (
        "No IR_Collect or UAC layout marker and no original Windows paths were observed, so an empty or sparse engine result for this "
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


# Names come from the evidence. The subtree search builds every ancestor of a
# name, so a name deeper than MAX_CLASSIFIED_DEPTH folders, longer than
# MAX_CLASSIFIED_NAME_CHARS, or with a component longer than
# MAX_CLASSIFIED_COMPONENT_CHARS is left out of classification and only
# counted: cutting it would change its ancestry and give wrong coverage.
MAX_CLASSIFIED_DEPTH = 64
MAX_CLASSIFIED_NAME_CHARS = 1024
MAX_CLASSIFIED_COMPONENT_CHARS = 255
# Reported marker and subtree strings come from evidence; keep them short.
MAX_REPORTED_NAME_CHARS = 200


def _reported(name: str) -> str:
    if len(name) <= MAX_REPORTED_NAME_CHARS:
        return name
    return name[:MAX_REPORTED_NAME_CHARS] + f"... ({len(name)} characters)"


def is_classifiable(relative: str) -> bool:
    """Whether a name is small enough to classify; others are counted as omitted."""
    if len(relative) > MAX_CLASSIFIED_NAME_CHARS:
        return False
    parts = relative.split("/")
    return len(parts) <= MAX_CLASSIFIED_DEPTH + 1 and all(
        len(part) <= MAX_CLASSIFIED_COMPONENT_CHARS for part in parts
    )


def _classify_names(
    relatives: list[str], truncated: bool, scan_errors: list[str], omitted: int = 0
) -> dict[str, Any]:
    kept = [relative for relative in relatives if is_classifiable(relative)]
    omitted += len(relatives) - len(kept)
    relatives = kept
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
    windows_paths = [
        name for name in relatives
        if _WINDOWS_ARTIFACT.search(name) and "[root]" not in name.casefold().split("/")
    ]
    if marker_dirs and windows_paths:
        subtrees = sorted(set(subtrees) | {name.split("/")[0] for name in windows_paths})
        uncovered = max(uncovered, len(windows_paths))
    if marker_dirs and uncovered:
        kind = LAYOUT_MIXED
    elif ir_markers:
        kind = LAYOUT_IR_COLLECT
    elif uac_markers:
        kind = LAYOUT_UAC
    elif any(_WINDOWS_ARTIFACT.search(relative) for relative in relatives):
        kind = LAYOUT_WINDOWS_TREE
    elif truncated or scan_errors or omitted:
        kind = LAYOUT_UNDETERMINED
    else:
        kind = LAYOUT_UNRECOGNIZED
    return {
        "kind": kind,
        "ir_collect_markers": [_reported(name) for name in sorted(ir_markers)],
        "uac_markers": [_reported(name) for name in sorted(uac_markers)],
        "unmarked_subtrees": [_reported(name) for name in subtrees[:MAX_REPORTED_MARKERS]],
        "unmarked_file_count": uncovered,
        "scanned_file_count": len(relatives),
        "truncated": truncated,
        "omitted_name_count": omitted,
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
    names: list[str] = []
    for info in infos:
        # The same name and folder decision on every OS (zipnames.py).
        member, is_directory = zip_member_name(info)
        if not is_directory:
            names.append("/".join(part for part in member.replace("\\", "/").split("/") if part))
    names = [name for name in names if name]
    truncated = len(names) > max_files
    return _classify_names(names[:max_files], truncated, [])


TAR_MEMBER_TOOLS_NOTE = (
    "artifact-forensic archive-member tools read ZIP archives only. For raw artifacts in a "
    "TAR, the analyst extracts it under the evidence roots and the extracted folder goes to "
    "artifact-forensic as a folder."
)


@dataclass
class NameLog:
    """Bounded member names collected while an archive streams, for classification."""

    limit: int
    names: list[str] = field(default_factory=list)
    omitted: int = 0

    def add(self, name: str) -> None:
        if len(self.names) >= self.limit:
            return
        cleaned = "/".join(part for part in name.split("/") if part not in {"", "."})
        if not cleaned:
            return
        if is_classifiable(cleaned):
            self.names.append(cleaned)
        else:
            self.omitted += 1


def classify_member_names(
    log: NameLog, max_files: int = MAX_LAYOUT_SCAN_FILES, scan_errors: list[str] | None = None
) -> dict[str, Any]:
    """Report the collector layout from archive member names read during a TAR stream.

    The log holds file member names only; a caller sets its limit to
    ``max_files + 1``, so an extra name marks the scan as truncated.
    """
    truncated = len(log.names) > max_files
    result = _classify_names(log.names[:max_files], truncated, list(scan_errors or []), log.omitted)
    result["member_tools_note"] = TAR_MEMBER_TOOLS_NOTE
    return result

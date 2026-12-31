"""Evidence-root checks and safe copy/extraction into isolated work folders."""

from __future__ import annotations

import os
import shutil
import uuid
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from ir_collect.config import Config, is_link_or_junction, resolve_untrusted
from ir_collect.members import MAX_TARGET_PATH_CHARS, MemberNamer, long_path_place, split_member_name, utf16_units
from ir_collect.members import shown_name as _shown
from ir_collect.unwrap import add_to_entry_index, unwrap_collection
from ir_collect.zipguard import open_bounded_zip
from ir_collect.zipnames import zip_member_name
from ir_collect.limits import (
    DEFAULT_MAX_ZIP_BYTES,
    DEFAULT_MAX_ZIP_MEMBER_BYTES,
    DEFAULT_MAX_ZIP_TOTAL_BYTES,
    MAX_ZIP_COMPRESSION_RATIO,
    MAX_ZIP_MEMBERS,
    ZIP_RATIO_CHECK_MIN_BYTES,
)


def is_under_roots(path: Path, roots: tuple[Path, ...]) -> bool:
    """True if the resolved path is at or under one of the allowlisted roots."""
    try:
        rp = path.resolve()
    except OSError:
        return False
    for root in roots:
        if rp == root or rp.is_relative_to(root):
            return True
    return False


def validate_evidence_dir(path_str: str, cfg: Config) -> Path:
    """Resolve and authorize a folder argument. Raises ValueError on any problem."""
    if not path_str or not path_str.strip():
        raise ValueError("folder path is empty.")
    if not cfg.evidence_roots:
        raise ValueError("no evidence roots configured (set IRCOLLECT_EVIDENCE_ROOTS).")
    p = resolve_untrusted(path_str, cfg.evidence_roots)
    if not is_under_roots(p, cfg.evidence_roots):
        raise ValueError(f"path is outside the configured evidence roots: {p}")
    if not p.is_dir():
        raise ValueError(f"folder does not exist or is not a directory: {p}")
    return p


def validate_evidence_file(path_str: str, cfg: Config) -> Path:
    """Resolve and authorize a JSON report path. Raises ValueError on any problem."""
    if not path_str or not path_str.strip():
        raise ValueError("report path is empty.")
    if not cfg.evidence_roots:
        raise ValueError("no evidence roots configured (set IRCOLLECT_EVIDENCE_ROOTS).")
    p = resolve_untrusted(path_str, cfg.evidence_roots)
    if not is_under_roots(p, cfg.evidence_roots):
        raise ValueError(f"path is outside the configured evidence roots: {p}")
    if not p.is_file():
        raise ValueError(f"report file does not exist: {p}")
    return p


def _normalize_zip_member(name: str, *, directory: bool = False) -> str:
    """Split a ZIP path and refuse absolute or traversal names.

    Kept for callers that only need the refusal; extraction itself maps names
    through ``MemberNamer``, which also encodes names Windows cannot store.
    """
    parts = split_member_name(name)
    if not parts:
        raise ValueError(f"ZIP member path is empty: {_shown(name)}")
    return "/".join(parts)


def _zip_info_is_symlink(info: zipfile.ZipInfo) -> bool:
    return ((info.external_attr >> 16) & 0o170000) == 0o120000


def _check_zip_member(info: zipfile.ZipInfo, normalized: str, max_member_bytes: int) -> None:
    """Refuse a link, a non-regular or encrypted member, or one over a size or ratio limit."""
    if _zip_info_is_symlink(info):
        raise ValueError(f"symbolic-link ZIP members are not accepted: {_shown(normalized)}")
    unix_type = (info.external_attr >> 16) & 0o170000
    if unix_type not in {0, 0o040000, 0o100000}:
        raise ValueError(f"non-regular ZIP member is not accepted: {_shown(normalized)}")
    if info.flag_bits & 0x1:
        raise ValueError(f"encrypted ZIP members are not accepted: {_shown(normalized)}")
    if info.file_size > max_member_bytes:
        raise ValueError(
            f"ZIP member is {info.file_size} bytes, above "
            f"IRCOLLECT_MAX_ZIP_MEMBER_BYTES={max_member_bytes}: {_shown(normalized)}"
        )
    if info.file_size and info.compress_size <= 0:
        raise ValueError(f"ZIP member has an invalid compressed size: {_shown(normalized)}")
    ratio = info.file_size / max(info.compress_size, 1)
    if info.file_size > ZIP_RATIO_CHECK_MIN_BYTES and ratio > MAX_ZIP_COMPRESSION_RATIO:
        raise ValueError(
            f"ZIP member compression ratio {ratio:.1f} exceeds "
            f"the safety limit {MAX_ZIP_COMPRESSION_RATIO:.1f}: {_shown(normalized)}"
        )


def _path_is_link_or_junction(path: Path) -> bool:
    return is_link_or_junction(path)


def _safe_copy_evidence_tree(source: Path, destination: Path) -> dict[str, Any]:
    """Copy a directory without following symlinks or Windows junctions.

    A file whose path would be too long for the engine goes under
    ``__longpath__/<hash of the original path>``, as in an extracted archive, and
    the entry index tells the engine where it came from. All other names stay.
    """
    source = source.resolve()
    destination = destination.resolve()
    if _path_is_link_or_junction(source):
        raise ValueError(f"evidence folder cannot be a symbolic link or junction: {source}")
    if destination == source or destination.is_relative_to(source):
        raise ValueError("private work destination must not be inside the evidence source tree.")
    destination.mkdir(parents=True, exist_ok=False)
    copied_files = 0
    copied_bytes = 0
    root_chars = utf16_units(str(destination))
    relocated: list[tuple[str, str]] = []
    def copy_error(exc: OSError) -> None:
        raise ValueError(f"Cannot copy unreadable evidence folder: {exc.filename or source}") from exc

    for current, directory_names, file_names in os.walk(source, onerror=copy_error, followlinks=False):
        current_path = Path(current)
        relative = current_path.relative_to(source)
        destination_current = destination / relative
        # Windows refuses to create a folder without room for a short file name in it.
        if root_chars + 1 + utf16_units(str(relative)) <= MAX_TARGET_PATH_CHARS:
            destination_current.mkdir(parents=True, exist_ok=True)
        for directory_name in directory_names:
            directory_path = current_path / directory_name
            if _path_is_link_or_junction(directory_path):
                raise ValueError(
                    f"evidence tree contains a symbolic link or junction: {directory_path}"
                )
            if not directory_path.resolve().is_relative_to(source):
                raise ValueError(f"evidence directory resolves outside its source root: {directory_path}")
        for file_name in file_names:
            source_file = current_path / file_name
            if _path_is_link_or_junction(source_file):
                raise ValueError(f"evidence tree contains a symbolic link: {source_file}")
            if not source_file.resolve().is_relative_to(source) or not source_file.is_file():
                raise ValueError(f"evidence file is unsafe or not regular: {source_file}")
            size = source_file.stat().st_size
            original = (relative / file_name).as_posix()
            target = destination_current / file_name
            if root_chars + 1 + utf16_units(original) > MAX_TARGET_PATH_CHARS:
                place = long_path_place(original, root_chars)
                relocated.append((original, place))
                target = destination / place
                target.parent.mkdir(parents=True, exist_ok=True)
            # The evidence can hold a file at the place of a relocated one; neither may replace the other.
            if target.exists():
                raise ValueError(f"two evidence files need the same path in the work folder: {_shown(original)}")
            shutil.copy2(source_file, target)
            copied_files += 1
            copied_bytes += size
    summary: dict[str, Any] = {"copied_file_count": copied_files, "copied_bytes": copied_bytes}
    if relocated:
        add_to_entry_index(destination, relocated, "relocated-for-windows")
        summary["relocated_file_count"] = len(relocated)
    return summary


def _safe_extract_zip(
    zip_path: Path,
    dest: Path,
    *,
    max_zip_bytes: int = DEFAULT_MAX_ZIP_BYTES,
    max_member_bytes: int = DEFAULT_MAX_ZIP_MEMBER_BYTES,
    max_total_bytes: int = DEFAULT_MAX_ZIP_TOTAL_BYTES,
    max_members: int = MAX_ZIP_MEMBERS,
) -> dict[str, Any]:
    """Preflight and stream a bounded ZIP into an internal directory."""
    archive_size = zip_path.stat().st_size
    if archive_size > max_zip_bytes:
        raise ValueError(
            f"ZIP is {archive_size} bytes, above IRCOLLECT_MAX_ZIP_BYTES={max_zip_bytes}."
        )
    dest = dest.resolve()
    with open_bounded_zip(zip_path, max_members=max_members) as archive:
        infos = archive.infolist()
        if len(infos) > max_members:
            raise ValueError(f"ZIP contains {len(infos)} members; maximum is {max_members}.")
        prepared: list[tuple[zipfile.ZipInfo, str, bool, str | None]] = []
        namer = MemberNamer(utf16_units(str(dest)))
        declared_total = 0
        for info in infos:
            # The same name and folder decision on every OS (zipnames.py).
            normalized, is_directory = zip_member_name(info)
            _check_zip_member(info, normalized, max_member_bytes)
            declared_total += info.file_size
            if declared_total > max_total_bytes:
                raise ValueError(
                    f"ZIP declared extraction size exceeds IRCOLLECT_MAX_ZIP_TOTAL_BYTES="
                    f"{max_total_bytes}."
                )
            relative = namer.directory(normalized) if is_directory else namer.file(normalized)
            prepared.append((info, normalized, is_directory, relative))

        dest.mkdir(parents=True, exist_ok=True)
        actual_total = 0
        extracted_files = 0
        for info, normalized, is_directory, relative in prepared:
            if relative is None:
                continue
            target = dest.joinpath(*PurePosixPath(relative).parts)
            if not target.resolve().is_relative_to(dest):
                raise ValueError(f"ZIP member resolved outside the work folder: {_shown(normalized)}")
            if is_directory:
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with archive.open(info, "r") as input_handle, open(target, "xb") as output_handle:
                while True:
                    chunk = input_handle.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    actual_total += len(chunk)
                    if written > info.file_size or written > max_member_bytes:
                        raise ValueError(
                            f"ZIP member expanded beyond its declared or configured size: {_shown(normalized)}"
                        )
                    if actual_total > max_total_bytes:
                        raise ValueError(
                            "ZIP extraction exceeded IRCOLLECT_MAX_ZIP_TOTAL_BYTES during streaming."
                        )
                    output_handle.write(chunk)
            if written != info.file_size:
                raise ValueError(
                    f"ZIP member size mismatch: expected {info.file_size}, extracted {written}: "
                    f"{_shown(normalized)}"
                )
            extracted_files += 1
    unwrapped = unwrap_collection(dest, namer)
    return {
        "archive_format": "zip",
        "archive_size_bytes": archive_size,
        "member_count": len(infos),
        "extracted_file_count": extracted_files,
        "declared_uncompressed_bytes": declared_total,
        "extracted_bytes": actual_total,
        **namer.report(),
        **unwrapped,
        "safety_limits": {
            "max_zip_bytes": max_zip_bytes,
            "max_member_bytes": max_member_bytes,
            "max_total_bytes": max_total_bytes,
            "max_members": max_members,
            "max_compression_ratio": MAX_ZIP_COMPRESSION_RATIO,
        },
    }


def _new_work_dir(cfg: Config) -> Path:
    d = cfg.work_dir / ("run_" + uuid.uuid4().hex)
    d.mkdir(parents=True, exist_ok=True)
    return d


def _prepare_folders(cfg: Config, folder_paths: list[str], work: Path, work_on_copy: bool) -> list[Path]:
    """Validate each folder against the allowlist and (optionally) copy to work dir."""
    if not folder_paths:
        raise ValueError("no folders provided.")
    targets: list[Path] = []
    for i, fp in enumerate(folder_paths):
        src = validate_evidence_dir(fp, cfg)  # raises ValueError
        if work_on_copy:
            dst = work / f"input_{i}_{src.name}"
            _safe_copy_evidence_tree(src, dst)
            targets.append(dst)
        else:
            targets.append(src)
    return targets

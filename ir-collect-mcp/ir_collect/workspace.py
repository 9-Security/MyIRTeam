"""Evidence-root checks and safe copy/extraction into isolated work folders."""

from __future__ import annotations

import os
import re
import shutil
import uuid
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from ir_collect.config import Config, resolve_untrusted
from ir_collect.limits import (
    DEFAULT_MAX_ZIP_BYTES,
    DEFAULT_MAX_ZIP_MEMBER_BYTES,
    DEFAULT_MAX_ZIP_TOTAL_BYTES,
    MAX_ZIP_COMPRESSION_RATIO,
    MAX_ZIP_MEMBERS,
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


MAX_SHOWN_MEMBER_NAME = 160
# Windows matches device names ignoring the extension and spaces before it.
WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"}
    | {f"{prefix}{suffix}" for prefix in ("COM", "LPT") for suffix in (*"0123456789", "\u00b9", "\u00b2", "\u00b3")}
)


def _shown(name: str) -> str:
    """A ZIP member name for an error message: quoted, escaped, and bounded."""
    text = str(name)
    if len(text) > MAX_SHOWN_MEMBER_NAME:
        text = text[:MAX_SHOWN_MEMBER_NAME] + f"... ({len(str(name))} characters)"
    return repr(text)


def _normalize_zip_member(name: str, *, directory: bool = False) -> str:
    """Normalize a ZIP path for a private Windows work directory."""
    candidate = str(name or "").replace("\\", "/")
    if directory:
        candidate = candidate.rstrip("/")
    if not candidate or "\x00" in candidate:
        raise ValueError("ZIP member path is empty or contains a NUL byte.")
    if candidate.startswith("/") or re.match(r"^[A-Za-z]:", candidate):
        raise ValueError(f"unsafe ZIP member path (absolute): {_shown(name)}")
    parts = candidate.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"unsafe ZIP member path (traversal): {_shown(name)}")
    for part in parts:
        if (
            any(character in part for character in '<>:"|?*')
            or any(ord(character) < 32 for character in part)
            or part.endswith((" ", "."))
        ):
            raise ValueError(f"unsafe ZIP member path (Windows name): {_shown(name)}")
        stem = part.split(".", 1)[0].rstrip(" ")
        if stem.upper() in WINDOWS_RESERVED_NAMES:
            raise ValueError(f"unsafe ZIP member path (reserved name): {_shown(name)}")
    return PurePosixPath(candidate).as_posix()


def _zip_info_is_symlink(info: zipfile.ZipInfo) -> bool:
    return ((info.external_attr >> 16) & 0o170000) == 0o120000


def _path_is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction and is_junction())


def _safe_copy_evidence_tree(source: Path, destination: Path) -> dict[str, int]:
    """Copy a directory without following symlinks or Windows junctions."""
    source = source.resolve()
    destination = destination.resolve()
    if _path_is_link_or_junction(source):
        raise ValueError(f"evidence folder cannot be a symbolic link or junction: {source}")
    if destination == source or destination.is_relative_to(source):
        raise ValueError("private work destination must not be inside the evidence source tree.")
    destination.mkdir(parents=True, exist_ok=False)
    copied_files = 0
    copied_bytes = 0
    for current, directory_names, file_names in os.walk(source, followlinks=False):
        current_path = Path(current)
        relative = current_path.relative_to(source)
        destination_current = destination / relative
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
            shutil.copy2(source_file, destination_current / file_name)
            copied_files += 1
            copied_bytes += size
    return {"copied_file_count": copied_files, "copied_bytes": copied_bytes}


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
    with zipfile.ZipFile(zip_path) as archive:
        infos = archive.infolist()
        if len(infos) > max_members:
            raise ValueError(f"ZIP contains {len(infos)} members; maximum is {max_members}.")
        prepared: list[tuple[zipfile.ZipInfo, str]] = []
        seen: set[str] = set()
        declared_total = 0
        for info in infos:
            normalized = _normalize_zip_member(info.filename, directory=info.is_dir())
            folded = normalized.casefold()
            if folded in seen:
                raise ValueError(f"duplicate or case-colliding ZIP member: {_shown(normalized)}")
            seen.add(folded)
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
            if ratio > MAX_ZIP_COMPRESSION_RATIO:
                raise ValueError(
                    f"ZIP member compression ratio {ratio:.1f} exceeds "
                    f"the safety limit {MAX_ZIP_COMPRESSION_RATIO:.1f}: {_shown(normalized)}"
                )
            declared_total += info.file_size
            if declared_total > max_total_bytes:
                raise ValueError(
                    f"ZIP declared extraction size exceeds IRCOLLECT_MAX_ZIP_TOTAL_BYTES="
                    f"{max_total_bytes}."
                )
            prepared.append((info, normalized))

        dest.mkdir(parents=True, exist_ok=True)
        actual_total = 0
        extracted_files = 0
        for info, normalized in prepared:
            target = dest.joinpath(*PurePosixPath(normalized).parts)
            if info.is_dir():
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
    return {
        "archive_size_bytes": archive_size,
        "member_count": len(infos),
        "extracted_file_count": extracted_files,
        "declared_uncompressed_bytes": declared_total,
        "extracted_bytes": actual_total,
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

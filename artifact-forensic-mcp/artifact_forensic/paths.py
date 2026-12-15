"""Evidence-root allowlist checks and argument validation (read-only)."""

from __future__ import annotations

import os
import re
import stat
import zipfile
from pathlib import Path, PurePosixPath

from artifact_forensic.config import PROJECT_ROOT, Config, expand_known_variables, resolve_untrusted
from artifact_forensic.limits import (
    EXECUTABLE_MEMBER_SUFFIXES,
    ARCHIVE_RATIO_CHECK_MIN_BYTES,
    MAX_ARCHIVE_COMPRESSION_RATIO,
    MAX_ARCHIVE_MEMBERS,
    MAX_RECORDS_LIMIT,
    MAX_RULE_FILES,
    MAX_TEXT_FIELD,
    MIN_LEVELS,
)


WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"}
    | {f"{prefix}{suffix}" for prefix in ("COM", "LPT") for suffix in (*"0123456789", "\u00b9", "\u00b2", "\u00b3")}
)


def is_reserved_windows_name(part: str) -> bool:
    """True for a DOS device name, which Windows matches ignoring the extension and
    spaces before it ("NUL .evtx" opens the NUL device)."""
    stem = part.split(".", 1)[0].rstrip(" ")
    return stem.upper() in WINDOWS_RESERVED_NAMES


def is_under_roots(path: Path, roots: tuple[Path, ...]) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        return False
    return any(resolved == root or resolved.is_relative_to(root) for root in roots)


# Reparse tags of the links Windows follows. Path.is_junction() exists only from
# Python 3.12, so the tag is read from lstat, which works on every supported version.
_LINK_REPARSE_TAGS = frozenset({0xA0000003, 0xA000000C})  # mount point (junction), symlink


def is_link_or_junction(path: Path) -> bool:
    """True for a symbolic link or a junction, checked without following it."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return True
    return getattr(info, "st_reparse_tag", 0) in _LINK_REPARSE_TAGS


def _is_link(path: Path) -> bool:
    return is_link_or_junction(path)


def first_link_inside(folder: Path) -> Path | None:
    """The first symbolic link or junction below folder, without following any."""
    for current, directories, files in os.walk(folder, followlinks=False):
        base = Path(current)
        for name in (*directories, *files):
            candidate = base / name
            if _is_link(candidate):
                return candidate
    return None


def hive_logs_beside(hive: Path) -> bool:
    """True when a regular hive.LOG1 or hive.LOG2 file lies next to the hive."""
    for suffix in (".LOG1", ".LOG2"):
        candidate = hive.with_name(hive.name + suffix)
        if candidate.is_file() and not _is_link(candidate):
            return True
    return False


def reject_link(path_str: str) -> None:
    """Refuse a path whose last component is a link.

    Call it only after resolve_untrusted and the root check: it reads the path
    (lstat), so a network path must already have been refused.
    """
    text = expand_known_variables(path_str.strip())
    candidate = Path(text) if Path(text).is_absolute() else PROJECT_ROOT / text
    if _is_link(candidate):
        raise ValueError(f"symbolic-link evidence paths are not accepted: {candidate}")


def validate_input_path(path_str: str, cfg: Config) -> tuple[Path, str]:
    if not path_str or not path_str.strip():
        raise ValueError("input_path is empty.")
    if not cfg.evidence_roots:
        raise ValueError("no evidence roots configured (set ARTIFACT_EVIDENCE_ROOTS).")
    path = resolve_untrusted(path_str, cfg.evidence_roots)
    if not is_under_roots(path, cfg.evidence_roots):
        raise ValueError(f"path is outside the configured evidence roots: {path}")
    reject_link(path_str)
    if path.is_file():
        if path.suffix.lower() != ".evtx":
            raise ValueError(f"only .evtx files are accepted: {path}")
        return path, "file"
    if path.is_dir():
        link = first_link_inside(path)
        if link is not None:
            # Hayabusa follows links and junctions inside a folder, which could
            # reach event logs outside the evidence roots.
            raise ValueError(f"folder contains a symbolic link or junction: {link}")
        if not any(path.rglob("*.evtx")):
            raise ValueError(f"folder contains no .evtx files: {path}")
        return path, "directory"
    raise ValueError(f"input path does not exist: {path}")


def validate_artifact_file(path_str: str, cfg: Config) -> Path:
    if not path_str or not path_str.strip():
        raise ValueError("input_path is empty.")
    if not cfg.evidence_roots:
        raise ValueError("no evidence roots configured (set ARTIFACT_EVIDENCE_ROOTS).")
    path = resolve_untrusted(path_str, cfg.evidence_roots)
    if not is_under_roots(path, cfg.evidence_roots):
        raise ValueError(f"path is outside the configured evidence roots: {path}")
    reject_link(path_str)
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"input path is not a regular file: {path}")
    size = path.stat().st_size
    if size > cfg.max_file_bytes:
        raise ValueError(
            f"input file is {size} bytes, above ARTIFACT_MAX_FILE_BYTES={cfg.max_file_bytes}."
        )
    return path


def validate_evidence_path(path_str: str, cfg: Config) -> Path:
    """Validate a regular file or directory under an explicit evidence root."""
    if not path_str or not path_str.strip():
        raise ValueError("input_path is empty.")
    if not cfg.evidence_roots:
        raise ValueError("no evidence roots configured (set ARTIFACT_EVIDENCE_ROOTS).")
    path = resolve_untrusted(path_str, cfg.evidence_roots)
    if not is_under_roots(path, cfg.evidence_roots):
        raise ValueError(f"path is outside the configured evidence roots: {path}")
    reject_link(path_str)
    if path.is_symlink():
        raise ValueError(f"symbolic-link evidence paths are not accepted: {path}")
    if not path.is_file() and not path.is_dir():
        raise ValueError(f"input path does not exist: {path}")
    return path


def validate_archive_file(path_str: str, cfg: Config) -> Path:
    """Validate one allowlisted ZIP without applying the standalone-artifact cap."""
    source = validate_evidence_path(path_str, cfg)
    if not source.is_file() or source.is_symlink():
        raise ValueError(f"archive path is not a regular file: {source}")
    if source.suffix.lower() != ".zip":
        raise ValueError(f"archive path is not a .zip file: {source}")
    size = source.stat().st_size
    if size > cfg.max_archive_bytes:
        raise ValueError(
            f"archive is {size} bytes, above ARTIFACT_MAX_ARCHIVE_BYTES="
            f"{cfg.max_archive_bytes}."
        )
    return source


MAX_SHOWN_MEMBER_NAME = 160


def _shown(name: str) -> str:
    """A member name for an error message: quoted, escaped, and bounded."""
    text = str(name)
    if len(text) > MAX_SHOWN_MEMBER_NAME:
        text = text[:MAX_SHOWN_MEMBER_NAME] + f"... ({len(str(name))} characters)"
    return repr(text)


def normalize_archive_member(member_path: str) -> str:
    """Return a canonical relative ZIP member path or reject unsafe syntax."""
    candidate = str(member_path or "").replace("\\", "/")
    if not candidate or not candidate.strip() or "\x00" in candidate:
        raise ValueError("member_path is empty or contains a NUL byte.")
    if len(candidate) > MAX_TEXT_FIELD:
        raise ValueError(f"member_path exceeds {MAX_TEXT_FIELD} characters.")
    if candidate.startswith("/") or re.match(r"^[A-Za-z]:", candidate):
        raise ValueError(f"member_path must be relative: {_shown(member_path)}")
    raw_parts = candidate.split("/")
    if any(part in {"", ".", ".."} for part in raw_parts):
        raise ValueError(f"member_path contains unsafe traversal syntax: {_shown(member_path)}")
    for part in raw_parts:
        if (
            any(character in part for character in '<>:"|?*')
            or any(ord(character) < 32 for character in part)
            or part.endswith((" ", "."))
        ):
            raise ValueError(f"member_path contains an unsafe Windows name: {_shown(member_path)}")
        if is_reserved_windows_name(part):
            raise ValueError(f"member_path contains a reserved Windows name: {_shown(member_path)}")
    pure = PurePosixPath(candidate)
    normalized = pure.as_posix()
    if not pure.name:
        raise ValueError(f"member_path does not name a file: {_shown(member_path)}")
    return normalized


def zip_info_is_symlink(info: zipfile.ZipInfo) -> bool:
    unix_mode = (info.external_attr >> 16) & 0o170000
    return unix_mode == 0o120000


def archive_member_candidate_types(member_path: str) -> list[str]:
    """Classify names only for analyst routing; this does not validate contents."""
    pure = PurePosixPath(member_path)
    name = pure.name.lower()
    suffix = pure.suffix.lower()
    candidates: list[str] = []
    if suffix == ".evtx":
        candidates.append("evtx")
    if suffix == ".pf":
        candidates.append("prefetch")
    if name == "amcache.hve":
        candidates.append("amcache")
    if name in {
        "system",
        "software",
        "sam",
        "security",
        "default",
        "ntuser.dat",
        "usrclass.dat",
    }:
        candidates.append("registry")
    if name in {"$mft", "mft_dump.bin", "mft.bin", "$j", "$boot", "$sds", "$i30"}:
        candidates.append("ntfs")
    if name.endswith((".log1", ".log2")):
        candidates.append("registry_log")
    if suffix in EXECUTABLE_MEMBER_SUFFIXES:
        candidates.append("executable")
    return candidates


def validate_zip_member_info(info: zipfile.ZipInfo, cfg: Config) -> None:
    normalized = normalize_archive_member(info.filename)
    if info.is_dir():
        raise ValueError(f"archive member is a directory: {normalized}")
    if zip_info_is_symlink(info):
        raise ValueError(f"archive member is a symbolic link: {normalized}")
    if info.flag_bits & 0x1:
        raise ValueError(f"encrypted archive members are not accepted: {normalized}")
    if info.file_size > cfg.max_archive_member_bytes:
        raise ValueError(
            f"archive member is {info.file_size} bytes, above "
            f"ARTIFACT_MAX_ARCHIVE_MEMBER_BYTES={cfg.max_archive_member_bytes}: {normalized}"
        )
    if info.file_size and info.compress_size <= 0:
        raise ValueError(f"archive member has an invalid compressed size: {normalized}")
    ratio = info.file_size / max(info.compress_size, 1)
    if info.file_size > ARCHIVE_RATIO_CHECK_MIN_BYTES and ratio > MAX_ARCHIVE_COMPRESSION_RATIO:
        raise ValueError(
            f"archive member compression ratio {ratio:.1f} exceeds "
            f"the safety limit {MAX_ARCHIVE_COMPRESSION_RATIO:.1f}: {normalized}"
        )


def select_zip_member(
    archive: zipfile.ZipFile,
    member_path: str,
    cfg: Config,
) -> tuple[zipfile.ZipInfo, str]:
    normalized = normalize_archive_member(member_path)
    if len(archive.infolist()) > MAX_ARCHIVE_MEMBERS:
        raise ValueError(
            f"archive contains more than the {MAX_ARCHIVE_MEMBERS}-member safety limit."
        )
    matches = [
        info
        for info in archive.infolist()
        if info.filename.replace("\\", "/") == normalized
    ]
    if not matches:
        raise ValueError(f"archive member was not found: {normalized}")
    if len(matches) != 1:
        raise ValueError(f"archive member name is ambiguous ({len(matches)} entries): {normalized}")
    info = matches[0]
    validate_zip_member_info(info, cfg)
    return info, normalized


def validate_rule_files(path_str: str, cfg: Config) -> list[Path]:
    if not path_str or not path_str.strip():
        raise ValueError("rules_path is empty.")
    if not cfg.rule_roots:
        raise ValueError("no YARA rule roots configured (set YARA_RULE_ROOTS).")
    path = resolve_untrusted(path_str, cfg.rule_roots)
    if not is_under_roots(path, cfg.rule_roots):
        raise ValueError(f"rules path is outside the configured YARA rule roots: {path}")
    reject_link(path_str)
    if path.is_symlink():
        raise ValueError(f"symbolic-link rule paths are not accepted: {path}")
    if path.is_file():
        candidates = [path]
    elif path.is_dir():
        candidates = sorted(
            item.resolve()
            for item in path.rglob("*")
            if item.is_file() and not item.is_symlink() and item.suffix.lower() in {".yar", ".yara"}
        )
    else:
        raise ValueError(f"rules path does not exist: {path}")
    candidates = [item for item in candidates if item.suffix.lower() in {".yar", ".yara"}]
    if not candidates:
        raise ValueError(f"no .yar or .yara source files found: {path}")
    if len(candidates) > MAX_RULE_FILES:
        raise ValueError(f"rules path contains {len(candidates)} files; maximum is {MAX_RULE_FILES}.")
    if any(not is_under_roots(item, cfg.rule_roots) for item in candidates):
        raise ValueError("one or more resolved rule files escaped the configured rule roots.")
    return candidates


def validate_min_level(value: str) -> str:
    normalized = str(value or "medium").strip().lower()
    if normalized not in MIN_LEVELS:
        raise ValueError(f"min_level must be one of: {', '.join(MIN_LEVELS)}")
    return normalized


def validate_max_records(value: int) -> int:
    try:
        normalized = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("max_records must be an integer.") from exc
    if not 1 <= normalized <= MAX_RECORDS_LIMIT:
        raise ValueError(f"max_records must be between 1 and {MAX_RECORDS_LIMIT}.")
    return normalized


def validate_bounded_count(value: int, *, name: str, maximum: int) -> int:
    try:
        normalized = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be an integer.") from exc
    if not 1 <= normalized <= maximum:
        raise ValueError(f"{name} must be between 1 and {maximum}.")
    return normalized

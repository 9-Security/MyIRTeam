"""Private-copy preparation and transaction-log vetting for Registry hives and Amcache.hve."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import logging
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import time
from typing import Any, BinaryIO
import uuid

from artifact_forensic.binary import sha256_file
from artifact_forensic.config import Config, _lexically_under, is_network_path
from artifact_forensic.hive_text import (  # noqa: F401 (shared public helpers)
    build_path_replacements, replace_private_paths, sanitize_private_text, path_spellings,
)
from artifact_forensic.paths import is_under_roots

logger = logging.getLogger(__name__)

_CHUNK_BYTES = 1024 * 1024
_LOG_SLOTS = (".LOG1", ".LOG2")
_FILE_ATTRIBUTE_REPARSE_POINT = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))
_CLEANUP_ATTEMPTS = 5
_CLEANUP_DELAY_SECONDS = 0.05

PRIVATE_COPY_MARKER = "<private copy>"
FIXED_AMCACHE_COPY_NAME = "Amcache.hve"
FIXED_REGISTRY_COPY_NAME = "hive.dat"

# Exact whole-line patterns emitted by pinned RECmd and AmcacheParser 2026.11.0.
# run_static_tool keeps at most MAX_STATIC_OUTPUT_BYTES (16 MiB) combined across
# stdout and stderr; if output is truncated, we still check the captured prefix and
# conservatively treat an absent match as False. Matches are anchored to the exact
# neutral copied log names inside the first anchored parser preamble; later
# attacker-controlled key/value text cannot confirm replay or force a fallback.
_BAD_TRANSACTION_LOG_LINE = "Data in byte array is not a Registry transaction log (bad signature)"
_APPLIED_ENTRY_LINE_RE = re.compile(
    r"^(?P<name>.+?):\s+applied\s+(?P<count>\d+)\s+log\s+entr(?:y|ies)\s+"
    r"\(sequence numbers (?:0x[0-9a-fA-F]+|\d+) to (?:0x[0-9a-fA-F]+|\d+)\)$"
)
_APPLIED_SUMMARY_LINE_RE = re.compile(
    r"^Transaction logs applied:\s+(?P<names>.+?)\.\s+"
    r"Sequence numbers have been updated to 0x[0-9a-fA-F]+\.\s+"
    r"New Checksum:\s+0x[0-9a-fA-F]+\.?$"
)


def fixed_hive_copy_name(artifact_type: str) -> str:
    """Return the fixed neutral filename used for private copies of a hive."""
    return FIXED_AMCACHE_COPY_NAME if artifact_type == "amcache" else FIXED_REGISTRY_COPY_NAME


def _is_windows() -> bool:
    return sys.platform == "win32"


def mkdir_private(path: Path) -> None:
    """Create a private per-run directory; owner-only (0o700) on POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.mkdir(mode=0o700, exist_ok=False)
    if sys.platform != "win32":
        os.chmod(path, 0o700)


def open_private_create(path: Path) -> BinaryIO:
    """Create a new private file exclusively; mode 0o600 on POSIX.

    On Windows ACLs are left inherited from the work directory.
    """
    if sys.platform == "win32":
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags)
        return os.fdopen(fd, "wb")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except BaseException:
        os.close(fd)
        raise
    return os.fdopen(fd, "wb")


def _private_root_present(path: Path) -> bool:
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


def remove_private_dir(
    path: Path,
    *,
    attempts: int = _CLEANUP_ATTEMPTS,
    delay_seconds: float = _CLEANUP_DELAY_SECONDS,
) -> str | None:
    """Delete a private directory with brief retries; return an error reason if it remains."""
    if not _private_root_present(path):
        return None
    last_error: OSError | None = None
    for attempt in range(max(1, attempts)):
        try:
            shutil.rmtree(path)
        except OSError as exc:
            last_error = exc
        if not _private_root_present(path):
            return None
        if attempt + 1 < attempts:
            time.sleep(delay_seconds)
    if not _private_root_present(path):
        return None
    reason = str(last_error) if last_error is not None else "files remained after removal"
    logger.warning(
        "Failed to delete private copy: %s",
        sanitize_private_text(reason, build_path_replacements([(path, PRIVATE_COPY_MARKER)])),
    )
    return reason


def pre_copy_path_replacements(
    work_dir: Path,
    artifact_type: str,
    public_source: str,
    extra_dirs: Sequence[Path] = (),
) -> dict[str, str]:
    """Replacements usable even when prepare_hive_copy fails before returning HiveCopy."""
    hive_name = fixed_hive_copy_name(artifact_type)
    hive_path = work_dir / hive_name
    pairs: list[tuple[Path, str]] = [
        (work_dir / f"{hive_name}.LOG1", PRIVATE_COPY_MARKER),
        (work_dir / f"{hive_name}.LOG2", PRIVATE_COPY_MARKER),
        (hive_path, public_source),
        (work_dir, PRIVATE_COPY_MARKER),
        *((directory, PRIVATE_COPY_MARKER) for directory in extra_dirs),
    ]
    return build_path_replacements(pairs)


@dataclass(frozen=True)
class CopiedTransactionLog:
    """One vetted transaction log copied beside a private hive copy."""

    source_path: Path
    copy_path: Path
    size_bytes: int
    sha256_before: str

    def metadata(self) -> dict[str, Any]:
        return {
            "path": str(self.source_path),
            "size_bytes": self.size_bytes,
            "sha256": self.sha256_before,
        }


@dataclass(frozen=True)
class HiveCopy:
    """Private directory holding a copied hive and any vetted transaction logs."""

    work_dir: Path
    hive_path: Path
    hive_copy_sha256: str
    verified_hive_dir: Path
    logs: tuple[CopiedTransactionLog, ...]
    warnings: tuple[str, ...]
    rejected_candidates: bool

    def log_metadata(self) -> list[dict[str, Any]]:
        return [log.metadata() for log in self.logs]

    def remove_copied_logs(self) -> None:
        """Delete copied .LOG1/.LOG2 files so a fallback run sees only the hive copy."""
        for log in self.logs:
            log.copy_path.unlink(missing_ok=True)

    def path_replacements(
        self,
        public_hive: str | Path,
        extra_dirs: Sequence[Path] = (),
    ) -> dict[str, str]:
        """Map private copy paths back to public evidence paths or a neutral marker."""
        pairs: list[tuple[Path, str]] = [
            *((log.copy_path, str(log.source_path)) for log in self.logs),
            (self.hive_path, str(public_hive)),
            (self.work_dir, PRIVATE_COPY_MARKER),
            *((directory, PRIVATE_COPY_MARKER) for directory in extra_dirs),
        ]
        return build_path_replacements(pairs)

    def csv_hive_path_pairs(self, public_hive: str) -> tuple[tuple[str, str], ...]:
        """Return (private_path, public_hive) prefix pairs for CSV source-path rewriting."""
        raw: list[tuple[str, str]] = []
        seen: set[str] = set()
        candidates = [self.hive_path]
        try:
            candidates.append(self.hive_path.resolve())
        except OSError:
            pass
        for candidate in candidates:
            for text in path_spellings(str(candidate)):
                if text and text not in seen:
                    seen.add(text)
                    raw.append((text, public_hive))
        raw.sort(key=lambda item: len(item[0]), reverse=True)
        return tuple(raw)

    def cleanup(self) -> str | None:
        return remove_private_dir(self.work_dir)


def _stat_is_reparse_or_link(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    if int(getattr(st, "st_file_attributes", 0)) & _FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    return int(getattr(st, "st_reparse_tag", 0)) != 0


def _entry_is_link_or_reparse(entry: os.DirEntry[str], st: os.stat_result) -> bool:
    if entry.is_symlink() or bool(getattr(entry, "is_junction", lambda: False)()):
        return True
    return _stat_is_reparse_or_link(st)


def _check_plain_regular(path: Path, *, require_single_link: bool) -> os.stat_result:
    """Verify without following links that ``path`` is a plain regular file."""
    st = os.lstat(path)
    if _stat_is_reparse_or_link(st):
        raise ValueError(f"symbolic link, junction, or reparse point: {path.name}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"not a regular file: {path.name}")
    if require_single_link and st.st_nlink != 1:
        raise ValueError(f"hard link (link count {st.st_nlink}): {path.name}")
    return st


def _resolved_roots(roots: tuple[Path, ...]) -> tuple[Path, ...]:
    resolved: list[Path] = []
    for root in roots:
        try:
            resolved.append(root.resolve())
        except OSError:
            continue
    return tuple(resolved)


def _verify_open_handle(
    handle: BinaryIO,
    path: Path,
    lstat_before: os.stat_result,
    *,
    evidence_roots: tuple[Path, ...],
    expected_dir: Path | None = None,
    require_single_link: bool = False,
) -> Path:
    """Verify an opened handle is a plain regular file inside evidence roots.

    On Windows, queries the handle's final path (GetFinalPathNameByHandleW via
    pinned_files.final_path) and requires it to remain under ``evidence_roots``
    and, for logs, in ``expected_dir``. On POSIX, compares the open descriptor's
    (st_dev, st_ino) against os.lstat of the expected path; ancestor directory
    replacement during a run is not fully prevented on POSIX.
    """
    fst = os.fstat(handle.fileno())
    if not stat.S_ISREG(fst.st_mode):
        raise ValueError(f"not a regular file: {path.name}")
    if require_single_link and fst.st_nlink != 1:
        raise ValueError(f"hard link (link count {fst.st_nlink}): {path.name}")
    roots = _resolved_roots(evidence_roots)
    if _is_windows():
        return _verify_windows_final_path(handle, path, roots, expected_dir)
    return _verify_posix_open_path(path, fst, lstat_before, roots, expected_dir)


def _verify_windows_final_path(
    handle: BinaryIO,
    path: Path,
    roots: tuple[Path, ...],
    expected_dir: Path | None,
) -> Path:
    from myirteam_common.pinned_files import final_path

    actual = final_path(handle, path)
    if is_network_path(str(actual)) and not _lexically_under(str(actual), roots):
        raise ValueError(f"opened file resolved to a network path outside evidence roots: {path.name}")
    if not is_under_roots(actual, roots):
        raise ValueError(f"opened file resolved outside configured evidence roots: {path.name}")
    resolved_actual = actual.resolve()
    if expected_dir is not None and resolved_actual.parent != expected_dir:
        raise ValueError(f"opened transaction log resolved outside the hive directory: {path.name}")
    return resolved_actual


def _verify_posix_open_path(
    path: Path,
    fst: os.stat_result,
    lstat_before: os.stat_result,
    roots: tuple[Path, ...],
    expected_dir: Path | None,
) -> Path:
    # POSIX O_NOFOLLOW + fstat/lstat (st_dev, st_ino) confirms the opened file
    # matches the expected path without following a final-component symlink;
    # ancestor directory replacement during a run is not fully prevented.
    lst_after = os.lstat(path)
    if _stat_is_reparse_or_link(lst_after):
        raise ValueError(f"symbolic link, junction, or reparse point: {path.name}")
    opened_id = (fst.st_dev, fst.st_ino)
    if opened_id != (lstat_before.st_dev, lstat_before.st_ino) or opened_id != (
        lst_after.st_dev,
        lst_after.st_ino,
    ):
        raise ValueError(f"file identity changed while opening: {path.name}")
    if not is_under_roots(path, roots):
        raise ValueError(f"opened file resolved outside configured evidence roots: {path.name}")
    resolved_path = path.resolve()
    if expected_dir is not None and resolved_path.parent != expected_dir:
        raise ValueError(f"opened transaction log resolved outside the hive directory: {path.name}")
    return resolved_path


def _hash_bounded_no_follow(
    path: Path,
    max_bytes: int,
    *,
    evidence_roots: tuple[Path, ...],
    expected_dir: Path | None = None,
    require_single_link: bool = False,
) -> tuple[int, str]:
    """Hash a regular file without following links, bounded by ``max_bytes``."""
    from myirteam_common.pinned_files import open_shared_read

    lstat_before = _check_plain_regular(path, require_single_link=require_single_link)
    digest = hashlib.sha256()
    total = 0
    with open_shared_read(path) as handle:
        _verify_open_handle(
            handle,
            path,
            lstat_before,
            evidence_roots=evidence_roots,
            expected_dir=expected_dir,
            require_single_link=require_single_link,
        )
        while True:
            chunk = handle.read(_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"size exceeds limit ({max_bytes} bytes): {path.name}")
            digest.update(chunk)
    return total, digest.hexdigest()


def _copy_bounded_no_follow(
    source: Path,
    destination: Path,
    max_bytes: int,
    *,
    evidence_roots: tuple[Path, ...],
    expected_dir: Path | None = None,
    require_single_link: bool = False,
) -> tuple[int, Path]:
    """Stream a regular file to a new private destination without following links."""
    from myirteam_common.pinned_files import open_shared_read

    lstat_before = _check_plain_regular(source, require_single_link=require_single_link)
    written = 0
    with open_shared_read(source) as src:
        verified_path = _verify_open_handle(
            src,
            source,
            lstat_before,
            evidence_roots=evidence_roots,
            expected_dir=expected_dir,
            require_single_link=require_single_link,
        )
        with open_private_create(destination) as dst:
            while True:
                chunk = src.read(_CHUNK_BYTES)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_bytes:
                    raise ValueError(f"size exceeds limit ({max_bytes} bytes): {source.name}")
                dst.write(chunk)
    return written, verified_path


def _discover_log_candidates(
    source: Path,
) -> tuple[dict[str, list[os.DirEntry[str]]], str | None]:
    """Scan ``source.parent`` without following links and group .LOG1/.LOG2 matches."""
    wanted = {f"{source.name}{suffix}".casefold(): suffix for suffix in _LOG_SLOTS}
    grouped: dict[str, list[os.DirEntry[str]]] = {suffix: [] for suffix in _LOG_SLOTS}
    try:
        with os.scandir(source.parent) as scan:
            for entry in scan:
                suffix = wanted.get(entry.name.casefold())
                if suffix is not None:
                    grouped[suffix].append(entry)
    except OSError as exc:
        return grouped, f"Could not scan {source.parent.name} for transaction logs: {exc}."
    return grouped, None


def _check_log_candidate(entry: os.DirEntry[str], max_bytes: int) -> tuple[str, str | None]:
    """Check a directory entry without following links: accept, ignore (empty), or reject."""
    entry_path = Path(entry.path)
    try:
        st = os.lstat(entry_path)
    except OSError as exc:
        return "reject", f"Skipped transaction log {entry.name}: could not stat ({exc})."
    if _entry_is_link_or_reparse(entry, st):
        return (
            "reject",
            f"Skipped transaction log {entry.name}: symbolic link, junction, or reparse point.",
        )
    if not stat.S_ISREG(st.st_mode):
        return "reject", f"Skipped transaction log {entry.name}: not a regular file."
    if st.st_nlink != 1:
        return (
            "reject",
            f"Skipped transaction log {entry.name}: hard link (link count {st.st_nlink}).",
        )
    if st.st_size == 0:
        return "ignore", None
    if st.st_size > max_bytes:
        return (
            "reject",
            f"Skipped transaction log {entry.name}: size {st.st_size} bytes exceeds limit ({max_bytes} bytes).",
        )
    return "accept", None


def _vet_and_copy_log(
    entry: os.DirEntry[str],
    destination: Path,
    max_bytes: int,
    *,
    evidence_roots: tuple[Path, ...],
    expected_dir: Path,
    replacements: dict[str, str],
) -> tuple[CopiedTransactionLog | None, str | None, bool]:
    """Vet one candidate log, hash original before copying, copy, and verify copy hash."""
    decision, reason = _check_log_candidate(entry, max_bytes)
    if decision == "ignore":
        return None, None, False
    if decision == "reject":
        return None, sanitize_private_text(reason, replacements), True
    entry_path = Path(entry.path)
    log_replacements = build_path_replacements([(destination, str(entry_path))])
    merged = dict(
        sorted(
            {**replacements, **log_replacements}.items(),
            key=lambda item: len(item[0]),
            reverse=True,
        )
    )
    try:
        original_size, original_sha256 = _hash_bounded_no_follow(
            entry_path,
            max_bytes,
            evidence_roots=evidence_roots,
            expected_dir=expected_dir,
            require_single_link=True,
        )
    except (OSError, ValueError) as exc:
        return None, sanitize_private_text(f"Skipped transaction log {entry.name}: {exc}.", merged), True
    if original_size == 0:
        return None, None, False
    return _copy_verified_log(
        entry_path, destination, max_bytes, evidence_roots, expected_dir,
        merged, original_size, original_sha256,
    )


def _copy_verified_log(
    entry_path: Path, destination: Path, max_bytes: int,
    evidence_roots: tuple[Path, ...], expected_dir: Path,
    replacements: dict[str, str], original_size: int, original_sha256: str,
) -> tuple[CopiedTransactionLog | None, str | None, bool]:
    """Copy an already-vetted log and verify its bytes against the original hash."""
    try:
        _copy_bounded_no_follow(
            entry_path,
            destination,
            max_bytes,
            evidence_roots=evidence_roots,
            expected_dir=expected_dir,
            require_single_link=True,
        )
        copy_sha256 = sha256_file(destination)
    except (OSError, ValueError) as exc:
        destination.unlink(missing_ok=True)
        return None, sanitize_private_text(f"Skipped transaction log {entry_path.name}: {exc}.", replacements), True
    if copy_sha256 != original_sha256:
        destination.unlink(missing_ok=True)
        return (
            None,
            sanitize_private_text(
                f"Dropped transaction log {entry_path.name}: copy SHA-256 did not match original.",
                replacements,
            ),
            True,
        )
    return (
        CopiedTransactionLog(
            source_path=entry_path,
            copy_path=destination,
            size_bytes=original_size,
            sha256_before=original_sha256,
        ),
        None,
        False,
    )


def _copy_log_candidates(
    source: Path, cfg: Config, copy_dir: Path, hive_name: str,
    verified_hive_dir: Path, replacements: dict[str, str],
) -> tuple[list[CopiedTransactionLog], list[str], bool]:
    """Discover, vet and copy the two optional log slots."""
    grouped, scan_warning = _discover_log_candidates(source)
    warnings: list[str] = [sanitize_private_text(scan_warning, replacements)] if scan_warning else []
    accepted: list[CopiedTransactionLog] = []
    rejected = False
    for suffix in _LOG_SLOTS:
        entries = grouped[suffix]
        if not entries:
            continue
        if len(entries) > 1:
            names = ", ".join(sorted(entry.name for entry in entries))
            warnings.append(
                sanitize_private_text(
                    f"Skipped ambiguous transaction log candidates ({names}): "
                    "multiple entries differ only by case.",
                    replacements,
                )
            )
            rejected = True
            continue
        copied, warning, was_rejected = _vet_and_copy_log(
            entries[0],
            copy_dir / f"{hive_name}{suffix}",
            cfg.max_file_bytes,
            evidence_roots=cfg.evidence_roots,
            expected_dir=verified_hive_dir,
            replacements=replacements,
        )
        if warning:
            warnings.append(warning)
        if was_rejected:
            rejected = True
        if copied is not None:
            accepted.append(copied)
    return accepted, warnings, rejected


def prepare_hive_copy(
    source: Path,
    cfg: Config,
    *,
    artifact_type: str = "registry",
    work_dir: Path | None = None,
    public_source: str | None = None,
) -> HiveCopy:
    """Copy a Registry hive or Amcache.hve and vetted .LOG1/.LOG2 files to a private folder."""
    copy_dir = work_dir or (cfg.work_dir / ("hive_copy_" + uuid.uuid4().hex))
    public_label = public_source or str(source)
    hive_name = fixed_hive_copy_name(artifact_type)
    replacements = pre_copy_path_replacements(copy_dir, artifact_type, public_label)
    try:
        mkdir_private(copy_dir)
        hive_dest = copy_dir / hive_name
        # Keep the hive itself without a link-count requirement (matching main):
        # operators may hard-link collected hives, whereas auto-discovered sibling
        # .LOG1/.LOG2 candidates require st_nlink == 1.
        _, verified_hive_path = _copy_bounded_no_follow(
            source,
            hive_dest,
            cfg.max_file_bytes,
            evidence_roots=cfg.evidence_roots,
            require_single_link=False,
        )
        hive_copy_sha256 = sha256_file(hive_dest)

        accepted, warnings, rejected = _copy_log_candidates(
            source, cfg, copy_dir, hive_name, verified_hive_path.parent, replacements
        )
        return HiveCopy(
            work_dir=copy_dir,
            hive_path=hive_dest,
            hive_copy_sha256=hive_copy_sha256,
            verified_hive_dir=verified_hive_path.parent,
            logs=tuple(accepted),
            warnings=tuple(warnings),
            rejected_candidates=rejected,
        )
    except BaseException:
        remove_private_dir(copy_dir)
        raise


def verify_original_logs_unchanged(
    logs: tuple[CopiedTransactionLog, ...],
    max_bytes: int,
    *,
    evidence_roots: tuple[Path, ...],
    expected_dir: Path,
) -> list[str]:
    """Re-hash each original transaction log after analysis and report changes."""
    warnings: list[str] = []
    for log in logs:
        try:
            _, after = _hash_bounded_no_follow(
                log.source_path,
                max_bytes,
                evidence_roots=evidence_roots,
                expected_dir=expected_dir,
                require_single_link=True,
            )
        except (OSError, ValueError) as exc:
            warnings.append(
                f"Original transaction log {log.source_path.name} could not be verified after analysis: {exc}."
            )
        else:
            if after != log.sha256_before:
                warnings.append(
                    f"Original transaction log {log.source_path.name} changed during analysis."
                )
    return warnings


def _preamble(stdout: str, stderr: str, copy_path: Path | None) -> list[str]:
    """Read only the first anchored parser preamble, never hive-derived output."""
    if copy_path is None:
        return []
    amcache = copy_path.name == FIXED_AMCACHE_COPY_NAME
    expected = str(copy_path).replace("\\", "/").casefold()
    for stream in (stdout,):
        lines = iter(stream.splitlines())
        for line in lines:
            if amcache:
                anchor = line == "Amcache data found: registry hive (Amcache.hve)"
            else:
                anchor = line.startswith("Processing hive ")
            if not anchor:
                continue
            if not amcache and line[16:].replace("\\", "/").casefold() != expected:
                return []
            first = next(lines, "")
            if amcache and first == "":
                first = next(lines, "")
            result: list[str] = []
            while first and _preamble_line(first, copy_path, amcache):
                result.append(first)
                first = next(lines, "")
            return result
    return []


def _preamble_line(line: str, copy_path: Path, amcache: bool) -> bool:
    entry = _APPLIED_ENTRY_LINE_RE.fullmatch(line)
    if entry:
        return entry.group("name") in {copy_path.name + ".LOG1", copy_path.name + ".LOG2"}
    if _APPLIED_SUMMARY_LINE_RE.fullmatch(line) or line == _BAD_TRANSACTION_LOG_LINE:
        return True
    if not amcache:
        prefix = "There was an error processing " + str(copy_path) + ": "
        return line.replace("\\", "/").casefold().startswith(prefix.replace("\\", "/").casefold())
    return bool(re.fullmatch(
        r"hbin header incorrect at absolute offset 0x[0-9a-fA-F]+!!! Percent done: \d+(?:\.\d+)?%"
        r"|Extra, non-zero data found beyond hive length! Check for erroneous data starting at 0x[0-9a-fA-F]+!",
        line,
    ))


def console_reports_bad_transaction_log(
    stdout: str, stderr: str, copy_path: Path | None = None,
) -> bool:
    """Recognize the exact bad-signature line only in the parser preamble."""
    return _BAD_TRANSACTION_LOG_LINE in _preamble(stdout, stderr, copy_path)


def console_applied_transaction_logs(
    stdout: str, stderr: str, copied_logs: Sequence[CopiedTransactionLog | str],
    copy_path: Path | None = None,
) -> bool:
    """Require a complete copied-name summary and positive entry count in the preamble."""
    names = {item.copy_path.name if isinstance(item, CopiedTransactionLog) else item for item in copied_logs}
    positive = summary = False
    for line in _preamble(stdout, stderr, copy_path):
        entry = _APPLIED_ENTRY_LINE_RE.fullmatch(line)
        if entry and entry.group("name") in names and int(entry.group("count")) > 0:
            positive = True
        match = _APPLIED_SUMMARY_LINE_RE.fullmatch(line)
        if match:
            reported = [part.strip() for part in match.group("names").split(",")]
            summary = summary or (set(reported) == names and len(reported) == len(names))
    return bool(names) and positive and summary


def dirty_hive_warning(
    source_name: str,
    hive_sequences: tuple[int, int] | None,
    *,
    logs_requested: bool,
    logs_applied: bool,
    logs_fallback_skipped: bool,
    rejected_candidates: bool,
) -> str | None:
    """Return a warning for a dirty hive unless transaction log replay was confirmed."""
    if not hive_sequences or hive_sequences[0] == hive_sequences[1] or logs_applied:
        return None
    dirty = f"The hive is dirty (sequence numbers {hive_sequences[0]} and {hive_sequences[1]})"
    if logs_fallback_skipped:
        return (
            f"{dirty} and its transaction logs could not be replayed and were skipped; "
            "rows may miss the most recent writes."
        )
    if logs_requested:
        return (
            f"{dirty} and transaction logs were provided, but the parser did not confirm "
            "that they were applied; rows may miss the most recent writes."
        )
    if rejected_candidates:
        return (
            f"{dirty} and candidate {source_name}.LOG1/.LOG2 files were skipped; "
            "rows may miss the most recent writes."
        )
    return (
        f"{dirty} and no usable {source_name}.LOG1/.LOG2 file was found; "
        "rows may miss the most recent writes."
    )

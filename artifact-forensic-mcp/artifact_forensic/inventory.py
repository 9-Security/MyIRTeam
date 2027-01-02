"""Read-only inventory of evidence folders and ZIP archives."""

from __future__ import annotations

import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from artifact_forensic.binary import sha256_file
from artifact_forensic.common import utc_now
from artifact_forensic.config import Config
from artifact_forensic.limits import (
    ARCHIVE_COVERAGE_TYPES,
    ARCHIVE_RATIO_CHECK_MIN_BYTES,
    MAX_ARCHIVE_COMPRESSION_RATIO,
    MAX_ARCHIVE_MEMBERS,
    MAX_INVENTORY_FILES,
    MAX_INVENTORY_HASH_BYTES,
    MAX_TEXT_FIELD,
)
from artifact_forensic.selection import next_offset, validate_row_selection
from artifact_forensic.zipguard import open_bounded_zip
from artifact_forensic.zipnames import zip_member_name
from artifact_forensic.paths import (
    archive_member_candidate_types,
    is_under_roots,
    normalize_archive_member,
    validate_archive_file,
    validate_bounded_count,
    validate_evidence_path,
    zip_info_is_symlink,
    is_link_or_junction,
)


def _folder_artifact_coverage(candidate_counts: dict[str, int], incomplete: bool) -> dict[str, Any]:
    """Per-type PRESENT/NOT_OBSERVED from the names of every discovered file. When
    some entries could not be examined (unreadable, links, outside the evidence
    roots), absence cannot be established, so an absent type is NOT_DETERMINED."""
    absent = "NOT_DETERMINED" if incomplete else "NOT_OBSERVED"
    return {
        artifact_type: {
            "collection_status": "PRESENT" if candidate_counts.get(artifact_type, 0) else absent,
            "candidate_count": candidate_counts.get(artifact_type, 0),
            "parse_status": "NOT_ATTEMPTED",
        }
        for artifact_type in ARCHIVE_COVERAGE_TYPES
    }


def inventory_evidence_path_impl(
    cfg: Config,
    input_path: str,
    recursive: bool = True,
    include_sha256: bool = True,
    max_files: int = 1000,
    file_offset: int = 0,
    name_contains_any: list[str] | None = None,
) -> dict[str, Any]:
    """Build a bounded, deterministic manifest without invoking external tools.

    Counts and coverage describe every discovered file. The returned list keeps files whose
    relative path contains any of ``name_contains_any`` and skips the first ``file_offset``.
    """
    try:
        source = validate_evidence_path(input_path, cfg)
        file_limit = validate_bounded_count(
            max_files,
            name="max_files",
            maximum=MAX_INVENTORY_FILES,
        )
        selection = validate_row_selection(
            file_offset,
            name_contains_any,
            None,
            offset_name="file_offset",
            terms_name="name_contains_any",
        )
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}

    candidates: list[Path] = []
    skipped_links = 0
    skipped_outside = 0
    # Entries that could not be examined are evidence gaps: count and report them.
    skipped_unreadable = 0
    if source.is_file():
        candidates = [source]
    elif not recursive:
        try:
            entries = list(source.iterdir())
        except OSError as exc:
            return {"error": f"could not list evidence folder: {exc}"}
        for item in entries:
            try:
                if is_link_or_junction(item):
                    skipped_links += 1
                    continue
                if not item.is_file():
                    continue
                resolved = item.resolve()
                if not is_under_roots(resolved, cfg.evidence_roots):
                    skipped_outside += 1
                    continue
                candidates.append(resolved)
            except OSError:
                skipped_unreadable += 1
                continue
    else:
        def count_walk_error(_error: OSError) -> None:
            nonlocal skipped_unreadable
            skipped_unreadable += 1

        for current, directory_names, file_names in os.walk(
            source, followlinks=False, onerror=count_walk_error
        ):
            current_path = Path(current)
            if not is_under_roots(current_path, cfg.evidence_roots):
                skipped_outside += 1
                directory_names[:] = []
                continue
            safe_directories: list[str] = []
            for name in directory_names:
                directory = current_path / name
                try:
                    if is_link_or_junction(directory):
                        skipped_links += 1
                        continue
                    if not is_under_roots(directory, cfg.evidence_roots):
                        skipped_outside += 1
                        continue
                    safe_directories.append(name)
                except OSError:
                    skipped_unreadable += 1
                    continue
            directory_names[:] = safe_directories
            for name in file_names:
                item = current_path / name
                try:
                    if item.is_symlink():
                        skipped_links += 1
                        continue
                    resolved = item.resolve()
                    if not is_under_roots(resolved, cfg.evidence_roots):
                        skipped_outside += 1
                        continue
                    if resolved.is_file():
                        candidates.append(resolved)
                except OSError:
                    skipped_unreadable += 1
                    continue
    # Name-based routing metadata over every discovered file, the same classification
    # as ZIP members, so a bounded file list cannot hide an artifact type.
    def relative_name(path: Path) -> str:
        return path.name if source.is_file() else path.relative_to(source).as_posix()

    candidate_types_by_path = {
        path: archive_member_candidate_types(relative_name(path)) for path in candidates
    }
    candidate_counts: dict[str, int] = {}
    for candidate_types in candidate_types_by_path.values():
        for artifact_type in candidate_types:
            candidate_counts[artifact_type] = candidate_counts.get(artifact_type, 0) + 1

    def listing_rank(path: Path) -> int:
        # Structured artifact candidates first, then executables, then other files.
        types = candidate_types_by_path[path]
        if any(artifact_type != "executable" for artifact_type in types):
            return 0
        return 1 if types else 2

    candidates.sort(key=lambda item: (listing_rank(item), str(item).lower()))
    def name_matches(path: Path) -> bool:
        # The returned relative_path uses the platform separator; accept either form.
        posix = relative_name(path)
        return selection.matches_text(posix) or selection.matches_text(posix.replace("/", "\\"))

    matching = [path for path in candidates if name_matches(path)]
    page = matching[selection.offset : selection.offset + file_limit]
    next_file_offset = next_offset(
        len(matching), selection.offset, len(page), selection.max_offset
    )

    records: list[dict[str, Any]] = []
    extension_counts: dict[str, int] = {}
    total_bytes = 0
    hashed_bytes = 0
    hash_budget_exhausted = False
    hash_errors = 0
    for path in page:
        try:
            stat = path.stat()
        except OSError:
            skipped_unreadable += 1
            continue
        size = stat.st_size
        total_bytes += size
        suffix = path.suffix.lower() or "[none]"
        extension_counts[suffix] = extension_counts.get(suffix, 0) + 1
        digest = None
        if include_sha256 and hashed_bytes + size <= MAX_INVENTORY_HASH_BYTES:
            try:
                digest = sha256_file(path)
                hashed_bytes += size
            except OSError:
                digest = None
                hash_errors += 1
        elif include_sha256:
            hash_budget_exhausted = True
        relative = path.name if source.is_file() else str(path.relative_to(source))
        candidate_types = candidate_types_by_path[path]
        records.append(
            {
                "relative_path": relative,
                "size_bytes": size,
                "modified_utc": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
                "extension": suffix,
                "sha256": digest,
                "candidate_artifact_types": candidate_types,
            }
        )

    warnings: list[str] = []
    if len(matching) > selection.offset + len(page):
        continuation = (
            f"; continue with file_offset={next_file_offset}" if next_file_offset is not None else ""
        )
        warnings.append(
            f"Inventory was truncated at max_files={file_limit}{continuation}."
        )
    if hash_budget_exhausted:
        warnings.append(
            f"SHA-256 hashing stopped at the {MAX_INVENTORY_HASH_BYTES}-byte safety budget."
        )
    if skipped_links:
        warnings.append(f"Skipped {skipped_links} symbolic-link entries.")
    if skipped_outside:
        warnings.append(f"Skipped {skipped_outside} entries resolving outside evidence roots.")
    if skipped_unreadable:
        warnings.append(
            f"Skipped {skipped_unreadable} entries that could not be read; the inventory is incomplete."
        )
    if hash_errors:
        warnings.append(f"SHA-256 could not be computed for {hash_errors} readable files.")
    evidence_digest = None
    if source.is_file() and include_sha256:
        # Reuse the record digest; a single file over the inventory hash budget is
        # still hashed for provenance (as before). A read failure leaves it None.
        evidence_digest = records[0]["sha256"] if records else None
        if evidence_digest is None:
            try:
                evidence_digest = sha256_file(source)
            except OSError:
                evidence_digest = None
    return {
        "schema_version": "1.0",
        "status": "DEGRADED" if warnings else "SUCCESS",
        "collected_at_utc": utc_now(),
        "analysis_mode": "offline_evidence_inventory",
        "input": {"path": str(source), "kind": "file" if source.is_file() else "directory"},
        "recursive": bool(recursive),
        "discovered_file_count": len(candidates),
        "matched_file_count": len(matching),
        "file_offset": selection.offset,
        "next_file_offset": next_file_offset,
        "file_filter": {"name_contains_any": list(selection.terms) or None},
        "returned_file_count": len(records),
        "returned_total_bytes": total_bytes,
        "hashed_bytes": hashed_bytes,
        "extension_counts": dict(sorted(extension_counts.items())),
        "artifact_candidate_counts": dict(sorted(candidate_counts.items())),
        # Counts cover every discovered file; only entries that were never examined
        # leave a type's absence undetermined.
        "artifact_coverage": _folder_artifact_coverage(
            candidate_counts, bool(skipped_unreadable or skipped_outside or skipped_links)
        ),
        "file_order": "artifact candidates first, then executables, then other files; path order within each",
        "files": records,
        "truncated": len(matching) > selection.offset + len(page),
        "skipped_unreadable_count": skipped_unreadable,
        "warnings": warnings,
        "note": "; ".join(warnings) if warnings else None,
        "provenance": {
            "tool_name": "artifact-forensic-inventory",
            "tool_version": "1.0.0",
            "evidence_digest": evidence_digest,
            "source_folder": str(source.parent if source.is_file() else source),
            "analyzed_copy": False,
        },
    }


def inventory_archive_members_impl(
    cfg: Config,
    archive_path: str,
    max_members: int = 1000,
    include_sha256: bool = True,
    member_offset: int = 0,
    name_contains_any: list[str] | None = None,
    candidate_type: str | None = None,
) -> dict[str, Any]:
    """Inventory ZIP metadata without extracting or reading member contents.

    Counts and coverage describe every member. The returned list keeps members whose
    path contains any of ``name_contains_any`` and whose candidate types include
    ``candidate_type``, skipping the first ``member_offset`` of them.
    """
    try:
        source = validate_archive_file(archive_path, cfg)
        member_limit = validate_bounded_count(
            max_members,
            name="max_members",
            maximum=MAX_ARCHIVE_MEMBERS,
        )
        selection = validate_row_selection(
            member_offset,
            name_contains_any,
            None,
            offset_name="member_offset",
            terms_name="name_contains_any",
            max_offset=MAX_ARCHIVE_MEMBERS,
        )
        wanted_type = None
        if candidate_type is not None:
            allowed_types = (*ARCHIVE_COVERAGE_TYPES, "registry_log")
            wanted_type = str(candidate_type).strip().lower()
            if wanted_type not in allowed_types:
                raise ValueError(f"candidate_type must be one of: {', '.join(allowed_types)}")
        archive_digest_before = sha256_file(source) if include_sha256 else None
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}

    try:
        with open_bounded_zip(source, max_members=MAX_ARCHIVE_MEMBERS) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ARCHIVE_MEMBERS:
                return {
                    "error": (
                        f"archive contains {len(infos)} members, above the "
                        f"{MAX_ARCHIVE_MEMBERS}-member safety limit."
                    )
                }

            # The same name and folder decision on every OS (zipnames.py).
            member_names = [zip_member_name(info) for info in infos]
            normalized_name_counts: dict[str, int] = {}
            for member_name, _ in member_names:
                try:
                    normalized_name = normalize_archive_member(member_name)
                except ValueError:
                    continue
                normalized_name_counts[normalized_name] = (
                    normalized_name_counts.get(normalized_name, 0) + 1
                )

            records: list[dict[str, Any]] = []
            matched_member_count = 0
            candidate_counts: dict[str, int] = {}
            eligible_candidate_counts: dict[str, int] = {}
            unsafe_member_count = 0
            encrypted_member_count = 0
            symlink_member_count = 0
            oversized_member_count = 0
            high_ratio_member_count = 0
            total_uncompressed_bytes = 0
            total_compressed_bytes = 0
            for info, (member_name, is_directory) in zip(infos, member_names, strict=True):
                total_uncompressed_bytes += info.file_size
                total_compressed_bytes += info.compress_size
                try:
                    normalized = normalize_archive_member(member_name)
                    safe_path = True
                except ValueError:
                    normalized = member_name.replace("\\", "/")[:MAX_TEXT_FIELD]
                    safe_path = False
                    unsafe_member_count += 1
                encrypted = bool(info.flag_bits & 0x1)
                if encrypted:
                    encrypted_member_count += 1
                is_symlink = zip_info_is_symlink(info)
                if is_symlink:
                    symlink_member_count += 1
                oversized = info.file_size > cfg.max_archive_member_bytes
                if oversized:
                    oversized_member_count += 1
                ratio = info.file_size / max(info.compress_size, 1)
                high_ratio = info.file_size > ARCHIVE_RATIO_CHECK_MIN_BYTES and ratio > MAX_ARCHIVE_COMPRESSION_RATIO
                if high_ratio:
                    high_ratio_member_count += 1
                duplicate_name = safe_path and normalized_name_counts.get(normalized, 0) > 1
                candidate_types = archive_member_candidate_types(normalized) if safe_path else []
                parse_eligible = (
                    safe_path
                    and not is_directory
                    and not is_symlink
                    and not encrypted
                    and not duplicate_name
                    and not oversized
                    and not high_ratio
                )
                for artifact_type in candidate_types:
                    candidate_counts[artifact_type] = candidate_counts.get(artifact_type, 0) + 1
                    if parse_eligible:
                        eligible_candidate_counts[artifact_type] = (
                            eligible_candidate_counts.get(artifact_type, 0) + 1
                        )
                if not selection.matches_text(normalized) or (
                    wanted_type is not None and wanted_type not in candidate_types
                ):
                    continue
                matched_member_count += 1
                if matched_member_count > selection.offset and len(records) < member_limit:
                    records.append(
                        {
                            "member_path": normalized,
                            "size_bytes": info.file_size,
                            "compressed_size_bytes": info.compress_size,
                            "compression_ratio": round(ratio, 2),
                            "crc32": f"{info.CRC:08x}",
                            "is_directory": is_directory,
                            "is_symlink": is_symlink,
                            "encrypted": encrypted,
                            "safe_path": safe_path,
                            "duplicate_name": duplicate_name,
                            "oversized": oversized,
                            "high_compression_ratio": high_ratio,
                            "parse_eligible": parse_eligible,
                            "candidate_artifact_types": candidate_types,
                        }
                    )
    except (OSError, zipfile.BadZipFile, RuntimeError, ValueError) as exc:
        return {"error": f"could not inventory ZIP: {exc}"}

    try:
        archive_digest_after = sha256_file(source) if include_sha256 else None
    except OSError as exc:
        return {"error": f"could not re-hash ZIP after inventory: {exc}"}

    warnings: list[str] = []
    next_member_offset = next_offset(
        matched_member_count, selection.offset, len(records), MAX_ARCHIVE_MEMBERS
    )
    if next_member_offset is not None:
        warnings.append(
            f"Archive inventory was truncated at max_members={member_limit}; "
            f"continue with member_offset={next_member_offset}."
        )
    if unsafe_member_count:
        warnings.append(f"Archive contains {unsafe_member_count} unsafe member path(s).")
    if encrypted_member_count:
        warnings.append(f"Archive contains {encrypted_member_count} encrypted member(s).")
    duplicate_member_count = sum(
        count for count in normalized_name_counts.values() if count > 1
    )
    if duplicate_member_count:
        warnings.append(f"Archive contains {duplicate_member_count} duplicate-name member(s).")
    if symlink_member_count:
        warnings.append(f"Archive contains {symlink_member_count} symbolic-link member(s).")
    if oversized_member_count:
        warnings.append(
            f"Archive contains {oversized_member_count} member(s) above the configured size limit."
        )
    if high_ratio_member_count:
        warnings.append(
            f"Archive contains {high_ratio_member_count} member(s) above the compression-ratio limit."
        )
    if include_sha256 and archive_digest_before != archive_digest_after:
        warnings.append("The source archive changed during inventory.")
    artifact_coverage = {
        artifact_type: {
            "collection_status": (
                "PRESENT" if candidate_counts.get(artifact_type, 0) else "NOT_OBSERVED"
            ),
            "candidate_count": candidate_counts.get(artifact_type, 0),
            "parse_eligible_count": eligible_candidate_counts.get(artifact_type, 0),
            "blocked_candidate_count": (
                candidate_counts.get(artifact_type, 0)
                - eligible_candidate_counts.get(artifact_type, 0)
            ),
            "parse_status": "NOT_ATTEMPTED",
        }
        for artifact_type in ARCHIVE_COVERAGE_TYPES
    }
    return {
        "schema_version": "1.0",
        "status": "DEGRADED" if warnings else "SUCCESS",
        "collected_at_utc": utc_now(),
        "analysis_mode": "offline_zip_member_inventory",
        "input": {
            "path": str(source),
            "size_bytes": source.stat().st_size,
            "sha256_before": archive_digest_before,
            "sha256_after": archive_digest_after,
        },
        "member_count": len(infos),
        "matched_member_count": matched_member_count,
        "member_offset": selection.offset,
        "next_member_offset": next_member_offset,
        "member_filter": {
            "name_contains_any": list(selection.terms) or None,
            "candidate_type": wanted_type,
        },
        "returned_member_count": len(records),
        "total_uncompressed_bytes": total_uncompressed_bytes,
        "total_compressed_bytes": total_compressed_bytes,
        "unsafe_member_count": unsafe_member_count,
        "encrypted_member_count": encrypted_member_count,
        "duplicate_member_count": duplicate_member_count,
        "symlink_member_count": symlink_member_count,
        "oversized_member_count": oversized_member_count,
        "high_ratio_member_count": high_ratio_member_count,
        "artifact_candidate_counts": dict(sorted(candidate_counts.items())),
        "artifact_coverage": artifact_coverage,
        "members": records,
        "truncated": matched_member_count > selection.offset + len(records),
        "warnings": warnings,
        "note": "; ".join(warnings) if warnings else None,
        "disclaimer": (
            "Artifact types are inferred from member names for routing only. Inventory does not "
            "validate member contents or establish collection completeness."
        ),
        "provenance": {
            "tool_name": "artifact-forensic-archive-inventory",
            "tool_version": "1.0.0",
            "evidence_digest": archive_digest_before,
            "source_archive": str(source),
            "analyzed_copy": False,
        },
    }

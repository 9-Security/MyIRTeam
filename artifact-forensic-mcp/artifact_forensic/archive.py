"""Bounded extraction of ZIP members into isolated analysis copies."""

from __future__ import annotations

import hashlib
import shutil
import uuid
import zipfile
from dataclasses import replace
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from artifact_forensic.binary import inspect_binary_file_impl, sha256_file
from artifact_forensic.config import Config
from artifact_forensic.limits import (
    MAX_ARCHIVE_COMPANION_MEMBERS,
    MAX_ARCHIVE_MEMBERS,
    MAX_TEXT_FIELD,
)
from artifact_forensic.zipguard import open_bounded_zip
from artifact_forensic.paths import (
    archive_member_candidate_types,
    normalize_archive_member,
    select_zip_member,
    validate_archive_file,
)


def _replace_text_paths(value: Any, replacements: dict[str, str]) -> Any:
    """Remove internal temporary paths from a nested response."""
    if isinstance(value, str):
        result = value
        for original, replacement_text in replacements.items():
            result = result.replace(original, replacement_text)
        return result
    if isinstance(value, list):
        return [_replace_text_paths(item, replacements) for item in value]
    if isinstance(value, dict):
        return {
            key: _replace_text_paths(item, replacements)
            for key, item in value.items()
        }
    return value


def validate_archive_companion_paths(
    primary_member: str,
    companion_member_paths: list[str] | None,
) -> list[str]:
    """Allow only adjacent transaction logs for one selected Registry hive or Amcache.hve."""
    companions = list(companion_member_paths or [])
    if len(companions) > MAX_ARCHIVE_COMPANION_MEMBERS:
        raise ValueError(
            f"companion_member_paths accepts at most {MAX_ARCHIVE_COMPANION_MEMBERS} entries."
        )
    primary = PurePosixPath(primary_member)
    allowed_names = {
        f"{primary.name}.LOG1".casefold(),
        f"{primary.name}.LOG2".casefold(),
    }
    normalized: list[str] = []
    seen: set[str] = set()
    for value in companions:
        candidate = normalize_archive_member(value)
        pure = PurePosixPath(candidate)
        if pure.parent != primary.parent or pure.name.casefold() not in allowed_names:
            raise ValueError(
                "Companions must be the selected Registry hive's or Amcache.hve's "
                "same-directory .LOG1/.LOG2 files."
            )
        folded = candidate.casefold()
        if folded in seen:
            raise ValueError(f"duplicate companion member requested: {candidate}")
        seen.add(folded)
        normalized.append(candidate)
    return normalized


def stream_archive_member_copy(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    normalized_member: str,
    destination: Path,
    cfg: Config,
) -> dict[str, Any]:
    """Stream one validated member to a new private file and hash the copy."""
    written = 0
    digest = hashlib.sha256()
    with archive.open(info, "r") as input_handle, open(destination, "xb") as output_handle:
        while True:
            chunk = input_handle.read(1024 * 1024)
            if not chunk:
                break
            written += len(chunk)
            if written > cfg.max_archive_member_bytes or written > info.file_size:
                raise ValueError(
                    "archive member expanded beyond its declared or configured size: "
                    f"{normalized_member}"
                )
            digest.update(chunk)
            output_handle.write(chunk)
    if written != info.file_size:
        raise ValueError(
            f"archive member size mismatch: expected {info.file_size}, extracted {written}: "
            f"{normalized_member}"
        )
    return {
        "member_path": normalized_member,
        "member_size_bytes": info.file_size,
        "member_compressed_size_bytes": info.compress_size,
        "member_crc32": f"{info.CRC:08x}",
        "candidate_artifact_types": archive_member_candidate_types(normalized_member),
        "member_sha256": digest.hexdigest(),
        "extracted_path": destination,
    }


def extract_archive_member_copies(
    cfg: Config,
    source: Path,
    member_path: str,
    companion_member_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Create bounded private copies of one member and optional hive transaction logs."""
    work = cfg.work_dir / ("archive_member_" + uuid.uuid4().hex)
    member_root = work / "member"
    try:
        member_root.mkdir(parents=True, exist_ok=False)
        with open_bounded_zip(source, max_members=MAX_ARCHIVE_MEMBERS) as archive:
            primary_info, normalized_primary = select_zip_member(archive, member_path, cfg)
            normalized_companions = validate_archive_companion_paths(
                normalized_primary,
                companion_member_paths,
            )
            selected = [(primary_info, normalized_primary)]
            selected.extend(
                select_zip_member(archive, companion, cfg)
                for companion in normalized_companions
            )
            total_size = sum(info.file_size for info, _ in selected)
            if total_size > cfg.max_archive_member_bytes:
                raise ValueError(
                    "selected archive member copies total "
                    f"{total_size} bytes, above ARTIFACT_MAX_ARCHIVE_MEMBER_BYTES="
                    f"{cfg.max_archive_member_bytes}."
                )
            destination_names = [PurePosixPath(normalized).name for _, normalized in selected]
            if len({name.casefold() for name in destination_names}) != len(destination_names):
                raise ValueError("selected archive members would collide in the private work directory.")
            copied = [
                stream_archive_member_copy(
                    archive,
                    info,
                    normalized,
                    member_root / PurePosixPath(normalized).name,
                    cfg,
                )
                for info, normalized in selected
            ]
        return {
            "work": work,
            "member_root": member_root,
            "primary": copied[0],
            "companions": copied[1:],
        }
    except BaseException:
        # Also on KeyboardInterrupt or SystemExit: no copies of untrusted members remain.
        shutil.rmtree(work, ignore_errors=True)
        raise


def _remove_extracted(extracted: dict[str, Any] | None) -> None:
    """Never leave extracted copies of untrusted members behind."""
    if extracted is not None:
        shutil.rmtree(extracted["work"], ignore_errors=True)


def run_archive_member_analysis_impl(
    cfg: Config,
    archive_path: str,
    member_path: str,
    analyzer: Callable[[Config, str], dict[str, Any]],
    *,
    analysis_mode: str,
    coverage_type: str,
    companion_member_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Safely copy selected ZIP members, run one read-only analyzer, and clean up."""
    try:
        source = validate_archive_file(archive_path, cfg)
        archive_size = source.stat().st_size
        archive_digest_before = sha256_file(source)
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}

    extracted: dict[str, Any] | None = None
    result: dict[str, Any]
    member_digest_after: str | None = None
    try:
        extracted = extract_archive_member_copies(
            cfg,
            source,
            member_path,
            companion_member_paths,
        )
        primary = extracted["primary"]
        member_cfg = replace(
            cfg,
            evidence_roots=(extracted["member_root"].resolve(),),
            max_file_bytes=cfg.max_archive_member_bytes,
        )
        result = analyzer(member_cfg, str(primary["extracted_path"]))
        member_digest_after = sha256_file(primary["extracted_path"])
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as exc:
        result = {"error": f"could not safely analyze archive member: {exc}"}
    except BaseException:
        _remove_extracted(extracted)
        raise

    try:
        archive_digest_after = sha256_file(source)
    except OSError as exc:
        archive_digest_after = None
        result = {"error": f"could not re-hash ZIP after member analysis: {exc}"}
    except BaseException:
        _remove_extracted(extracted)
        raise

    replacements: dict[str, str] = {}
    if extracted is not None:
        work = extracted["work"]
        primary = extracted["primary"]
        for record in [primary, *extracted["companions"]]:
            replacements[str(record["extracted_path"])] = f"{source}::{record['member_path']}"
        replacements[str(work)] = "[internal work directory]"
        shutil.rmtree(work, ignore_errors=True)
    result = _replace_text_paths(result, replacements)

    primary_metadata = extracted["primary"] if extracted is not None else None
    companion_metadata = extracted["companions"] if extracted is not None else []
    if primary_metadata is not None:
        normalized_member = primary_metadata["member_path"]
    else:
        try:
            normalized_member = normalize_archive_member(member_path)
        except ValueError:
            normalized_member = str(member_path or "")[:MAX_TEXT_FIELD]
    public_input: dict[str, Any] = {
        "archive_path": str(source),
        "archive_size_bytes": archive_size,
        "archive_sha256_before": archive_digest_before,
        "archive_sha256_after": archive_digest_after,
        "member_path": normalized_member,
    }
    if primary_metadata is not None:
        public_input.update(
            {
                key: value
                for key, value in primary_metadata.items()
                if key not in {"extracted_path", "member_sha256", "member_path"}
            }
        )
        public_input["member_sha256_before"] = primary_metadata["member_sha256"]
        public_input["member_sha256_after"] = member_digest_after
    public_input["companion_members"] = [
        {
            key: value
            for key, value in record.items()
            if key != "extracted_path"
        }
        for record in companion_metadata
    ]
    result["input"] = public_input

    raw_provenance = result.get("provenance")
    provenance: dict[str, Any] = raw_provenance if isinstance(raw_provenance, dict) else {}
    provenance.pop("source_folder", None)
    provenance.update(
        {
            "evidence_digest": (
                primary_metadata["member_sha256"] if primary_metadata is not None else None
            ),
            "source_archive": str(source),
            "source_member": normalized_member,
            "source_companion_members": [
                record["member_path"] for record in companion_metadata
            ],
            "archive_digest": archive_digest_before,
            "analyzed_copy": True,
        }
    )
    result["provenance"] = provenance

    raw_warnings = result.get("warnings")
    warnings: list[Any] = raw_warnings if isinstance(raw_warnings, list) else []
    if archive_digest_after != archive_digest_before:
        warnings.append("The source archive changed during member analysis.")
    if (
        primary_metadata is not None
        and member_digest_after is not None
        and member_digest_after != primary_metadata["member_sha256"]
    ):
        warnings.append("The internal member copy changed during analysis.")
    if warnings:
        result["warnings"] = warnings
        result["note"] = "; ".join(warnings)
        if "error" not in result:
            result["status"] = "DEGRADED"
    if "error" not in result:
        result["analysis_mode"] = analysis_mode
    if "error" in result:
        parse_status = "FAILED"
    elif result.get("status") == "DEGRADED":
        parse_status = "PARSED_WITH_LIMITATIONS"
    else:
        parse_status = "PARSED"
    result["artifact_coverage"] = {
        coverage_type: {
            "collection_status": "PRESENT" if primary_metadata is not None else "UNCONFIRMED",
            "selected_member": normalized_member,
            "parse_status": parse_status,
            "companion_member_count": len(companion_metadata),
        }
    }
    result["copy_note"] = (
        "The selected member and any explicitly allowed companions were analyzed only from "
        "private temporary copies that were deleted before return."
    )
    return result


def inspect_archive_member_binary_impl(
    cfg: Config,
    archive_path: str,
    member_path: str,
    include_strings: bool = True,
    max_strings: int = 100,
) -> dict[str, Any]:
    """Inspect one exact ZIP member as a bounded binary-analysis copy."""
    return run_archive_member_analysis_impl(
        cfg,
        archive_path,
        member_path,
        lambda member_cfg, extracted_path: inspect_binary_file_impl(
            member_cfg,
            extracted_path,
            include_strings,
            max_strings,
        ),
        analysis_mode="offline_zip_member_binary_inspection",
        coverage_type="file",
    )

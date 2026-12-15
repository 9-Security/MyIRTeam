"""Bounded extraction of ZIP members into isolated analysis copies."""

from __future__ import annotations

import hashlib
import uuid
import zipfile
from dataclasses import replace
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from artifact_forensic.binary import inspect_binary_file_impl, sha256_file
from artifact_forensic.common import _bounded_text
from artifact_forensic.config import Config
from artifact_forensic.eztools import apply_cleanup_warning, sanitize_response_fields
from artifact_forensic.hive_copy import (
    PRIVATE_COPY_MARKER,
    build_path_replacements,
    mkdir_private,
    open_private_create,
    remove_private_dir,
    replace_private_paths,
)
from artifact_forensic.limits import (
    MAX_ARCHIVE_COMPANION_MEMBERS,
    MAX_ARCHIVE_MEMBERS,
    MAX_TEXT_FIELD,
)
from artifact_forensic.paths import (
    archive_member_candidate_types,
    normalize_archive_member,
    select_zip_member,
    validate_archive_file,
)
from artifact_forensic.zipguard import open_bounded_zip


def _replace_text_paths(value: Any, replacements: dict[str, str]) -> Any:
    """Remove internal temporary paths from a nested response."""
    if isinstance(value, str):
        return replace_private_paths(value, replacements)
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
    with archive.open(info, "r") as input_handle, open_private_create(destination) as output_handle:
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
    *,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """Create bounded private copies of one member and optional hive transaction logs."""
    work = work_dir or (cfg.work_dir / ("archive_member_" + uuid.uuid4().hex))
    member_root = work / "member"
    try:
        mkdir_private(work)
        mkdir_private(member_root)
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
        remove_private_dir(work)
        raise


def _build_archive_replacements(
    work: Path,
    source: Path,
    extracted: dict[str, Any] | None,
) -> dict[str, str]:
    pairs: list[tuple[Path, str]] = []
    if extracted is not None:
        for record in [extracted["primary"], *extracted["companions"]]:
            pairs.append((record["extracted_path"], f"{source}::{record['member_path']}"))
        pairs.append((extracted["member_root"], PRIVATE_COPY_MARKER))
    pairs.append((work / "member", PRIVATE_COPY_MARKER))
    pairs.append((work, PRIVATE_COPY_MARKER))
    return build_path_replacements(pairs)


def _build_public_archive_input(
    *,
    source: Path,
    archive_size: int,
    archive_digest_before: str,
    archive_digest_after: str | None,
    normalized_member: str,
    primary_metadata: dict[str, Any] | None,
    companion_metadata: list[dict[str, Any]],
    member_digest_after: str | None,
    raw_input: Any,
) -> dict[str, Any]:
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
        {key: value for key, value in record.items() if key != "extracted_path"}
        for record in companion_metadata
    ]
    if isinstance(raw_input, dict) and "transaction_logs" in raw_input:
        public_input["transaction_logs"] = raw_input["transaction_logs"]
    return public_input


def _attach_archive_coverage(
    result: dict[str, Any],
    *,
    primary_metadata: dict[str, Any] | None,
    companion_count: int,
    normalized_member: str,
    coverage_type: str,
    analysis_mode: str,
) -> None:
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
            "companion_member_count": companion_count,
        }
    }
    if not result["private_cleanup_complete"]:
        result["copy_note"] = (
            "The selected member and any explicitly allowed companions were analyzed from "
            f"private temporary copies; cleanup of {PRIVATE_COPY_MARKER} did not complete (see warnings)."
        )
    else:
        result["copy_note"] = (
            "The selected member and any explicitly allowed companions were analyzed only from "
            "private temporary copies that were deleted before return."
        )


def _set_archive_provenance(
    result: dict[str, Any], source: Path, archive_digest_before: str,
    normalized_member: str, primary_metadata: dict[str, Any] | None,
    companion_metadata: list[dict[str, Any]],
) -> None:
    raw_provenance = result.get("provenance")
    provenance: dict[str, Any] = raw_provenance if isinstance(raw_provenance, dict) else {}
    provenance.pop("source_folder", None)
    provenance.update(
        {
            "evidence_digest": primary_metadata["member_sha256"] if primary_metadata is not None else None,
            "source_archive": str(source),
            "source_member": normalized_member,
            "source_companion_members": [record["member_path"] for record in companion_metadata],
            "archive_digest": archive_digest_before,
            "analyzed_copy": True,
        }
    )
    result["provenance"] = provenance



def _archive_integrity_warnings(
    result: dict[str, Any], archive_digest_before: str, archive_digest_after: str | None,
    primary_metadata: dict[str, Any] | None, member_digest_after: str | None,
) -> None:
    """Retain existing warnings while adding post-analysis integrity limitations."""
    raw_warnings = result.get("warnings")
    warnings: list[Any] = list(raw_warnings) if isinstance(raw_warnings, list) else []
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
        result["note"] = _bounded_text("; ".join(str(item) for item in warnings))
        if "error" not in result:
            result["status"] = "DEGRADED"


def _finalize_archive_result(
    result: dict[str, Any],
    *,
    source: Path,
    archive_size: int,
    archive_digest_before: str,
    archive_digest_after: str | None,
    member_path: str,
    extracted: dict[str, Any] | None,
    member_digest_after: str | None,
    work: Path,
    replacements: dict[str, str],
    cleanup_error: str | None,
    analysis_mode: str,
    coverage_type: str,
) -> dict[str, Any]:
    primary_metadata = extracted["primary"] if extracted is not None else None
    companion_metadata = extracted["companions"] if extracted is not None else []
    if primary_metadata is not None:
        normalized_member = primary_metadata["member_path"]
    else:
        try:
            normalized_member = normalize_archive_member(member_path)
        except ValueError:
            normalized_member = str(member_path or "")[:MAX_TEXT_FIELD]

    result["input"] = _build_public_archive_input(
        source=source,
        archive_size=archive_size,
        archive_digest_before=archive_digest_before,
        archive_digest_after=archive_digest_after,
        normalized_member=normalized_member,
        primary_metadata=primary_metadata,
        companion_metadata=companion_metadata,
        member_digest_after=member_digest_after,
        raw_input=result.get("input"),
    )
    _set_archive_provenance(
        result, source, archive_digest_before, normalized_member, primary_metadata, companion_metadata
    )

    _archive_integrity_warnings(result, archive_digest_before, archive_digest_after,
                                primary_metadata, member_digest_after)
    apply_cleanup_warning(result, cleanup_error, (work,))
    sanitize_response_fields(result, replacements)
    _attach_archive_coverage(
        result,
        primary_metadata=primary_metadata,
        companion_count=len(companion_metadata),
        normalized_member=normalized_member,
        coverage_type=coverage_type,
        analysis_mode=analysis_mode,
    )
    return result



def _analyze_and_cleanup_archive(
    cfg: Config, source: Path, member_path: str, companions: list[str] | None,
    work: Path, analyzer: Callable[[Config, str, str], dict[str, Any]],
) -> tuple[dict[str, Any] | None, dict[str, Any], str | None, str | None, str | None]:
    """Own cleanup state through analysis and both post-analysis hash failures."""
    extracted: dict[str, Any] | None = None
    result: dict[str, Any] = {}
    member_after: str | None = None
    archive_after: str | None = None
    nested_complete: bool | None = True  # No nested analyzer has started yet.
    analyzer_returned = False
    try:
        try:
            extracted = extract_archive_member_copies(cfg, source, member_path, companions, work_dir=work)
            primary = extracted["primary"]
            member_cfg = replace(cfg, evidence_roots=(extracted["member_root"].resolve(),),
                                 max_file_bytes=cfg.max_archive_member_bytes, work_dir=work / "analysis")
            nested_complete = None
            result = analyzer(member_cfg, str(primary["extracted_path"]), f"{source}::{primary['member_path']}")
            analyzer_returned = True
            # Nested work is inside our owned directory, so outer cleanup verifies
            # legacy analyzers too. Preserve explicit nested failures regardless.
            nested_complete = result.get("private_cleanup_complete")
            member_after = sha256_file(primary["extracted_path"])
        except Exception as exc:
            result["error"] = f"could not safely analyze archive member: {exc}"
            result["status"] = "FAILED"
        try:
            archive_after = sha256_file(source)
        except Exception as exc:
            error = f"could not re-hash ZIP after member analysis: {exc}"
            # Bounded after path replacement below, so a cut never splits a private path.
            result["error"] = f"{result['error']}; {error}" if result.get("error") else error
            result["status"] = "FAILED"
    finally:
        cleanup_error = remove_private_dir(work)
    result["private_cleanup_complete"] = cleanup_error is None and (
        nested_complete is True or (nested_complete is None and analyzer_returned)
    )
    if nested_complete is None and not analyzer_returned:
        apply_cleanup_warning(result, "nested analyzer cleanup could not be confirmed", (work,))
    return extracted, result, member_after, archive_after, cleanup_error


def run_archive_member_analysis_with_target_impl(
    cfg: Config,
    archive_path: str,
    member_path: str,
    analyzer: Callable[[Config, str, str], dict[str, Any]],
    *,
    analysis_mode: str,
    coverage_type: str,
    companion_member_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Safely copy selected ZIP members, pass public target to analyzer, and clean up."""
    try:
        source = validate_archive_file(archive_path, cfg)
        archive_size = source.stat().st_size
        archive_digest_before = sha256_file(source)
    except (OSError, ValueError) as exc:
        return {"error": _bounded_text(str(exc)) or ""}

    work = cfg.work_dir / ("archive_member_" + uuid.uuid4().hex)
    extracted, result, member_digest_after, archive_digest_after, cleanup_error = _analyze_and_cleanup_archive(
        cfg, source, member_path, companion_member_paths, work, analyzer,
    )

    replacements = _build_archive_replacements(work, source, extracted)
    result = _replace_text_paths(result, replacements)
    if isinstance(result.get("error"), str):
        result["error"] = _bounded_text(result["error"])
    return _finalize_archive_result(
        result,
        source=source,
        archive_size=archive_size,
        archive_digest_before=archive_digest_before,
        archive_digest_after=archive_digest_after,
        member_path=member_path,
        extracted=extracted,
        member_digest_after=member_digest_after,
        work=work,
        replacements=replacements,
        cleanup_error=cleanup_error,
        analysis_mode=analysis_mode,
        coverage_type=coverage_type,
    )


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
    return run_archive_member_analysis_with_target_impl(
        cfg,
        archive_path,
        member_path,
        lambda member_cfg, extracted_path, _public_target: analyzer(member_cfg, extracted_path),
        analysis_mode=analysis_mode,
        coverage_type=coverage_type,
        companion_member_paths=companion_member_paths,
    )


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

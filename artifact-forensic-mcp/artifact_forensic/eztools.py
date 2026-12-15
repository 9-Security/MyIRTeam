"""EZ Tools descriptors, CLI arguments, warnings, response building, and sanitization."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from artifact_forensic.common import _bounded_text, output_blocked_message, utc_now
from artifact_forensic.config import Config
from artifact_forensic.hive_copy import (
    PRIVATE_COPY_MARKER,
    HiveCopy,
    build_path_replacements,
    console_reports_bad_transaction_log,
    console_applied_transaction_logs,
    dirty_hive_warning,
    pre_copy_path_replacements,
    remove_private_dir,
    sanitize_private_text,
    verify_original_logs_unchanged,
)
from artifact_forensic.limits import EZTOOL_ARTIFACT_TYPES

# Parser-generated source-path columns rewritten from the private hive copy path to
# the public evidence path while reading CSV rows (before contains_any and paging).
# RECmd emits HivePath; AmcacheParser's standard CSV outputs (UnassociatedFileEntries,
# DeviceContainers, DevicePnps, DriveBinaries, DriverPackages, ShortCuts,
# ProgramEntries) do not carry the hive file path (FullPath is the recorded binary
# path inside the hive and is deliberately untouched).
HIVE_SOURCE_PATH_COLUMNS: frozenset[str] = frozenset({"hivepath"})


def hive_csv_rewrites(
    hive_copy: HiveCopy | None,
    public_source: str,
) -> tuple[frozenset[str], tuple[tuple[str, str], ...]] | None:
    """Return column-scoped CSV rewrite rules for a private hive copy, or None."""
    if hive_copy is None:
        return None
    return HIVE_SOURCE_PATH_COLUMNS, hive_copy.csv_hive_path_pairs(public_source)


def paging_warnings(parsed: dict[str, Any], record_limit: int) -> list[str]:
    """Warnings for rows left out of this page, with the offset to continue from."""
    if not parsed["truncated"]:
        return []
    following = parsed.get("next_record_offset")
    if following is not None:
        return [
            f"Returned records were truncated at max_records={record_limit}; "
            f"continue with record_offset={following}."
        ]
    unreachable = parsed.get("unreachable_record_count") or 0
    if unreachable:
        return [
            f"{unreachable} matching record(s) lie beyond the largest record_offset; "
            "narrow the request with contains_any."
        ]
    return []


def eztool_descriptor(cfg: Config, artifact_type: str) -> dict[str, Any]:
    """Validate ``artifact_type`` and return its executable path and integrity pins."""
    from artifact_forensic.integrity import eztool_pins

    normalized = str(artifact_type or "").strip().lower()
    specs = {
        "evtx": ("EvtxECmd", cfg.evtxecmd_exe_path, cfg.evtxecmd_expected_sha256),
        "prefetch": ("PECmd", cfg.pecmd_exe_path, cfg.pecmd_expected_sha256),
        "amcache": (
            "AmcacheParser",
            cfg.amcacheparser_exe_path,
            cfg.amcacheparser_expected_sha256,
        ),
        "registry": ("RECmd", cfg.recmd_exe_path, cfg.recmd_expected_sha256),
        "ntfs": ("MFTECmd", cfg.mftecmd_exe_path, cfg.mftecmd_expected_sha256),
    }
    if normalized not in specs:
        raise ValueError(f"artifact_type must be one of: {', '.join(EZTOOL_ARTIFACT_TYPES)}")
    label, path, expected = specs[normalized]
    tree = getattr(cfg, f"{label.lower()}_expected_tree_sha256")
    return {
        "artifact_type": normalized,
        "label": label,
        "path": path,
        "expected_sha256": expected,
        "pins": eztool_pins(label, path, expected, tree),
    }


def eztool_args(
    normalized: str,
    target: Path,
    batch_path: Path | None,
    run_dir: Path,
    *,
    with_logs: bool,
) -> list[str]:
    """Build bounded CLI arguments for one EZ Tools parser invocation."""
    args = ["-f", str(target)]
    if normalized == "prefetch":
        args.append("-q")
    if normalized == "registry" and batch_path is not None:
        args.extend(["--bn", str(batch_path)])
        if not with_logs:
            args.append("--nl")
    if normalized == "amcache" and not with_logs:
        args.append("--nl")
    args.extend(["--csv", str(run_dir), "--csvf", "result.csv"])
    return args


def should_retry_hive_without_logs(execution: dict[str, Any], parsed: dict[str, Any], copy_path: Path | None = None) -> bool:
    """True when a hive run with logs failed replay and should retry on the hive copy alone.

    Retry only for a preamble bad-signature line or absent CSV. Timeout, output
    limit and blocked output take precedence and are never retried.
    """
    if execution["timed_out"] or execution["output_limited"] or parsed["output_blocked"]:
        return False
    stdout = str(execution.get("stdout") or "")
    stderr = str(execution.get("stderr") or "")
    if console_reports_bad_transaction_log(stdout, stderr, copy_path):
        return True
    return not parsed["output_files"] and not parsed["output_blocked"]


def eztool_path_replacements(
    hive_copy: HiveCopy | None,
    hive_work_dir: Path | None,
    normalized: str,
    public_source: str,
    run_dirs: Sequence[Path],
) -> dict[str, str]:
    """Build private-path replacements covering hive copies, pre-copy failures, and run dirs."""
    if hive_copy is not None:
        return hive_copy.path_replacements(public_source, extra_dirs=run_dirs)
    if hive_work_dir is not None:
        return pre_copy_path_replacements(hive_work_dir, normalized, public_source, extra_dirs=run_dirs)
    return build_path_replacements([(directory, PRIVATE_COPY_MARKER) for directory in run_dirs])


def sanitize_response_fields(
    response: dict[str, Any],
    replacements: dict[str, str],
) -> dict[str, Any]:
    """Sanitize and bound error, detail, warning, parse-error, and note strings in place."""
    if isinstance(response.get("details"), str):
        response["details"] = sanitize_private_text(response["details"], replacements, limit=4000)
    for key, value in response.items():
        # CSV evidence values are rewritten only in named source-path columns.
        if key != "records":
            response[key] = _sanitize_metadata(value, replacements)
    if isinstance(response.get("error"), str):
        response["error"] = sanitize_private_text(response["error"], replacements)
    if isinstance(response.get("details"), str):
        response["details"] = sanitize_private_text(response["details"], replacements)
    if isinstance(response.get("parse_errors"), list):
        response["parse_errors"] = [
            sanitize_private_text(item, replacements) for item in response["parse_errors"]
        ]
    if isinstance(response.get("warnings"), list):
        cleaned = [sanitize_private_text(item, replacements) for item in response["warnings"]]
        response["warnings"] = cleaned
        if "note" in response:
            response["note"] = _bounded_text("; ".join(cleaned)) if cleaned else None
    elif isinstance(response.get("note"), str):
        response["note"] = sanitize_private_text(response["note"], replacements)
    return response


def _sanitize_metadata(value: Any, replacements: dict[str, str]) -> Any:
    if isinstance(value, str):
        return sanitize_private_text(value, replacements)
    if isinstance(value, list):
        return [_sanitize_metadata(item, replacements) for item in value]
    if isinstance(value, dict):
        return {key: _sanitize_metadata(item, replacements) for key, item in value.items()}
    return value


def apply_cleanup_warning(
    response: dict[str, Any],
    cleanup_error: str | None,
    private_dirs: Sequence[Path],
) -> None:
    """Record a sanitized private-copy deletion failure while preserving any analysis error."""
    if cleanup_error is None:
        return
    dir_replacements = build_path_replacements(
        [(directory, PRIVATE_COPY_MARKER) for directory in private_dirs]
    )
    reason = sanitize_private_text(cleanup_error, dir_replacements, limit=400)
    message = sanitize_private_text(
        f"A private copy ({PRIVATE_COPY_MARKER}) could not be deleted after analysis ({reason}).",
        dir_replacements,
    )
    raw_warnings = response.get("warnings")
    warnings = list(raw_warnings) if isinstance(raw_warnings, list) else []
    warnings.append(message)
    response["warnings"] = warnings
    response["note"] = _bounded_text("; ".join(str(item) for item in warnings))
    if "error" not in response:
        response["status"] = "DEGRADED"


def eztool_missing_output_error(
    cfg: Config,
    label: str,
    execution: dict[str, Any],
    parsed: dict[str, Any],
    integrity: dict[str, Any],
) -> dict[str, Any] | None:
    """Return a structured error when an EZ Tools run produced no usable CSV output."""
    termination_warnings = []
    if execution["timed_out"]:
        termination_warnings.append(f"Analysis exceeded the {cfg.static_timeout}-second timeout.")
    if execution["output_limited"]:
        termination_warnings.append("Derived output reached the configured byte limit.")
    if parsed["output_blocked"] and not parsed["record_count"]:
        return {
            "error": output_blocked_message(label, parsed["output_blocked"], cfg.work_dir),
            "output_blocked": parsed["output_blocked"],
            "integrity": integrity,
            "warnings": termination_warnings,
        }
    if not parsed["output_files"]:
        detail = (execution["stderr"] or execution["stdout"]).strip()
        missing = [{"name": "*.csv", "state": "missing"}]
        return {
            "error": f"{label} did not produce CSV output. "
            + output_blocked_message(label, missing, cfg.work_dir),
            "output_blocked": missing,
            "details": detail or f"exit code: {execution['exit_code']}",
            "integrity": integrity,
            "warnings": termination_warnings,
        }
    return None


def _hive_warnings(
    cfg: Config,
    source: Path,
    source_digest_before: str,
    hive_copy: HiveCopy,
    hive_sequences: tuple[int, int] | None,
    *,
    logs_requested: bool,
    logs_applied: bool,
    logs_fallback_skipped: bool,
) -> list[str]:
    warnings: list[str] = list(hive_copy.warnings)
    if logs_fallback_skipped:
        warnings.append(
            "Transaction logs could not be replayed and were skipped; parsed the hive copy alone with --nl."
        )
    if hive_copy.logs:
        warnings.extend(
            verify_original_logs_unchanged(
                hive_copy.logs,
                cfg.max_file_bytes,
                evidence_roots=cfg.evidence_roots,
                expected_dir=hive_copy.verified_hive_dir,
            )
        )
    dirty_warning = dirty_hive_warning(
        source.name,
        hive_sequences,
        logs_requested=logs_requested,
        logs_applied=logs_applied,
        logs_fallback_skipped=logs_fallback_skipped,
        rejected_candidates=hive_copy.rejected_candidates,
    )
    if dirty_warning:
        warnings.append(dirty_warning)
    return warnings


def eztool_warnings(
    cfg: Config,
    label: str,
    source: Path,
    execution: dict[str, Any],
    parsed: dict[str, Any],
    record_limit: int,
    source_digest_before: str,
    source_digest_after: str,
    *,
    hive_copy: HiveCopy | None,
    hive_sequences: tuple[int, int] | None,
    logs_requested: bool,
    logs_applied: bool,
    logs_fallback_skipped: bool,
) -> list[str]:
    """Assemble execution, CSV, integrity, and hive-replay warnings."""
    warnings: list[str] = []
    if hive_copy is not None:
        warnings.extend(
            _hive_warnings(
                cfg,
                source,
                source_digest_before,
                hive_copy,
                hive_sequences,
                logs_requested=logs_requested,
                logs_applied=logs_applied,
                logs_fallback_skipped=logs_fallback_skipped,
            )
        )
    if execution["exit_code"] != 0:
        warnings.append(f"{label} returned exit code {execution['exit_code']}.")
    if execution["timed_out"]:
        warnings.append(f"Analysis exceeded the {cfg.static_timeout}-second timeout.")
    if execution["output_limited"]:
        warnings.append("Derived output reached the configured byte limit.")
    if parsed["parse_errors"]:
        warnings.append("One or more CSV outputs could not be fully parsed.")
    if parsed["output_blocked"]:
        warnings.append(output_blocked_message(label, parsed["output_blocked"], cfg.work_dir))
    elif not parsed["scan_complete"]:
        warnings.append(
            f"Reading the CSV output stopped after {cfg.static_timeout} seconds; "
            "counts are lower bounds. Narrow the request with contains_any."
        )
    warnings.extend(paging_warnings(parsed, record_limit))
    if source_digest_before != source_digest_after:
        warnings.append("The source artifact changed during analysis.")
    return warnings


def build_eztool_response(
    *,
    normalized: str,
    normalized_profile: str | None,
    actual_batch_sha256: str | None,
    descriptor: dict[str, Any],
    tool_version: str | None,
    integrity: dict[str, Any],
    source: Path,
    source_size: int,
    source_digest_before: str,
    source_digest_after: str,
    execution: dict[str, Any],
    parsed: dict[str, Any],
    warnings: list[str],
    is_hive: bool,
    hive_copy: HiveCopy | None,
    hive_dirty: bool | None,
    logs_requested: bool,
    logs_applied: bool | None,
) -> dict[str, Any]:
    """Construct the structured response dictionary for an EZ Tools parse."""
    input_meta: dict[str, Any] = {
        "path": str(source),
        "size_bytes": source_size,
        "sha256_before": source_digest_before,
        "sha256_after": source_digest_after,
    }
    transaction_logs = hive_copy.log_metadata() if hive_copy is not None else None
    if is_hive and transaction_logs is not None:
        input_meta["transaction_logs"] = transaction_logs
    provenance: dict[str, Any] = {
        "tool_name": descriptor["label"],
        "tool_version": tool_version,
        "evidence_digest": source_digest_before,
        "source_folder": str(source.parent),
        "analyzed_copy": is_hive,
        "exit_code": execution["exit_code"],
        "analyzer_sha256": integrity["sha256"],
        "output_format": "csv",
        "profile": normalized_profile,
        "profile_sha256": actual_batch_sha256,
        "registry_transaction_logs_requested": logs_requested if is_hive else None,
        "registry_transaction_logs_applied": logs_applied if is_hive else None,
    }
    if is_hive and hive_copy is not None:
        provenance["analyzed_copy_sha256"] = hive_copy.hive_copy_sha256
    if is_hive and transaction_logs is not None:
        provenance["transaction_logs"] = list(transaction_logs)
    return {
        "schema_version": "1.0",
        "status": "DEGRADED" if warnings else "SUCCESS",
        "collected_at_utc": utc_now(),
        "analysis_mode": "offline_windows_artifact_parser",
        "artifact_type": normalized,
        "profile": normalized_profile,
        "registry_transaction_logs_requested": logs_requested if is_hive else None,
        "registry_transaction_logs_applied": logs_applied if is_hive else None,
        "registry_hive_dirty": hive_dirty,
        "input": input_meta,
        **parsed,
        "warnings": warnings,
        "note": "; ".join(warnings) if warnings else None,
        "disclaimer": (
            "Parsed artifact rows are bounded forensic facts. Their absence or presence is not "
            "a malicious verdict and must be correlated with collection coverage and timestamps."
        ),
        "provenance": provenance,
    }


def build_eztool_success_response(
    cfg: Config,
    tool_version: str | None,
    *,
    normalized: str,
    normalized_profile: str | None,
    actual_batch_sha256: str | None,
    descriptor: dict[str, Any],
    integrity: dict[str, Any],
    source: Path,
    source_size: int,
    source_digest_before: str,
    source_digest_after: str,
    record_limit: int,
    execution: dict[str, Any],
    parsed: dict[str, Any],
    is_hive: bool,
    hive_copy: HiveCopy | None,
    hive_sequences: tuple[int, int] | None,
    hive_dirty: bool | None,
    logs_requested: bool,
    logs_fallback_skipped: bool,
) -> dict[str, Any]:
    logs_applied = (
        logs_requested
        and not logs_fallback_skipped
        and hive_copy is not None
        and console_applied_transaction_logs(
            str(execution.get("stdout") or ""),
            str(execution.get("stderr") or ""),
            hive_copy.logs, hive_copy.hive_path,
        )
        if is_hive
        else None
    )
    warnings = eztool_warnings(
        cfg, descriptor["label"], source, execution, parsed, record_limit,
        source_digest_before, source_digest_after,
        hive_copy=hive_copy, hive_sequences=hive_sequences,
        logs_requested=logs_requested, logs_applied=bool(logs_applied),
        logs_fallback_skipped=logs_fallback_skipped,
    )
    return build_eztool_response(
        normalized=normalized, normalized_profile=normalized_profile,
        actual_batch_sha256=actual_batch_sha256, descriptor=descriptor,
        tool_version=tool_version,
        integrity=integrity, source=source, source_size=source_size,
        source_digest_before=source_digest_before, source_digest_after=source_digest_after,
        execution=execution, parsed=parsed, warnings=warnings,
        is_hive=is_hive, hive_copy=hive_copy, hive_dirty=hive_dirty,
        logs_requested=logs_requested, logs_applied=logs_applied,
    )



def _finalize_eztool_cleanup(
    response: dict[str, Any] | None,
    *,
    hive_copy: HiveCopy | None,
    hive_work_dir: Path | None,
    normalized: str,
    public_source: str,
    all_run_dirs: list[Path],
    pending_run_dirs: list[Path],
) -> bool:
    cleanup_errors: list[str] = []
    for directory in pending_run_dirs:
        err = remove_private_dir(directory)
        if err is not None:
            cleanup_errors.append(err)
    if hive_copy is not None:
        err = hive_copy.cleanup()
        if err is not None:
            cleanup_errors.append(err)
    elif hive_work_dir is not None:
        err = remove_private_dir(hive_work_dir)
        if err is not None:
            cleanup_errors.append(err)
    if response is None:
        return not cleanup_errors
    replacements = eztool_path_replacements(
        hive_copy, hive_work_dir, normalized, public_source, all_run_dirs
    )
    private_dirs = [
        directory
        for directory in (*all_run_dirs, hive_copy.work_dir if hive_copy is not None else hive_work_dir)
        if directory is not None
    ]
    for err in cleanup_errors:
        apply_cleanup_warning(response, err, private_dirs)
    response["private_cleanup_complete"] = not cleanup_errors
    sanitize_response_fields(response, replacements)
    return not cleanup_errors

"""SHA-256 sidecar/manifest parsing and verification inside evidence roots."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from artifact_forensic.binary import sha256_file
from artifact_forensic.common import _bounded_text, decode_output, utc_now
from artifact_forensic.config import Config, _lexically_under, is_network_path
from artifact_forensic.limits import (
    MAX_HASH_MANIFEST_BYTES,
    MAX_HASH_MANIFEST_ENTRIES,
    MAX_HASH_VERIFICATION_BYTES,
    MAX_PARSE_ERRORS,
    SHA256_MANIFEST_RE,
)
from artifact_forensic.paths import is_under_roots, validate_artifact_file, validate_bounded_count


def parse_sha256_manifest(path: Path) -> dict[str, Any]:
    if path.stat().st_size > MAX_HASH_MANIFEST_BYTES:
        raise ValueError(
            f"hash manifest exceeds the {MAX_HASH_MANIFEST_BYTES}-byte safety limit: {path}"
        )
    text = decode_output(path.read_bytes())
    entries: list[dict[str, str | None]] = []
    invalid_lines: list[dict[str, Any]] = []
    for line_number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        match = SHA256_MANIFEST_RE.fullmatch(line)
        if not match:
            if len(invalid_lines) < MAX_PARSE_ERRORS:
                invalid_lines.append(
                    {"line": line_number, "text": _bounded_text(line, 500)}
                )
            continue
        target = match.group(2)
        if target is not None:
            target = target.strip().strip('"')
        entries.append(
            {
                "line": str(line_number),
                "expected_sha256": match.group(1).lower(),
                "target": target or None,
            }
        )
    return {"entries": entries, "invalid_lines": invalid_lines}


def manifest_target_candidate(
    manifest: Path, target_text: str, roots: tuple[Path, ...] = ()
) -> Path:
    """Resolve a manifest target relative to the manifest folder.

    Manifests are usually written on Windows with '\\' separators. On POSIX a
    backslash is a legal filename character, so the literal name is tried first
    and the separator-converted path is used only when the literal file does not
    exist. Either way the caller applies the evidence-root check to the result.

    The target is evidence text: it is never expanded (``~``, ``%VAR%``), and a
    UNC or device target outside ``roots`` is refused before any filesystem
    access, so a crafted manifest cannot make the host contact a remote server.
    """

    def build(value: str) -> Path:
        if is_network_path(value) and not _lexically_under(value, roots):
            raise ValueError("network (UNC) and device targets are refused.")
        candidate = Path(value)
        return candidate if candidate.is_absolute() else manifest.parent / candidate

    literal = build(target_text)
    if os.sep == "\\" or "\\" not in target_text or literal.exists():
        return literal
    return build(target_text.replace("\\", "/"))


def verify_sha256_manifest_impl(
    cfg: Config,
    manifest_path: str,
    max_entries: int = 500,
) -> dict[str, Any]:
    try:
        manifest = validate_artifact_file(manifest_path, cfg)
        entry_limit = validate_bounded_count(
            max_entries,
            name="max_entries",
            maximum=MAX_HASH_MANIFEST_ENTRIES,
        )
        parsed = parse_sha256_manifest(manifest)
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}

    entries = parsed["entries"]
    invalid_lines = parsed["invalid_lines"]
    if not entries:
        return {
            "error": "hash manifest contains no valid SHA-256 entries.",
            "invalid_lines": invalid_lines,
        }

    results: list[dict[str, Any]] = []
    total_hashed_bytes = 0
    implicit_target_used = False
    status_counts = {"MATCH": 0, "MISMATCH": 0, "MISSING": 0, "INVALID": 0, "SKIPPED": 0}
    for entry in entries[:entry_limit]:
        target_text = entry["target"]
        if target_text is None:
            if implicit_target_used or manifest.suffix.lower() != ".sha256":
                results.append(
                    {
                        **entry,
                        "status": "INVALID",
                        "error": "A hash-only entry requires one .sha256 sidecar target.",
                    }
                )
                status_counts["INVALID"] += 1
                continue
            implicit_target_used = True
        # The manifest is untrusted evidence: a malformed target (for example one
        # containing a NUL character) marks only that entry INVALID.
        try:
            if target_text is None:
                candidate = manifest.with_suffix("")
            else:
                candidate = manifest_target_candidate(
                    manifest, str(target_text), cfg.evidence_roots
                )
            target = candidate.resolve()
        except (OSError, ValueError) as exc:
            results.append({**entry, "status": "INVALID", "error": str(exc)})
            status_counts["INVALID"] += 1
            continue
        if not is_under_roots(target, cfg.evidence_roots):
            results.append(
                {
                    **entry,
                    "resolved_path": str(target),
                    "status": "INVALID",
                    "error": "Manifest target resolves outside configured evidence roots.",
                }
            )
            status_counts["INVALID"] += 1
            continue
        if not target.is_file() or target.is_symlink():
            results.append(
                {
                    **entry,
                    "resolved_path": str(target),
                    "status": "MISSING",
                }
            )
            status_counts["MISSING"] += 1
            continue
        try:
            size = target.stat().st_size
        except OSError as exc:
            results.append(
                {
                    **entry,
                    "resolved_path": str(target),
                    "status": "INVALID",
                    "error": str(exc),
                }
            )
            status_counts["INVALID"] += 1
            continue
        if total_hashed_bytes + size > MAX_HASH_VERIFICATION_BYTES:
            results.append(
                {
                    **entry,
                    "resolved_path": str(target),
                    "size_bytes": size,
                    "status": "SKIPPED",
                    "error": "Hash verification byte budget exhausted.",
                }
            )
            status_counts["SKIPPED"] += 1
            continue
        try:
            actual = sha256_file(target)
        except OSError as exc:
            results.append(
                {
                    **entry,
                    "resolved_path": str(target),
                    "size_bytes": size,
                    "status": "INVALID",
                    "error": str(exc),
                }
            )
            status_counts["INVALID"] += 1
            continue
        total_hashed_bytes += size
        row_status = "MATCH" if actual == entry["expected_sha256"] else "MISMATCH"
        status_counts[row_status] += 1
        results.append(
            {
                **entry,
                "resolved_path": str(target),
                "size_bytes": size,
                "actual_sha256": actual,
                "status": row_status,
            }
        )

    warnings: list[str] = []
    if len(entries) > entry_limit:
        warnings.append(f"Manifest entries were truncated at max_entries={entry_limit}.")
    if invalid_lines:
        warnings.append("One or more manifest lines were invalid.")
    for status in ("MISMATCH", "MISSING", "INVALID", "SKIPPED"):
        if status_counts[status]:
            warnings.append(f"{status_counts[status]} entries have status {status}.")
    return {
        "schema_version": "1.0",
        "status": "DEGRADED" if warnings else "SUCCESS",
        "collected_at_utc": utc_now(),
        "analysis_mode": "offline_sha256_manifest_verification",
        "manifest": {
            "path": str(manifest),
            "sha256": sha256_file(manifest),
            "valid_entry_count": len(entries),
            "invalid_lines": invalid_lines,
        },
        "returned_entry_count": len(results),
        "status_counts": status_counts,
        "total_hashed_bytes": total_hashed_bytes,
        "results": results,
        "truncated": len(entries) > len(results),
        "warnings": warnings,
        "note": "; ".join(warnings) if warnings else None,
        "disclaimer": (
            "A SHA-256 match confirms byte identity with the supplied manifest entry; it does not "
            "establish who created the manifest or whether the source was trustworthy before hashing."
        ),
        "provenance": {
            "tool_name": "artifact-forensic-hash-verifier",
            "tool_version": "1.0.0",
            "evidence_digest": sha256_file(manifest),
            "source_folder": str(manifest.parent),
            "analyzed_copy": False,
        },
    }

#!/usr/bin/env python3
"""Run artifact-forensic EVTX tools against validation datasets."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import platform
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path, PurePath
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
VALIDATION = ROOT / "validation"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from validation.dataset_files import iter_dataset_evtx  # noqa: E402
from validation.evtx_header import evtx_header_dict  # noqa: E402
from validation.label_grammar import normalize_alert_level, summarize_rule_titles  # noqa: E402
from validation.repo_paths import repo_root_from_validation, resolve_work_dir  # noqa: E402
from validation.score_tool_level import build_summary  # noqa: E402

MODULE_PATH = ROOT / "artifact-forensic-mcp" / "server.py"
HAYABUSA_LEVEL_ORDER = ("low", "medium", "high", "critical")
MAX_FILE_BYTES_MIN = 1024
MAX_FILE_BYTES_MAX = 4 * 1024**3


def load_server_module() -> Any:
    os.environ["MYIRTEAM_LEDGER"] = "off"
    os.environ.pop("MYIRTEAM_LEGACY_RESPONSE_FORMAT", None)
    stub_path = ROOT / "tests" / "mcp_source_stub.py"
    spec = importlib.util.spec_from_file_location("mcp_source_stub", stub_path)
    if not spec or not spec.loader:
        raise RuntimeError("mcp_source_stub.py not found")
    stub_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stub_mod)
    stub_mod.install_mcp_source_stubs()

    spec = importlib.util.spec_from_file_location("artifact_forensic_validation", MODULE_PATH)
    if not spec or not spec.loader:
        raise RuntimeError("artifact-forensic server module not found")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_revision() -> dict[str, Any]:
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    status = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    dirty: bool | None = None
    if status.returncode == 0:
        dirty = False
        for line in status.stdout.splitlines():
            path = line[3:].strip().strip('"').replace("\\", "/")
            # Untracked files under validation/results/ are the run's own output.
            if line.startswith("??") and path.startswith("validation/results/"):
                continue
            dirty = True
            break

    return {
        "commit": head.stdout.strip() if head.returncode == 0 else None,
        "dirty": dirty,
    }


def manifest_sha256() -> str | None:
    manifest = ROOT / "External Tools" / "external_tools_manifest.json"
    if not manifest.is_file():
        return None
    return sha256_file(manifest)


def load_agent_core_version() -> str | None:
    manifest = ROOT / "agent-manifest.json"
    if not manifest.is_file():
        return None
    data = json.loads(manifest.read_text(encoding="utf-8"))
    project = data.get("project") or {}
    return project.get("core_version")


def load_dataset_registry() -> dict[str, Any]:
    return json.loads((VALIDATION / "datasets.json").read_text(encoding="utf-8"))


def dataset_meta(dataset_id: str) -> dict[str, Any]:
    for item in load_dataset_registry()["datasets"]:
        if item["id"] == dataset_id:
            return item
    raise ValueError(f"unknown dataset id: {dataset_id}")


def load_key(path: Path | None) -> dict[str, dict[str, Any]]:
    if path is None:
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {str(e["relpath"]): e for e in data.get("entries", [])}


def _root_pattern(root: PurePath) -> re.Pattern[str] | None:
    r"""Match ``root`` with ``/``, ``\`` or a doubled ``\\`` (the repr of an OSError path)
    between components, case-insensitively, ending at a path boundary."""
    text = str(root)
    parts = [part for part in re.split(r"[\\/]+", text) if part]
    if not parts:
        return None
    leading = len(text) - len(text.lstrip("\\/"))
    if leading >= 2:
        prefix = r"[\\/]{2,4}"  # UNC \\server\share, also doubled in a repr
    elif leading == 1:
        prefix = r"[\\/]{1,2}"  # POSIX absolute path
    else:
        prefix = ""
    body = r"[\\/]{1,2}".join(re.escape(part) for part in parts)
    if len(parts) == 1 and parts[0].endswith(":"):
        # A bare drive root such as D:\ only counts when a separator follows it.
        end = r"(?=[\\/])"
    else:
        end = r"(?=$|[\\/\s:'\"),;\]}>]|\.(?:$|[\s'\"),;\]}>]))"
    if prefix:
        # Never start inside a word, a longer path, or after "C:" or "https:".
        start = r"(?<![\w\\/.:-])"
    elif re.fullmatch(r"[A-Za-z]:", parts[0]):
        # A drive path may follow \\?\ or file:///, but never a word character.
        start = r"(?<![\w.-])"
    else:
        # A relative root never starts inside a word or a longer path.
        start = r"(?<![\w\\/.-])"
    return re.compile(start + prefix + body + end, re.IGNORECASE)


def redact_local_paths(text: str, roots: dict[str, Path]) -> str:
    """Replace local root paths in ``text`` with ``<label>``, longest root first."""
    if not text:
        return text
    candidates: list[tuple[str, Path]] = []
    for label, root in roots.items():
        candidates.append((label, root))
        try:
            candidates.append((label, root.resolve()))
        except OSError:
            pass
    candidates.sort(key=lambda item: len(str(item[1])), reverse=True)
    out = text
    for label, root in candidates:
        pattern = _root_pattern(root)
        if pattern is not None:
            out = pattern.sub(f"<{label}>", out)
    return out


def _redact_mapping(value: Any, roots: dict[str, Path]) -> Any:
    if isinstance(value, str):
        return redact_local_paths(value, roots)
    if isinstance(value, list):
        return [_redact_mapping(item, roots) for item in value]
    if isinstance(value, dict):
        return {k: _redact_mapping(v, roots) for k, v in value.items()}
    return value


def extract_event_ids_from_evtx_result(result: dict[str, Any]) -> set[str]:
    ids: set[str] = set()
    for row in result.get("records") or []:
        if not isinstance(row, dict):
            continue
        for key in ("EventId", "EventID", "Id", "ID"):
            if key in row and row[key] not in (None, ""):
                ids.add(str(row[key]).strip())
                break
    return ids


def hayabusa_metrics_from_result(result: dict[str, Any]) -> dict[str, Any]:
    alert_events, rule_title_counts = summarize_rule_titles(result.get("records") or [])
    exact = result.get("counts_exact") or {}
    precomputed = result.get("alert_counts_by_level")
    levels = ("low", "medium", "high", "critical")
    use_precomputed = isinstance(precomputed, dict) and all(exact.get(level) for level in levels)
    if use_precomputed and isinstance(precomputed, dict):
        alert_by_level: dict[str, int] = {str(k): int(v) for k, v in precomputed.items()}
    else:
        event_level_counts: Counter[str] = Counter()
        for event in alert_events:
            level = event.get("level")
            if level and level != "info":
                event_level_counts[str(level)] += 1
        alert_by_level = dict(event_level_counts)
    partial = bool(result.get("partial_events") or result.get("truncated"))
    metrics: dict[str, Any] = {
        "status": "error" if result.get("error") else result.get("status", "SUCCESS"),
        "error": result.get("error"),
        "warnings": result.get("warnings") or [],
        "minimum_rule_level": result.get("minimum_rule_level"),
        "record_count": result.get("record_count"),
        "returned_record_count": result.get("returned_record_count"),
        "truncated": result.get("truncated"),
        "partial": partial,
        "alert_counts_by_level": alert_by_level,
        "counts_exact": exact,
        "rule_title_counts": rule_title_counts,
        "alert_events": alert_events,
    }
    medium_records = result.get("medium_records")
    if medium_records is not None:
        medium_alerts, medium_titles = summarize_rule_titles(medium_records)
        metrics["medium_alert_events"] = medium_alerts
        metrics["medium_rule_title_counts"] = medium_titles
        metrics["medium_truncated"] = bool(result.get("medium_truncated"))
    return metrics


def _record_count_at_floor(run: dict[str, Any]) -> int:
    return int(run.get("record_count") or 0)


def _derive_level_counts_from_record_counts(
    rc_low: int,
    rc_medium: int,
    rc_high: int,
    rc_critical: int,
) -> dict[str, int]:
    return {
        "low": max(0, rc_low - rc_medium),
        "medium": max(0, rc_medium - rc_high),
        "high": max(0, rc_high - rc_critical),
        "critical": max(0, rc_critical),
    }


def run_hayabusa_with_exact_counts(module: Any, cfg: Any, path: Path, max_records: int) -> dict[str, Any]:
    levels = ("low", "medium", "high", "critical")
    base = module.analyze_evtx_with_hayabusa_impl(cfg, str(path), "low", max_records)
    if base.get("error") or str(base.get("status") or "").upper() == "DEGRADED":
        base["counts_exact"] = {level: False for level in levels}
        return base

    if not base.get("truncated"):
        base["counts_exact"] = {level: True for level in levels}
        base["partial_events"] = False
        return base

    supplemental: dict[str, dict[str, Any]] = {}
    reruns_ok = True
    supplemental_error: str | None = None
    record_counts: dict[str, int] = {"low": _record_count_at_floor(base)}
    rerun_medium: dict[str, Any] | None = None

    for level in HAYABUSA_LEVEL_ORDER[1:]:
        rerun = module.analyze_evtx_with_hayabusa_impl(cfg, str(path), level, max_records)
        supplemental[level] = rerun
        normalized = normalize_alert_level(level) or level
        if level == "medium":
            rerun_medium = rerun
        rerun_failure = rerun.get("error") or (
            "; ".join(str(w) for w in rerun.get("warnings") or []) or "DEGRADED"
            if str(rerun.get("status") or "").upper() == "DEGRADED"
            else None
        )
        if rerun_failure:
            reruns_ok = False
            if supplemental_error is None:
                supplemental_error = f"supplemental Hayabusa run failed at {normalized}: {rerun_failure}"
            continue
        record_counts[normalized] = _record_count_at_floor(rerun)

    combined = dict(base)
    combined["records"] = list(base.get("records") or [])
    combined["partial_events"] = True

    if reruns_ok and all(k in record_counts for k in ("low", "medium", "high", "critical")):
        combined["alert_counts_by_level"] = _derive_level_counts_from_record_counts(
            record_counts["low"],
            record_counts["medium"],
            record_counts["high"],
            record_counts["critical"],
        )
        combined["counts_exact"] = {level: True for level in levels}
    else:
        combined["counts_exact"] = {level: False for level in levels}
        if supplemental_error:
            combined["error"] = supplemental_error

    if rerun_medium is not None and not rerun_medium.get("error"):
        if str(rerun_medium.get("status") or "").upper() != "DEGRADED":
            combined["medium_records"] = rerun_medium.get("records")
            combined["medium_truncated"] = bool(rerun_medium.get("truncated"))

    combined["supplemental_runs"] = {
        k: {
            "status": v.get("status"),
            "truncated": v.get("truncated"),
            "record_count": v.get("record_count"),
            "error": v.get("error"),
            "warnings": v.get("warnings") or [],
        }
        for k, v in supplemental.items()
    }
    return combined


def evtx_metrics_from_result(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": "error" if result.get("error") else result.get("status", "SUCCESS"),
        "error": result.get("error"),
        "record_count": result.get("record_count"),
        "returned_record_count": result.get("returned_record_count"),
        "truncated": result.get("truncated"),
        "event_ids": sorted(extract_event_ids_from_evtx_result(result)),
        "warnings": result.get("warnings") or [],
    }


def process_file(
    module: Any,
    cfg: Any,
    path: Path,
    dataset_dir: Path,
    key_entry: dict[str, Any] | None,
    work_dir: Path,
    index: int,
    max_records: int,
    max_file_bytes: int,
    redact_roots: dict[str, Path],
) -> dict[str, Any]:
    rel = path.relative_to(dataset_dir).as_posix()
    errors: list[str] = []
    size_bytes = path.stat().st_size

    if size_bytes > max_file_bytes:
        return {
            "relpath": rel,
            "sha256": None,
            "size_bytes": size_bytes,
            "status": "skipped",
            "skip_reason": redact_local_paths(
                f"exceeds max file bytes ({max_file_bytes})",
                redact_roots,
            ),
            "evtx_header": {},
            "evtx_ecmd": {},
            "hayabusa": {},
        }

    file_sha: str | None = None
    if key_entry is not None:
        file_sha = sha256_file(path)
        expected = str(key_entry.get("sha256"))
        if file_sha != expected:
            msg = redact_local_paths(
                f"sha256 mismatch (expected {expected}, got {file_sha})",
                redact_roots,
            )
            return {
                "relpath": rel,
                "sha256": file_sha,
                "size_bytes": size_bytes,
                "status": "error",
                "errors": [msg],
                "evtx_header": {},
                "evtx_ecmd": {},
                "hayabusa": {},
            }
    if file_sha is None:
        file_sha = sha256_file(path)

    header_stats = evtx_header_dict(path)

    evtx_raw = module.parse_windows_artifact_with_eztools_impl(
        cfg, str(path), artifact_type="evtx", max_records=max_records
    )
    hayabusa_raw = run_hayabusa_with_exact_counts(module, cfg, path, max_records)

    rel_digest = hashlib.sha256(rel.encode("utf-8")).hexdigest()
    raw_name = f"{index:05d}__{rel_digest[:12]}.json"
    raw_path = work_dir / raw_name
    raw_path.parent.mkdir(parents=True, exist_ok=True)
    raw_path.write_text(json.dumps({"evtx_ecmd": evtx_raw, "hayabusa": hayabusa_raw}, indent=2), encoding="utf-8")

    evtx_block = evtx_metrics_from_result(evtx_raw)
    hayabusa_block = hayabusa_metrics_from_result(hayabusa_raw)
    header_block = dict(header_stats)

    for block in (header_block, evtx_block, hayabusa_block):
        if block.get("error"):
            block["error"] = redact_local_paths(str(block["error"]), redact_roots)
        if "warnings" in block:
            block["warnings"] = [redact_local_paths(str(w), redact_roots) for w in block["warnings"] or []]

    supplemental = hayabusa_raw.get("supplemental_runs")
    if supplemental:
        hayabusa_block["supplemental_runs"] = _redact_mapping(supplemental, redact_roots)

    errors_redacted = [redact_local_paths(str(e), redact_roots) for e in errors]

    return {
        "relpath": rel,
        "sha256": file_sha,
        "size_bytes": size_bytes,
        "status": "ok" if not errors_redacted else "error",
        "errors": errors_redacted,
        "raw_artifact_name": raw_name,
        "evtx_header": header_block,
        "evtx_ecmd": evtx_block,
        "hayabusa": hayabusa_block,
    }


def tool_provenance(module: Any, cfg: Any) -> dict[str, Any]:
    info = module.get_artifact_forensic_info_impl(cfg)
    analyzers = info.get("analyzers") or {}
    hayabusa = analyzers.get("hayabusa") or {}
    hayabusa_integrity = hayabusa.get("integrity") or {}
    evtxecmd = analyzers.get("evtxecmd") or {}
    evtx_version = evtxecmd.get("version")
    if evtx_version is None:
        evtx_version = evtxecmd.get("tested_version")
    evtx_integrity = evtxecmd.get("integrity") or {}
    return {
        "hayabusa": {
            "version": hayabusa.get("version"),
            "analyzer_sha256": hayabusa_integrity.get("sha256"),
        },
        "evtxecmd": {
            "version": evtx_version,
            "analyzer_sha256": evtx_integrity.get("sha256"),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", choices=["evtx-to-mitre-attack", "evtx-baseline"], required=True)
    parser.add_argument("--dataset-dir", type=Path, required=True)
    parser.add_argument("--key", type=Path, default=None)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--results-dir", type=Path, default=None)
    parser.add_argument("--max-file-bytes", type=int, default=None)
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args()

    if args.limit is not None and args.limit < 0:
        parser.error("--limit must be >= 0")
    if args.max_file_bytes is not None and not (
        MAX_FILE_BYTES_MIN <= args.max_file_bytes <= MAX_FILE_BYTES_MAX
    ):
        parser.error(
            f"--max-file-bytes must be between {MAX_FILE_BYTES_MIN} and {MAX_FILE_BYTES_MAX}"
        )

    dataset_dir = args.dataset_dir.resolve()
    if not dataset_dir.is_dir():
        parser.error(f"--dataset-dir is not a directory: {dataset_dir}")

    git_info = git_revision()

    work_dir = resolve_work_dir(args.work_dir, repo_root_from_validation())
    results_dir = (
        args.results_dir.resolve()
        if args.results_dir
        else (VALIDATION / "results" / args.dataset).resolve()
    )
    results_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    if args.dataset == "evtx-to-mitre-attack" and args.key is None:
        args.key = VALIDATION / "answer_keys" / "evtx-to-mitre-attack.json"

    meta = dataset_meta(args.dataset)
    key_by = load_key(args.key.resolve() if args.key else None)

    non_default: dict[str, Any] = {}
    if args.limit is not None:
        non_default["limit"] = args.limit
    if args.max_file_bytes is not None:
        non_default["max_file_bytes"] = args.max_file_bytes

    os.environ["ARTIFACT_EVIDENCE_ROOTS"] = str(dataset_dir)
    tool_tmp = work_dir / "tool-tmp"
    tool_tmp.mkdir(parents=True, exist_ok=True)
    os.environ["ARTIFACT_WORK_DIR"] = str(tool_tmp)
    module = load_server_module()
    cfg = module.load_config()
    artifact_max_file_bytes_default = int(cfg.max_file_bytes)
    if args.max_file_bytes is not None:
        cfg.max_file_bytes = args.max_file_bytes

    max_file_bytes = args.max_file_bytes if args.max_file_bytes is not None else cfg.max_file_bytes
    max_records = 1000

    redact_roots = {
        "dataset": dataset_dir,
        "work": work_dir,
        "repo": ROOT,
        "home": Path.home(),
    }

    evtx_paths = iter_dataset_evtx(dataset_dir)
    if args.limit is not None:
        evtx_paths = evtx_paths[: args.limit]

    started = datetime.now(timezone.utc)
    per_files: list[dict[str, Any]] = []
    index_map: dict[str, str] = {}
    for index, path in enumerate(evtx_paths):
        rel = path.relative_to(dataset_dir).as_posix()
        result = process_file(
            module,
            cfg,
            path,
            dataset_dir,
            key_by.get(rel),
            work_dir,
            index,
            max_records,
            max_file_bytes,
            redact_roots,
        )
        per_files.append(result)
        raw_name = result.get("raw_artifact_name")
        if isinstance(raw_name, str):
            index_map[raw_name] = rel

    (work_dir / "index.json").write_text(
        json.dumps(index_map, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    ended = datetime.now(timezone.utc)
    per_file_path = results_dir / "per_file.json"
    per_file_path.write_text(json.dumps(per_files, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    summary = build_summary(per_files, args.key.resolve() if args.key else None, args.dataset)
    summary_path = results_dir / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.results_dir is not None:
        non_default["results_dir"] = True

    dataset_block: dict[str, Any] = {
        "id": meta["id"],
        "pinned_ref": meta.get("pinned_ref"),
    }
    if meta.get("archives"):
        dataset_block["archives"] = meta["archives"]

    manifest = {
        "started_at_utc": started.isoformat(),
        "ended_at_utc": ended.isoformat(),
        "git": git_info,
        "core_version": load_agent_core_version(),
        "external_tools_manifest_sha256": manifest_sha256(),
        "tool_provenance": tool_provenance(module, cfg),
        "dataset": dataset_block,
        "python_version": sys.version,
        "platform": platform.platform(),
        "non_default_settings": non_default,
        "artifact_max_file_bytes_default": artifact_max_file_bytes_default,
        "artifact_max_file_bytes_effective": max_file_bytes,
        "max_records": max_records,
    }
    (results_dir / "run_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"Wrote {len(per_files)} per-file metrics to {per_file_path}")


if __name__ == "__main__":
    main()

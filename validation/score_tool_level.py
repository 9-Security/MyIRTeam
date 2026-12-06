#!/usr/bin/env python3
"""Score tool-level validation runs (stdlib only)."""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from validation.label_grammar import (  # noqa: E402
    all_expected_ids_seen,
    expected_id_matches_event,
    level_at_least,
)

MetricBucket = dict[str, Any]

FLAGS = (
    "parsed",
    "expected_ids_seen",
    "detected_low",
    "detected_medium",
    "detected_high",
    "detected_on_expected_id_medium",
)

ATTACK_CATEGORIES = frozenset({"tactic", "apt_multi_step"})
LABELED_DATASETS = frozenset({"evtx-to-mitre-attack"})
DEFAULT_KEYS = {"evtx-to-mitre-attack": ROOT / "validation" / "answer_keys" / "evtx-to-mitre-attack.json"}
_TOOL_ERROR_TRUNC = 300

METRIC_DEFINITIONS = {
    "parsed": "EvtxECmd returned at least one record for the file.",
    "expected_ids_seen": (
        "Every event ID in the filename label appears in the EvtxECmd output. Files whose "
        "EvtxECmd output was truncated or byte-limited are left out of n."
    ),
    "detected_low": (
        "File-level: Hayabusa raised at least one alert of this level or higher anywhere in "
        "the file. Not matched to the labeled technique, so it is not recall."
    ),
    "detected_medium": "As detected_low, at medium or higher.",
    "detected_high": "As detected_low, at high or higher.",
    "detected_on_expected_id_medium": (
        "Event-matched: at least one medium-or-higher Hayabusa alert on an event ID from the "
        "filename label. Files whose retained alerts were truncated without such a hit are "
        "indeterminate, left out of n, and listed in detected_on_expected_id_indeterminate_files."
    ),
    "n_zero": "A metric with n == 0 has rate and wilson95 null.",
}


def wilson95(hits: int, n: int) -> list[float]:
    if n <= 0:
        return [0.0, 0.0]
    z = 1.959963984540054
    phat = hits / n
    denom = 1 + z * z / n
    centre = phat + z * z / (2 * n)
    margin = z * math.sqrt((phat * (1 - phat) + z * z / (4 * n)) / n)
    lo = (centre - margin) / denom
    hi = (centre + margin) / denom
    return [max(0.0, lo), min(1.0, hi)]


def metric(hits: int, n: int) -> MetricBucket:
    if n <= 0:
        return {"hits": hits, "n": n, "rate": None, "wilson95": None}
    return {"hits": hits, "n": n, "rate": hits / n, "wilson95": wilson95(hits, n)}


def hayabusa_failed(hayabusa: dict[str, Any]) -> bool:
    """A Hayabusa error or DEGRADED run (non-zero exit, unparseable rows, source changed)."""
    return bool(hayabusa.get("error")) or str(hayabusa.get("status") or "").upper() == "DEGRADED"


def hayabusa_failure_text(hayabusa: dict[str, Any]) -> str:
    if hayabusa.get("error"):
        return truncate_tool_error_text(hayabusa.get("error"))
    warnings = hayabusa.get("warnings") or []
    detail = "; ".join(str(w) for w in warnings) if warnings else "Hayabusa run DEGRADED"
    return truncate_tool_error_text(detail)


def truncate_tool_error_text(error: Any) -> str:
    text = str(error or "")
    if len(text) <= _TOOL_ERROR_TRUNC:
        return text
    return text[:_TOOL_ERROR_TRUNC]


def evtx_ecmd_byte_limited(evtx_block: dict[str, Any]) -> bool:
    warnings = evtx_block.get("warnings") or []
    return any("byte limit" in str(w).lower() for w in warnings)


def header_record_count(item: dict[str, Any]) -> int | None:
    block = item.get("evtx_header")
    if not isinstance(block, dict) or block.get("error"):
        return None
    return int(block.get("record_count") or 0)


def resolve_event_denominator(items: list[dict[str, Any]]) -> tuple[int, str, int, list[dict[str, Any]]]:
    """Return (denominator, source, evtx_ecmd_sum, ecmd_below_header_list)."""
    ecmd_total = 0
    denominator = 0
    below_header: list[dict[str, Any]] = []

    if not items:
        return 0, "evtx_ecmd_fallback", 0, []

    use_header = all("evtx_header" in item for item in items)

    for item in items:
        evtx = item.get("evtx_ecmd") or {}
        if evtx.get("error"):
            continue
        _ids, ecmd_count, _trunc = extract_evtx_event_ids(evtx)
        ecmd_total += ecmd_count
        header_count = header_record_count(item)
        if use_header:
            if header_count is not None:
                denominator += header_count
            else:
                denominator += ecmd_count
        if header_count is not None and ecmd_count < header_count:
            below_header.append(
                {
                    "relpath": item.get("relpath"),
                    "evtx_ecmd_record_count": ecmd_count,
                    "header_record_count": header_count,
                }
            )

    if use_header:
        return denominator, "evtx_header", ecmd_total, below_header
    return ecmd_total, "evtx_ecmd_fallback", ecmd_total, below_header


def extract_evtx_event_ids(evtx_block: dict[str, Any]) -> tuple[set[str], int, bool]:
    if evtx_block.get("error"):
        return set(), 0, False
    ids = {str(x) for x in evtx_block.get("event_ids") or []}
    record_count = int(evtx_block.get("record_count") or 0)
    truncated = bool(evtx_block.get("truncated"))
    return ids, record_count, truncated


def hayabusa_level_counts(hayabusa: dict[str, Any]) -> dict[str, int]:
    counts = hayabusa.get("alert_counts_by_level") or {}
    return {str(k): int(v) for k, v in counts.items()}


def hayabusa_has_level(hayabusa: dict[str, Any], minimum: str) -> bool:
    for level, count in hayabusa_level_counts(hayabusa).items():
        if count > 0 and level_at_least(level, minimum):
            return True
    return False


def hayabusa_on_expected_medium(hayabusa: dict[str, Any], expected_ids: list[str]) -> bool:
    for row in hayabusa.get("alert_events") or []:
        if not isinstance(row, dict):
            continue
        if not level_at_least(row.get("level"), "medium"):
            continue
        if any(expected_id_matches_event(row.get("event_id"), token) for token in expected_ids):
            return True
    return False


def labeled_file_excluded(item: dict[str, Any]) -> bool:
    status = str(item.get("status") or "ok")
    return status in {"skipped", "error"}


def labeled_file_exclusion(item: dict[str, Any]) -> dict[str, str]:
    status = str(item.get("status") or "ok")
    rel = str(item["relpath"])
    if status == "skipped":
        return {
            "relpath": rel,
            "status": status,
            "reason": str(item.get("skip_reason") or "skipped"),
        }
    errors = item.get("errors") or []
    reason = "; ".join(str(e) for e in errors) if errors else str(item.get("error") or "error")
    return {"relpath": rel, "status": status, "reason": reason}


def score_labeled_file(per_file: dict[str, Any], key_entry: dict[str, Any]) -> dict[str, Any]:
    expected = [str(x) for x in key_entry.get("expected_event_ids") or []]
    evtx = per_file.get("evtx_ecmd") or {}
    hayabusa = per_file.get("hayabusa") or {}

    hayabusa_tool_error = hayabusa_failed(hayabusa)
    evtxecmd_tool_error = bool(evtx.get("error"))

    event_ids, record_count, evtx_truncated = extract_evtx_event_ids(evtx)
    evtx_truncated = evtx_truncated or evtx_ecmd_byte_limited(evtx)
    parsed = not evtxecmd_tool_error and record_count >= 1
    has_expected = bool(expected)
    expected_seen = (
        has_expected
        and not evtxecmd_tool_error
        and not evtx_truncated
        and all_expected_ids_seen(event_ids, expected)
    )

    on_expected = hayabusa_on_expected_medium(hayabusa, expected) if has_expected else False
    hayabusa_truncated = bool(hayabusa.get("truncated") or hayabusa.get("partial"))
    detected_on_expected_id_indeterminate = bool(
        has_expected
        and not hayabusa_tool_error
        and hayabusa_truncated
        and not on_expected
    )

    return {
        "parsed": parsed,
        "expected_ids_seen": expected_seen,
        "expected_ids_truncated": bool(has_expected and evtx_truncated),
        "hayabusa_tool_error": hayabusa_tool_error,
        "evtxecmd_tool_error": evtxecmd_tool_error,
        "detected_low": not hayabusa_tool_error and hayabusa_has_level(hayabusa, "low"),
        "detected_medium": not hayabusa_tool_error and hayabusa_has_level(hayabusa, "medium"),
        "detected_high": not hayabusa_tool_error and hayabusa_has_level(hayabusa, "high"),
        "detected_on_expected_id_medium": bool(
            has_expected
            and not hayabusa_tool_error
            and not detected_on_expected_id_indeterminate
            and on_expected
        ),
        "detected_on_expected_id_indeterminate": detected_on_expected_id_indeterminate,
    }


def _counts_for_flag(flag: str, scores: dict[str, Any], key_entry: dict[str, Any]) -> bool:
    """Return True if this file should contribute to metric n for flag."""
    if flag == "expected_ids_seen":
        if not key_entry.get("expected_event_ids"):
            return False
        if scores.get("expected_ids_truncated"):
            return False
        if scores.get("evtxecmd_tool_error"):
            return False
        return True
    if flag == "detected_on_expected_id_medium":
        if not key_entry.get("expected_event_ids"):
            return False
        if scores.get("hayabusa_tool_error"):
            return False
        if scores.get("detected_on_expected_id_indeterminate"):
            return False
        return True
    if flag.startswith("detected_"):
        if scores.get("hayabusa_tool_error"):
            return False
        return True
    return True


def _pack_group(
    items: list[dict[str, Any]],
    key_by: dict[str, dict[str, Any]],
    predicate: Any,
) -> dict[str, MetricBucket]:
    hits = {k: 0 for k in FLAGS}
    n_map = {k: 0 for k in FLAGS}
    for item in items:
        if labeled_file_excluded(item):
            continue
        rel = str(item["relpath"])
        key_entry = key_by.get(rel, {})
        if not predicate(key_entry):
            continue
        scores = score_labeled_file(item, key_entry)
        for flag in FLAGS:
            if not _counts_for_flag(flag, scores, key_entry):
                continue
            n_map[flag] += 1
            if scores.get(flag):
                hits[flag] += 1
    return {flag: metric(hits[flag], n_map[flag]) for flag in FLAGS}


def accumulate_labeled(per_files: list[dict[str, Any]], key_by: dict[str, dict[str, Any]]) -> dict[str, Any]:
    overall = _pack_group(
        per_files,
        key_by,
        lambda k: str(k.get("category") or "tactic") in ATTACK_CATEGORIES,
    )

    tactics = sorted({str(k.get("tactic_id") or "_none") for k in key_by.values()} | {"_none"})
    per_tactic = {
        tactic: _pack_group(per_files, key_by, lambda k, t=tactic: str(k.get("tactic_id") or "_none") == t)
        for tactic in tactics
        if any(
            str(key_by.get(str(item["relpath"]), {}).get("tactic_id") or "_none") == tactic
            for item in per_files
        )
    }

    categories = sorted({str(k.get("category") or "tactic") for k in key_by.values()} | {"tactic"})
    per_category = {
        cat: _pack_group(
            per_files,
            key_by,
            lambda k, c=cat: str(k.get("category") or "tactic") == c,
        )
        for cat in categories
        if any(
            str(key_by.get(str(item["relpath"]), {}).get("category") or "tactic") == cat for item in per_files
        )
    }

    undetected_medium: list[dict[str, Any]] = []
    truncated_expected: list[str] = []
    indeterminate_expected: list[str] = []
    hayabusa_tool_errors: list[dict[str, str]] = []
    evtxecmd_tool_errors: list[dict[str, str]] = []
    excluded_files: list[dict[str, str]] = []

    for item in per_files:
        rel = str(item["relpath"])
        if labeled_file_excluded(item):
            excluded_files.append(labeled_file_exclusion(item))
            continue
        key_entry = key_by.get(rel, {})
        scores = score_labeled_file(item, key_entry)
        if scores.get("expected_ids_truncated"):
            truncated_expected.append(rel)
        if scores.get("detected_on_expected_id_indeterminate"):
            indeterminate_expected.append(rel)
        if scores.get("hayabusa_tool_error"):
            hayabusa = item.get("hayabusa") or {}
            hayabusa_tool_errors.append({"relpath": rel, "error": hayabusa_failure_text(hayabusa)})
        if scores.get("evtxecmd_tool_error"):
            evtx = item.get("evtx_ecmd") or {}
            evtxecmd_tool_errors.append(
                {"relpath": rel, "error": truncate_tool_error_text(evtx.get("error"))}
            )
        category = str(key_entry.get("category") or "tactic")
        if category not in ATTACK_CATEGORIES:
            continue
        if scores.get("hayabusa_tool_error"):
            continue
        if not scores["detected_medium"]:
            undetected_medium.append(
                {
                    "relpath": rel,
                    "tactic_id": key_entry.get("tactic_id"),
                    "technique_id": key_entry.get("technique_id"),
                }
            )

    consistency_hits = 0
    consistency_n = 0
    header_mismatches: list[dict[str, Any]] = []

    for item in per_files:
        if labeled_file_excluded(item):
            continue
        evtx = item.get("evtx_ecmd") or {}
        if evtx.get("error"):
            continue
        header_count = header_record_count(item)
        if header_count is None:
            continue
        if evtx_ecmd_byte_limited(evtx):
            continue
        _ids, ecmd_count, _trunc = extract_evtx_event_ids(evtx)
        consistency_n += 1
        if ecmd_count == header_count:
            consistency_hits += 1
        else:
            header_mismatches.append(
                {
                    "relpath": str(item["relpath"]),
                    "evtx_ecmd_record_count": ecmd_count,
                    "header_record_count": header_count,
                }
            )

    return {
        "overall": overall,
        "per_tactic": per_tactic,
        "per_category": per_category,
        "undetected_at_medium": undetected_medium,
        "expected_ids_truncated_files": truncated_expected,
        "detected_on_expected_id_indeterminate_files": indeterminate_expected,
        "key_coverage": key_coverage(per_files, key_by),
        "excluded_files": excluded_files,
        "hayabusa_tool_errors": hayabusa_tool_errors,
        "evtxecmd_tool_errors": evtxecmd_tool_errors,
        "evtx_ecmd_header_record_count_consistency": metric(consistency_hits, consistency_n),
        "evtx_ecmd_header_record_count_mismatches": header_mismatches,
    }


def key_coverage(per_files: list[dict[str, Any]], key_by: dict[str, dict[str, Any]]) -> dict[str, Any]:
    scored = {str(item["relpath"]) for item in per_files}
    return {
        "per_file_missing_from_key": sorted(scored - key_by.keys()),
        "key_missing_from_per_file": sorted(key_by.keys() - scored),
    }


def _source_of(relpath: Any) -> str:
    return str(relpath or "").replace("\\", "/").split("/", 1)[0] or "_root"


def baseline_breakdown(items: list[dict[str, Any]]) -> dict[str, Any]:
    """Per-source totals, non-empty file count and the largest denominator contributors."""
    per_source: dict[str, dict[str, int]] = {}
    contributors: list[dict[str, Any]] = []
    non_empty = 0
    beyond_header = 0
    for item in items:
        raw_header = item.get("evtx_header")
        header: dict[str, Any] = raw_header if isinstance(raw_header, dict) else {}
        records = header_record_count(item)
        if records is None:
            _ids, records, _trunc = extract_evtx_event_ids(item.get("evtx_ecmd") or {})
        beyond_header += int(header.get("records_beyond_header") or 0)
        if records > 0:
            non_empty += 1
        counts = hayabusa_level_counts(item.get("hayabusa") or {})
        medium_plus = sum(c for lvl, c in counts.items() if level_at_least(lvl, "medium"))
        high_plus = sum(c for lvl, c in counts.items() if level_at_least(lvl, "high"))
        bucket = per_source.setdefault(
            _source_of(item.get("relpath")),
            {"files": 0, "event_records": 0, "alerts_medium_plus": 0, "alerts_high_plus": 0},
        )
        bucket["files"] += 1
        bucket["event_records"] += records
        bucket["alerts_medium_plus"] += medium_plus
        bucket["alerts_high_plus"] += high_plus
        contributors.append(
            {"relpath": item.get("relpath"), "event_records": records, "alerts_medium_plus": medium_plus}
        )
    contributors.sort(key=lambda c: c["event_records"], reverse=True)
    return {
        "files_with_records": non_empty,
        "records_beyond_header_excluded": beyond_header,
        "per_source": per_source,
        "largest_files": contributors[:5],
    }


def score_baseline(per_files: list[dict[str, Any]]) -> dict[str, Any]:
    analyzed = 0
    skipped: Counter[str] = Counter()
    files_tool_error: list[dict[str, Any]] = []
    analyzed_items: list[dict[str, Any]] = []
    alert_counts: Counter[str] = Counter()
    medium_plus = 0
    high_plus = 0
    title_counter: Counter[str] = Counter()
    title_levels: dict[str, str] = {}
    rule_titles_partial_files: list[dict[str, Any]] = []

    for item in per_files:
        if item.get("status") != "ok":
            if item.get("status") == "error" and item.get("errors"):
                reason = "; ".join(str(e) for e in item["errors"])
            else:
                reason = str(
                    item.get("skip_reason") or item.get("error") or item.get("status") or "unknown"
                )
            skipped[reason] += 1
            continue

        evtx = item.get("evtx_ecmd") or {}
        hayabusa = item.get("hayabusa") or {}
        evtx_err = evtx.get("error")
        hayabusa_err = hayabusa_failure_text(hayabusa) if hayabusa_failed(hayabusa) else None
        if evtx_err or hayabusa_err:
            entry: dict[str, Any] = {"relpath": item.get("relpath")}
            if evtx_err:
                entry["evtx_ecmd_error"] = truncate_tool_error_text(evtx_err)
            if hayabusa_err:
                entry["hayabusa_error"] = truncate_tool_error_text(hayabusa_err)
            files_tool_error.append(entry)
            continue

        analyzed += 1
        analyzed_items.append(item)
        level_counts = hayabusa_level_counts(hayabusa)
        if hayabusa.get("partial"):
            rule_titles_partial_files.append(
                {
                    "relpath": str(item.get("relpath")),
                    "alert_counts_by_level": level_counts,
                }
            )
        for level, count in level_counts.items():
            alert_counts[level] += count
            if level_at_least(level, "medium"):
                medium_plus += count
            if level_at_least(level, "high"):
                high_plus += count
        for alert in hayabusa.get("rule_title_counts") or []:
            if not isinstance(alert, dict):
                continue
            title = str(alert.get("rule_title"))
            alert_level = alert.get("level")
            count = int(alert.get("count") or 0)
            if level_at_least(str(alert_level) if alert_level else None, "medium") and title:
                title_counter[title] += count
                title_levels.setdefault(title, str(alert_level))

    denominator, denominator_source, ecmd_total, ecmd_below_header = resolve_event_denominator(analyzed_items)

    return {
        "files_analyzed": analyzed,
        **baseline_breakdown(analyzed_items),
        "files_skipped": dict(skipped),
        "files_tool_error": files_tool_error,
        "event_denominator_source": denominator_source,
        "total_event_records": denominator,
        "total_evtx_ecmd_events": ecmd_total,
        "evtx_ecmd_record_count_below_header_files": ecmd_below_header,
        "hayabusa_alert_counts_by_level": dict(alert_counts),
        "alerts_per_1000_events_medium_plus": (1000.0 * medium_plus / denominator) if denominator else None,
        "alerts_per_1000_events_high_plus": (1000.0 * high_plus / denominator) if denominator else None,
        "top_rule_titles_medium_plus": [
            {"rule_title": t, "count": c, "level": title_levels.get(t)}
            for t, c in title_counter.most_common(25)
        ],
        "top_rule_titles_complete": not rule_titles_partial_files,
        "rule_titles_partial_files": rule_titles_partial_files,
    }


def build_summary(per_files: list[dict[str, Any]], key_path: Path | None, dataset_id: str) -> dict[str, Any]:
    if dataset_id in LABELED_DATASETS:
        path = key_path or DEFAULT_KEYS[dataset_id]
        key = json.loads(path.read_text(encoding="utf-8"))
        key_by = {str(e["relpath"]): e for e in key.get("entries", [])}
        if not key_by:
            raise SystemExit(f"answer key for {dataset_id} has no entries: {path.name}")
        labeled = accumulate_labeled(per_files, key_by)
        labeled["metric_definitions"] = METRIC_DEFINITIONS
        return {"dataset_id": dataset_id, "labeled": labeled}
    return {"dataset_id": dataset_id, "baseline": score_baseline(per_files)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--per-file", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--key", type=Path, default=None)
    parser.add_argument("--dataset", default="evtx-to-mitre-attack")
    args = parser.parse_args()

    per_files = json.loads(args.per_file.read_text(encoding="utf-8"))
    if not isinstance(per_files, list):
        raise SystemExit("per-file JSON must be a list")
    summary = build_summary(per_files, args.key, args.dataset)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote summary to {args.out}")


if __name__ == "__main__":
    main()

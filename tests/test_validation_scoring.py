"""Unit tests for phase-A validation grammar and scoring (stdlib only)."""

from __future__ import annotations

from pathlib import Path, PurePosixPath, PureWindowsPath
import struct
import sys
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from validation.evtx_header import (  # noqa: E402
    CHUNK_SIZE,
    FILE_HEADER_BLOCK_SIZE,
    FILE_HEADER_MAGIC,
    CHUNK_MAGIC,
    read_evtx_header,
)
from validation.label_grammar import (  # noqa: E402
    expected_id_matches_event,
    level_at_least,
    normalize_alert_level,
    normalize_technique_id,
    parse_expected_event_ids_from_stem,
    token_is_short_for_review,
)
from validation.repo_paths import is_path_inside_repo, resolve_work_dir  # noqa: E402
from validation.dataset_files import iter_dataset_evtx  # noqa: E402
from validation.run_tool_level import (  # noqa: E402
    _derive_level_counts_from_record_counts,
    _root_pattern,
    hayabusa_metrics_from_result,
    redact_local_paths,
    run_hayabusa_with_exact_counts,
)
from validation.score_tool_level import (  # noqa: E402
    accumulate_labeled,
    build_summary,
    evtx_ecmd_failed,
    hayabusa_failed,
    metric,
    resolve_event_denominator,
    score_baseline,
    score_labeled_file,
    wilson95,
)


def build_synthetic_evtx(
    chunks: list[tuple[int, int, bytes]],
    *,
    file_magic: bytes = FILE_HEADER_MAGIC,
    header_chunk_count: int | None = None,
    total_size: int | None = None,
) -> bytes:
    listed = header_chunk_count if header_chunk_count is not None else len(chunks)
    header = bytearray(FILE_HEADER_BLOCK_SIZE)
    header[0:8] = file_magic
    struct.pack_into("<H", header, 42, listed)
    parts = [bytes(header)]
    for first, last, magic in chunks:
        chunk = bytearray(CHUNK_SIZE)
        chunk[0:8] = magic
        struct.pack_into("<QQ", chunk, 8, first, last)
        parts.append(bytes(chunk))
    blob = b"".join(parts)
    if total_size is not None:
        if total_size < len(blob):
            return blob[:total_size]
        return blob + (b"\x00" * (total_size - len(blob)))
    return blob


def test_evtx_header_reader_synthetic() -> None:
    normal = build_synthetic_evtx([(1, 10, CHUNK_MAGIC), (11, 20, CHUNK_MAGIC)])
    with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tmp:
        path = Path(tmp.name)
        path.write_bytes(normal)
    try:
        stats = read_evtx_header(path)
        assert stats["error"] is None
        assert stats["record_count"] == 20
        assert stats["chunks_valid"] == 2
        assert stats["chunks_invalid"] == 0
    finally:
        path.unlink(missing_ok=True)

    bad_chunk = build_synthetic_evtx([(1, 5, CHUNK_MAGIC), (6, 10, b"BadChnk\x00")])
    with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tmp:
        path = Path(tmp.name)
        path.write_bytes(bad_chunk)
    try:
        stats = read_evtx_header(path)
        assert stats["record_count"] == 5
        assert stats["chunks_invalid"] == 1
    finally:
        path.unlink(missing_ok=True)

    inverted = build_synthetic_evtx([(1, 10, CHUNK_MAGIC), (20, 5, CHUNK_MAGIC)])
    with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tmp:
        path = Path(tmp.name)
        path.write_bytes(inverted)
    try:
        stats = read_evtx_header(path)
        assert stats["record_count"] == 10
        assert stats["chunks_invalid"] == 1
    finally:
        path.unlink(missing_ok=True)

    empty_and_huge = build_synthetic_evtx(
        [(1, 0xFFFFFFFFFFFFFFFF, CHUNK_MAGIC), (1, 10, CHUNK_MAGIC), (1, 10_000_000, CHUNK_MAGIC)]
    )
    with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tmp:
        path = Path(tmp.name)
        path.write_bytes(empty_and_huge)
    try:
        stats = read_evtx_header(path)
        assert stats["record_count"] == 10
        assert stats["chunks_valid"] == 2
        assert stats["chunks_invalid"] == 1
    finally:
        path.unlink(missing_ok=True)

    wrong_magic = build_synthetic_evtx([(1, 1, CHUNK_MAGIC)], file_magic=b"NotEvtx\x00")
    with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tmp:
        path = Path(tmp.name)
        path.write_bytes(wrong_magic)
    try:
        stats = read_evtx_header(path)
        assert stats["error"] == "invalid EVTX file magic"
        assert stats["record_count"] == 0
    finally:
        path.unlink(missing_ok=True)

    truncated = build_synthetic_evtx([(1, 10, CHUNK_MAGIC)], total_size=FILE_HEADER_BLOCK_SIZE + 1024)
    with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tmp:
        path = Path(tmp.name)
        path.write_bytes(truncated)
    try:
        stats = read_evtx_header(path)
        assert stats["record_count"] == 0
    finally:
        path.unlink(missing_ok=True)


def test_baseline_event_denominator_header_and_fallback() -> None:
    with_header = {
        "status": "ok",
        "relpath": "a.evtx",
        "evtx_header": {"record_count": 200, "error": None},
        "evtx_ecmd": {"record_count": 100, "truncated": False, "event_ids": []},
        "hayabusa": {"alert_counts_by_level": {"medium": 2}, "rule_title_counts": []},
    }
    denom, source, ecmd_sum, below, above = resolve_event_denominator([with_header])
    assert source == "evtx_header"
    assert denom == 200
    assert ecmd_sum == 100
    assert len(below) == 1

    summary = score_baseline([with_header])
    assert summary["event_denominator_source"] == "evtx_header"
    assert summary["total_event_records"] == 200
    assert summary["alerts_per_1000_events_medium_plus"] == 10.0

    legacy = {
        "status": "ok",
        "relpath": "legacy.evtx",
        "evtx_ecmd": {"record_count": 1000, "truncated": False, "event_ids": []},
        "hayabusa": {
            "alert_counts_by_level": {"medium": 1},
            "rule_title_counts": [],
        },
    }
    summary_legacy = score_baseline([legacy])
    assert summary_legacy["event_denominator_source"] == "evtx_ecmd_fallback"
    assert summary_legacy["total_event_records"] == 1000
    assert summary_legacy["total_evtx_ecmd_events"] == 1000


def test_labeled_evtx_header_consistency() -> None:
    match = {
        "relpath": "ok.evtx",
        "status": "ok",
        "evtx_header": {"record_count": 20, "error": None},
        "evtx_ecmd": {"record_count": 20, "truncated": False, "event_ids": ["1"], "warnings": []},
        "hayabusa": {"truncated": False, "alert_counts_by_level": {}, "alert_events": []},
    }
    mismatch = {
        "relpath": "off.evtx",
        "status": "ok",
        "evtx_header": {"record_count": 30, "error": None},
        "evtx_ecmd": {"record_count": 10, "truncated": False, "event_ids": ["1"], "warnings": []},
        "hayabusa": {"truncated": False, "alert_counts_by_level": {}, "alert_events": []},
    }
    labeled = accumulate_labeled(
        [match, mismatch],
        {
            "ok.evtx": {"expected_event_ids": ["1"], "category": "tactic", "tactic_id": "TA0001"},
            "off.evtx": {"expected_event_ids": ["1"], "category": "tactic", "tactic_id": "TA0001"},
        },
    )
    bucket = labeled["evtx_ecmd_header_record_count_consistency"]
    assert bucket["hits"] == 1 and bucket["n"] == 2
    assert labeled["evtx_ecmd_header_record_count_mismatches"][0]["relpath"] == "off.evtx"


def test_baseline_rule_titles_partial_files() -> None:
    items = [
        {
            "status": "ok",
            "relpath": "partial.evtx",
            "evtx_ecmd": {"record_count": 10, "truncated": False, "event_ids": []},
            "hayabusa": {
                "partial": True,
                "alert_counts_by_level": {"medium": 50, "high": 5},
                "rule_title_counts": [{"rule_title": "Only returned", "count": 1, "level": "medium"}],
            },
        }
    ]
    summary = score_baseline(items)
    assert summary["top_rule_titles_complete"] is False
    assert summary["rule_titles_partial_files"] == [
        {"relpath": "partial.evtx", "alert_counts_by_level": {"medium": 50, "high": 5}}
    ]


def check_filename_grammar() -> None:
    cases: list[tuple[str, list[str]]] = [
        ("ID4688-5145-WMIexec execution via SMB", ["4688", "5145"]),
        ("ID11,13,17,18-PSexec as system execution", ["11", "13", "17", "18"]),
        ("ID4674,6416 New external device connected (PrintNightmare)", ["4674", "6416"]),
        ("ID47x,4661-4662,5136,4688,4697-SAM the admin (CVE-2021-42287)", ["47x", "4661", "4662", "5136", "4688", "4697"]),
        ("ID 4765 failed login attempt", ["4765"]),
        ("ID-4688 process created", ["4688"]),
        ("ID472, 4728 membership change", ["472", "4728"]),
        ("ID 5376, 5379, 5382, 5381, 5382 WSUS activity", ["5376", "5379", "5382", "5381"]),
        ("4624,4674,4688- CrackMap Exec SMB mimikatz", ["4624", "4674", "4688"]),
        ("1-Print spool spawned a CMD shell (PrintNightMare)", ["1"]),
        ("WSUS Remote Code Execution (CVE-2025-59287 filtered", []),
        ("ID5140-5145,4688,4697-Encrypted payload deployed", ["5140", "5145", "4688", "4697"]),
        ("ID1149-RDP success logins to multiple hosts", ["1149"]),
    ]
    for stem, expected in cases:
        ids, _desc, source = parse_expected_event_ids_from_stem(stem)
        assert ids == expected, (stem, ids, expected)
        if expected:
            assert source == "filename"
        else:
            assert source == "none"

    assert token_is_short_for_review("1")
    assert token_is_short_for_review("39")
    assert not token_is_short_for_review("472")
    assert expected_id_matches_event(4724, "47x")
    assert expected_id_matches_event(4799, "47x")
    assert not expected_id_matches_event(4674, "47x")


def check_technique_and_levels() -> None:
    assert normalize_technique_id("T1110.xxx-Brut force") == "T1110"
    assert normalize_technique_id("T1649- Steal certificate") == "T1649"
    assert normalize_technique_id("Antivirus") is None
    assert normalize_alert_level("med") == "medium"
    assert normalize_alert_level("HIGH") == "high"
    assert normalize_alert_level("info") == "info"
    assert level_at_least("med", "medium")
    assert level_at_least("high", "medium")
    assert not level_at_least("low", "medium")
    assert not level_at_least("info", "low")


def check_metric_and_wilson() -> None:
    bucket = metric(2, 4)
    assert bucket["hits"] == 2 and bucket["n"] == 4 and bucket["rate"] == 0.5
    lo, hi = wilson95(2, 4)
    assert 0.0 <= lo <= hi <= 1.0
    assert wilson95(0, 0) == [0.0, 0.0]
    empty = metric(0, 0)
    assert empty["rate"] is None and empty["wilson95"] is None


def check_labeled_scoring() -> None:
    key = {"expected_event_ids": ["4688", "47x"]}
    per_ok = {
        "relpath": "sample.evtx",
        "evtx_ecmd": {
            "record_count": 2,
            "truncated": False,
            "event_ids": ["4688", "4720"],
        },
        "hayabusa": {
            "truncated": False,
            "alert_counts_by_level": {"medium": 1},
            "alert_events": [{"level": "medium", "event_id": "4688", "rule_title": "A"}],
        },
    }
    scores = score_labeled_file(per_ok, key)
    assert scores["parsed"] and scores["expected_ids_seen"]
    assert scores["detected_medium"] and scores["detected_on_expected_id_medium"]

    per_trunc = {
        "relpath": "t.evtx",
        "evtx_ecmd": {"record_count": 5, "truncated": True, "event_ids": ["1"]},
        "hayabusa": {"truncated": False, "alert_counts_by_level": {}, "alert_events": []},
    }
    assert score_labeled_file(per_trunc, key)["expected_ids_truncated"]

    labeled = accumulate_labeled(
        [per_ok],
        {"sample.evtx": {**key, "category": "tactic", "tactic_id": "TA0001"}},
    )
    assert labeled["overall"]["parsed"]["hits"] == 1


def test_hayabusa_tool_error_excluded_from_detection_metrics() -> None:
    key = {"expected_event_ids": ["4688"], "category": "tactic"}
    per_file = {
        "relpath": "err.evtx",
        "evtx_ecmd": {"record_count": 3, "event_ids": ["4688"], "truncated": False},
        "hayabusa": {"error": "timeline quarantined", "alert_counts_by_level": {}, "alert_events": []},
    }
    scores = score_labeled_file(per_file, key)
    assert scores["hayabusa_tool_error"]
    assert not scores["detected_medium"]

    labeled = accumulate_labeled([per_file], {"err.evtx": {**key, "tactic_id": "TA0001"}})
    assert labeled["overall"]["detected_medium"]["n"] == 0
    assert len(labeled["hayabusa_tool_errors"]) == 1
    assert labeled["hayabusa_tool_errors"][0]["relpath"] == "err.evtx"


def test_evtxecmd_tool_error_excludes_expected_ids_denominator() -> None:
    key = {"expected_event_ids": ["4688"], "category": "tactic", "tactic_id": "TA0001"}
    per_file = {
        "relpath": "evtxerr.evtx",
        "evtx_ecmd": {"error": "parse failed"},
        "hayabusa": {"alert_counts_by_level": {"medium": 1}, "alert_events": []},
    }
    labeled = accumulate_labeled([per_file], {"evtxerr.evtx": key})
    assert labeled["overall"]["expected_ids_seen"]["n"] == 0
    assert labeled["overall"]["parsed"]["n"] == 1
    assert labeled["overall"]["parsed"]["hits"] == 0
    assert len(labeled["evtxecmd_tool_errors"]) == 1


def test_truncated_record_count_differences_no_double_count() -> None:
    derived = _derive_level_counts_from_record_counts(100, 40, 15, 3)
    assert derived == {"low": 60, "medium": 25, "high": 12, "critical": 3}

    # Two returned records must not drive totals when authoritative counts are set.
    result: dict[str, Any] = {
        "truncated": True,
        "partial_events": True,
        "record_count": 100,
        "records": [
            {"RuleTitle": "A", "Level": "med", "EventID": "1"},
            {"RuleTitle": "B", "Level": "high", "EventID": "2"},
        ],
        "alert_counts_by_level": derived,
        "counts_exact": {"low": True, "medium": True, "high": True, "critical": True},
    }
    metrics = hayabusa_metrics_from_result(result)
    assert metrics["alert_counts_by_level"]["low"] == 60
    assert metrics["alert_counts_by_level"]["medium"] == 25


def test_detected_on_expected_id_denominators() -> None:
    no_ids_key = {"expected_event_ids": [], "category": "tactic", "tactic_id": "TA0001"}
    with_ids = {
        "relpath": "a.evtx",
        "evtx_ecmd": {"record_count": 1, "event_ids": ["4688"], "truncated": False},
        "hayabusa": {
            "truncated": False,
            "alert_counts_by_level": {},
            "alert_events": [],
        },
    }
    labeled = accumulate_labeled(
        [with_ids],
        {
            "a.evtx": no_ids_key,
            "b.evtx": {
                "expected_event_ids": ["4688"],
                "category": "tactic",
                "tactic_id": "TA0001",
            },
        },
    )
    assert labeled["overall"]["detected_on_expected_id_medium"]["n"] == 0

    truncated_miss = {
        "relpath": "b.evtx",
        "evtx_ecmd": {"record_count": 1, "event_ids": ["4688"], "truncated": False},
        "hayabusa": {
            "truncated": True,
            "partial": True,
            "alert_counts_by_level": {"medium": 1},
            "alert_events": [{"level": "medium", "event_id": "9999", "rule_title": "x"}],
        },
    }
    labeled2 = accumulate_labeled(
        [truncated_miss],
        {
            "b.evtx": {
                "expected_event_ids": ["4688"],
                "category": "tactic",
                "tactic_id": "TA0001",
            }
        },
    )
    assert labeled2["overall"]["detected_on_expected_id_medium"]["n"] == 0


def test_overall_excludes_antivirus_category() -> None:
    tactic_file = {
        "relpath": "tactic.evtx",
        "evtx_ecmd": {"record_count": 1, "event_ids": ["1"], "truncated": False},
        "hayabusa": {
            "truncated": False,
            "alert_counts_by_level": {"medium": 1},
            "alert_events": [],
        },
    }
    av_file = {
        "relpath": "av.evtx",
        "evtx_ecmd": {"record_count": 1, "event_ids": ["1"], "truncated": False},
        "hayabusa": {
            "truncated": False,
            "alert_counts_by_level": {},
            "alert_events": [],
        },
    }
    key_by = {
        "tactic.evtx": {"category": "tactic", "expected_event_ids": ["1"], "tactic_id": "TA0001"},
        "av.evtx": {"category": "antivirus", "expected_event_ids": ["1"], "tactic_id": None},
    }
    labeled = accumulate_labeled([tactic_file, av_file], key_by)
    assert labeled["overall"]["detected_medium"]["n"] == 1
    assert labeled["per_category"]["antivirus"]["detected_medium"]["n"] == 1


def test_labeled_excludes_skipped_and_error_files() -> None:
    key = {"expected_event_ids": ["4688"], "category": "tactic", "tactic_id": "TA0001"}
    ok_file = {
        "relpath": "ok.evtx",
        "status": "ok",
        "evtx_ecmd": {"record_count": 1, "event_ids": ["4688"], "truncated": False},
        "hayabusa": {
            "truncated": False,
            "alert_counts_by_level": {"medium": 1},
            "alert_events": [{"level": "medium", "event_id": "4688", "rule_title": "A"}],
        },
    }
    skipped = {
        "relpath": "big.evtx",
        "status": "skipped",
        "skip_reason": "exceeds max file bytes (1)",
        "evtx_ecmd": {},
        "hayabusa": {},
    }
    invalid = {
        "relpath": "bad.evtx",
        "status": "error",
        "errors": ["sha256 mismatch (expected abc, got def)"],
        "evtx_ecmd": {"record_count": 1, "event_ids": ["4688"], "truncated": False},
        "hayabusa": {"alert_counts_by_level": {"medium": 1}, "alert_events": []},
    }
    key_by = {
        "ok.evtx": key,
        "big.evtx": {**key, "relpath": "big.evtx"},
        "bad.evtx": {**key, "relpath": "bad.evtx"},
    }
    labeled = accumulate_labeled([ok_file, skipped, invalid], key_by)
    assert labeled["overall"]["parsed"]["n"] == 1
    assert labeled["overall"]["detected_medium"]["n"] == 1
    assert len(labeled["excluded_files"]) == 2
    assert {e["relpath"] for e in labeled["excluded_files"]} == {"big.evtx", "bad.evtx"}
    assert labeled["excluded_files"][0]["status"] in {"skipped", "error"}
    assert all(not u["relpath"].endswith(("big.evtx", "bad.evtx")) for u in labeled["undetected_at_medium"])


def test_supplemental_hayabusa_failure_sets_tool_error() -> None:
    class _HayabusaModule:
        def analyze_evtx_with_hayabusa_impl(
            self,
            _cfg: Any,
            _path: str,
            level: str,
            _max_records: int,
        ) -> dict[str, Any]:
            if level == "low":
                return {
                    "truncated": True,
                    "record_count": 100,
                    "records": [{"RuleTitle": "A", "Level": "med", "EventID": "4688"}],
                }
            if level == "medium":
                return {"error": "timeline quarantined", "record_count": 0}
            return {"record_count": 40}

    result = run_hayabusa_with_exact_counts(_HayabusaModule(), None, Path("sample.evtx"), 50_000)
    assert result.get("error") == "supplemental Hayabusa run failed at medium: timeline quarantined"
    metrics = hayabusa_metrics_from_result(result)
    assert metrics.get("error") == result["error"]

    key = {"expected_event_ids": ["4688"], "category": "tactic", "tactic_id": "TA0001"}
    per_file = {
        "relpath": "t.evtx",
        "status": "ok",
        "evtx_ecmd": {"record_count": 1, "event_ids": ["4688"], "truncated": False},
        "hayabusa": metrics,
    }
    labeled = accumulate_labeled([per_file], {"t.evtx": key})
    assert labeled["overall"]["detected_medium"]["n"] == 0
    assert len(labeled["hayabusa_tool_errors"]) == 1


def test_baseline_error_status_counted_as_skipped_not_analyzed() -> None:
    items = [
        {
            "relpath": "invalid.evtx",
            "status": "error",
            "errors": ["sha256 mismatch"],
            "evtx_ecmd": {"record_count": 500, "event_ids": [], "truncated": False},
            "hayabusa": {"alert_counts_by_level": {"medium": 9}},
        },
    ]
    summary = score_baseline(items)
    assert summary["files_analyzed"] == 0
    assert summary["files_skipped"]["sha256 mismatch"] == 1
    assert summary["total_evtx_ecmd_events"] == 0


def test_baseline_tool_error_accounting() -> None:
    items = [
        {
            "relpath": "ok.evtx",
            "status": "ok",
            "evtx_ecmd": {"record_count": 100, "event_ids": [], "truncated": False},
            "hayabusa": {
                "alert_counts_by_level": {"medium": 2},
                "rule_title_counts": [],
                "alert_events": [],
            },
        },
        {
            "relpath": "broken.evtx",
            "status": "ok",
            "evtx_ecmd": {"record_count": 0, "error": "failed"},
            "hayabusa": {"error": "av quarantine"},
        },
    ]
    summary = score_baseline(items)
    assert summary["files_analyzed"] == 1
    assert summary["total_evtx_ecmd_events"] == 100
    assert len(summary["files_tool_error"]) == 1
    assert summary["files_tool_error"][0]["relpath"] == "broken.evtx"


def check_baseline_scoring() -> None:
    items = [
        {
            "status": "ok",
            "evtx_ecmd": {"record_count": 1000, "event_ids": [], "truncated": False},
            "hayabusa": {
                "alert_counts_by_level": {"medium": 2, "high": 1},
                "rule_title_counts": [
                    {"rule_title": "Rule A", "count": 2, "level": "medium"},
                    {"rule_title": "Rule B", "count": 1, "level": "high"},
                ],
                "alert_events": [],
            },
        },
        {"status": "skipped", "skip_reason": "too large"},
    ]
    summary = score_baseline(items)
    assert summary["files_analyzed"] == 1
    assert summary["files_skipped"]["too large"] == 1
    assert summary["total_evtx_ecmd_events"] == 1000
    assert summary["total_event_records"] == 1000
    assert summary["event_denominator_source"] == "evtx_ecmd_fallback"
    assert summary["alerts_per_1000_events_medium_plus"] == 3.0


def check_work_dir_guard() -> None:
    repo = ROOT
    outside = Path(tempfile.mkdtemp())
    try:
        assert not is_path_inside_repo(outside, repo)
        assert is_path_inside_repo(repo / "validation", repo)
        resolve_work_dir(outside, repo)
        failed = False
        try:
            resolve_work_dir(repo / "validation" / "work", repo)
        except ValueError:
            failed = True
        assert failed
    finally:
        outside.rmdir()


def test_dataset_file_listing_guards() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        normal = root / "nested" / "file.evtx"
        normal.parent.mkdir(parents=True)
        normal.write_bytes(b"x")
        upper = root / "UPPER.EVTX"
        upper.write_bytes(b"y")
        fake_dir = root / "x.evtx"
        fake_dir.mkdir()
        listed = {p.name for p in iter_dataset_evtx(root)}
        assert listed == {"file.evtx", "UPPER.EVTX"}

        try:
            import os

            link_target = root / "outside.evtx"
            link_target.write_bytes(b"z")
            symlink = root / "linked.evtx"
            os.symlink(link_target, symlink)
            if symlink.is_symlink():
                listed2 = {p.name for p in iter_dataset_evtx(root)}
                assert "linked.evtx" not in listed2
        except (OSError, NotImplementedError):
            pass


def test_redact_local_paths_substitutes_roots() -> None:
    dataset = Path("D:/datasets/evtx").resolve()
    text = f"failed under {dataset}\\subdir\\a.evtx and {dataset}/b.evtx"
    redacted = redact_local_paths(
        text,
        {"dataset": dataset, "work": Path("C:/work"), "repo": ROOT, "home": Path.home()},
    )
    assert str(dataset) not in redacted
    assert "<dataset>" in redacted


def test_evtx_ecmd_failed_hard_warnings() -> None:
    soft = {"record_count": 5, "warnings": ["truncated at max_records"], "event_ids": ["1"]}
    assert not evtx_ecmd_failed(soft)
    hard = {"warnings": ["EvtxECmd returned exit code 2"], "event_ids": []}
    assert evtx_ecmd_failed(hard)
    stopped = (
        "Reading the CSV output stopped after 180 seconds; counts are lower bounds. "
        "Narrow the request with contains_any."
    )
    assert evtx_ecmd_failed({"record_count": 5, "warnings": [stopped], "event_ids": ["1"]})
    assert evtx_ecmd_failed(
        {"record_count": 5, "warnings": ["Derived output reached the configured byte limit.", stopped]}
    )
    labeled = accumulate_labeled(
        [
            {
                "relpath": "w.evtx",
                "evtx_ecmd": hard,
                "hayabusa": {"alert_counts_by_level": {}, "alert_events": []},
            }
        ],
        {
            "w.evtx": {
                "expected_event_ids": ["1"],
                "category": "tactic",
                "tactic_id": "TA0001",
            }
        },
    )
    assert labeled["overall"]["expected_ids_seen"]["n"] == 0
    assert len(labeled["evtxecmd_tool_errors"]) == 1


def test_unkeyed_per_file_excluded_from_labeled_groups() -> None:
    item = {
        "relpath": "orphan.evtx",
        "evtx_ecmd": {"record_count": 1, "event_ids": ["1"], "truncated": False},
        "hayabusa": {
            "truncated": False,
            "alert_counts_by_level": {"medium": 1},
            "alert_events": [],
        },
    }
    labeled = accumulate_labeled([item], {})
    assert labeled["overall"]["parsed"]["n"] == 0
    assert labeled["key_coverage"]["per_file_missing_from_key"] == ["orphan.evtx"]
    assert labeled["undetected_at_medium"] == []
    assert labeled["per_tactic"] == {} and labeled["per_category"] == {}


def test_per_tactic_respects_attack_category() -> None:
    tactic_file = {
        "relpath": "tactic.evtx",
        "evtx_ecmd": {"record_count": 1, "event_ids": ["1"], "truncated": False},
        "hayabusa": {
            "truncated": False,
            "alert_counts_by_level": {"medium": 1},
            "alert_events": [],
        },
    }
    av_file = {
        "relpath": "av.evtx",
        "evtx_ecmd": {"record_count": 1, "event_ids": ["1"], "truncated": False},
        "hayabusa": {
            "truncated": False,
            "alert_counts_by_level": {"medium": 1},
            "alert_events": [],
        },
    }
    key_by = {
        "tactic.evtx": {"category": "tactic", "expected_event_ids": ["1"], "tactic_id": "TA0001"},
        "av.evtx": {"category": "antivirus", "expected_event_ids": ["1"], "tactic_id": "TA0099"},
    }
    labeled = accumulate_labeled([tactic_file, av_file], key_by)
    assert labeled["per_tactic"]["TA0001"]["detected_medium"]["n"] == 1
    assert "TA0099" not in labeled["per_tactic"]


def test_medium_alert_rows_and_lower_bound() -> None:
    key = {"expected_event_ids": ["4688"], "category": "tactic", "tactic_id": "TA0002"}
    hit = {
        "relpath": "hit.evtx",
        "evtx_ecmd": {"record_count": 1, "event_ids": ["4688"], "truncated": False},
        "hayabusa": {
            "truncated": True,
            "medium_truncated": False,
            "alert_counts_by_level": {"medium": 1},
            "alert_events": [{"level": "medium", "event_id": "9999", "rule_title": "noise"}],
            "medium_alert_events": [{"level": "medium", "event_id": "4688", "rule_title": "good"}],
        },
    }
    miss = {
        "relpath": "miss.evtx",
        "evtx_ecmd": {"record_count": 1, "event_ids": ["4688"], "truncated": False},
        "hayabusa": {
            "truncated": True,
            "medium_truncated": True,
            "alert_counts_by_level": {"medium": 1},
            "alert_events": [{"level": "medium", "event_id": "4688", "rule_title": "low only"}],
            "medium_alert_events": [],
        },
    }
    labeled = accumulate_labeled([hit, miss], {"hit.evtx": key, "miss.evtx": key})
    bucket = labeled["overall"]["detected_on_expected_id_medium"]
    assert bucket["hits"] == 1 and bucket["n"] == 1
    assert labeled["detected_on_expected_id_indeterminate_files"] == ["miss.evtx"]
    lower = labeled["overall"]["detected_on_expected_id_medium_lower_bound"]
    assert lower["hits"] == 1 and lower["n"] == 2


def test_label_description_unconsumed_remainder() -> None:
    ids, desc, source = parse_expected_event_ids_from_stem("ID4688-7zip execution")
    assert ids == ["4688"]
    assert desc == "7zip execution"
    assert source == "filename"
    assert not expected_id_matches_event(1234, "x")
    assert not expected_id_matches_event(1234, "4x8")


def test_evtx_header_round6_behaviors() -> None:
    chunk0_invalid_first = build_synthetic_evtx([(0, 5, CHUNK_MAGIC)])
    with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tmp:
        path = Path(tmp.name)
        path.write_bytes(chunk0_invalid_first)
    try:
        stats = read_evtx_header(path)
        assert stats["chunks_valid"] == 0
        assert stats["error"] == "no valid chunk headers"
    finally:
        path.unlink(missing_ok=True)

    contiguous = build_synthetic_evtx(
        [(1, 10, CHUNK_MAGIC), (11, 20, CHUNK_MAGIC)],
        header_chunk_count=1,
    )
    with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tmp:
        path = Path(tmp.name)
        path.write_bytes(contiguous)
    try:
        stats = read_evtx_header(path)
        assert stats["record_count"] == 20
        assert stats["chunks_contiguous_beyond_header"] == 1
        assert stats["records_beyond_header"] == 0
    finally:
        path.unlink(missing_ok=True)

    header_lists_more = build_synthetic_evtx([(1, 10, CHUNK_MAGIC)], header_chunk_count=5)
    with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tmp:
        path = Path(tmp.name)
        path.write_bytes(header_lists_more)
    try:
        stats = read_evtx_header(path)
        assert stats["error"] == "file holds fewer chunks than its header lists"
    finally:
        path.unlink(missing_ok=True)

    header = bytearray(FILE_HEADER_BLOCK_SIZE)
    header[0:8] = FILE_HEADER_MAGIC
    struct.pack_into("<H", header, 42, 1)
    struct.pack_into("<I", header, 120, 0x3)
    chunk = bytearray(CHUNK_SIZE)
    chunk[0:8] = CHUNK_MAGIC
    struct.pack_into("<QQ", chunk, 8, 1, 3)
    blob = bytes(header) + bytes(chunk)
    with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tmp:
        path = Path(tmp.name)
        path.write_bytes(blob)
    try:
        stats = read_evtx_header(path)
        assert stats["file_flags"] == 0x3
    finally:
        path.unlink(missing_ok=True)


def test_hayabusa_degraded_skips_supplemental_reruns() -> None:
    class _DegradedModule:
        def analyze_evtx_with_hayabusa_impl(
            self,
            _cfg: Any,
            _path: str,
            level: str,
            _max_records: int,
        ) -> dict[str, Any]:
            assert level == "low"
            return {
                "status": "DEGRADED",
                "truncated": True,
                "warnings": ["Hayabusa returned non-zero exit code 1."],
                "records": [],
            }

    result = run_hayabusa_with_exact_counts(_DegradedModule(), None, Path("x.evtx"), 1000)
    assert result.get("supplemental_runs") is None
    assert result["counts_exact"] == {"low": False, "medium": False, "high": False, "critical": False}


def test_hayabusa_paging_warning_is_not_a_failure() -> None:
    paging = "Returned records were truncated at max_records=1; continue with record_offset=1."
    truncated = {"status": "DEGRADED", "truncated": True, "warnings": [paging]}
    assert hayabusa_failed(truncated) is False
    assert hayabusa_failed({"status": "DEGRADED", "warnings": [paging, "Hayabusa returned non-zero exit code 1."]})
    assert hayabusa_failed({"status": "DEGRADED", "warnings": []})
    assert hayabusa_failed({"error": "boom"})

    class _TruncatingModule:
        def analyze_evtx_with_hayabusa_impl(
            self,
            _cfg: Any,
            _path: str,
            level: str,
            _max_records: int,
        ) -> dict[str, Any]:
            counts = {"low": 9, "medium": 5, "high": 2, "critical": 0}
            return {
                "status": "DEGRADED" if counts[level] > 1 else "SUCCESS",
                "truncated": counts[level] > 1,
                "record_count": counts[level],
                "warnings": [paging] if counts[level] > 1 else [],
                "records": [{"Level": level}],
            }

    result = run_hayabusa_with_exact_counts(_TruncatingModule(), None, Path("x.evtx"), 1)
    assert result["counts_exact"] == {"low": True, "medium": True, "high": True, "critical": True}, result
    assert "error" not in result
    assert result["medium_records"] == [{"Level": "medium"}] and result["medium_truncated"] is True


def test_review_round5_fixes() -> None:
    key = {"expected_event_ids": ["4688"], "category": "tactic", "tactic_id": "TA0002"}
    degraded = {
        "relpath": "deg.evtx",
        "evtx_ecmd": {"record_count": 3, "event_ids": ["4688"], "truncated": False},
        "hayabusa": {
            "status": "DEGRADED",
            "warnings": ["Hayabusa returned non-zero exit code 1."],
            "alert_counts_by_level": {},
            "alert_events": [],
        },
    }
    labeled = accumulate_labeled([degraded], {"deg.evtx": key})
    assert labeled["overall"]["detected_medium"]["n"] == 0
    assert "non-zero exit" in labeled["hayabusa_tool_errors"][0]["error"]

    byte_limited = {
        "relpath": "big.evtx",
        "evtx_ecmd": {
            "record_count": 10,
            "event_ids": ["1"],
            "truncated": False,
            "warnings": ["Derived output exceeded the byte limit."],
        },
        "hayabusa": {"alert_counts_by_level": {}, "alert_events": []},
    }
    labeled = accumulate_labeled([byte_limited], {"big.evtx": key, "gone.evtx": key})
    assert labeled["overall"]["expected_ids_seen"]["n"] == 0
    assert labeled["overall"]["expected_ids_seen"]["rate"] is None
    assert labeled["expected_ids_truncated_files"] == ["big.evtx"]
    assert labeled["key_coverage"]["key_missing_from_per_file"] == ["gone.evtx"]

    truncated_miss = {
        "relpath": "t.evtx",
        "evtx_ecmd": {"record_count": 3, "event_ids": ["4688"], "truncated": False},
        "hayabusa": {"truncated": True, "alert_counts_by_level": {"low": 5}, "alert_events": []},
    }
    labeled = accumulate_labeled([truncated_miss], {"t.evtx": key})
    assert labeled["detected_on_expected_id_indeterminate_files"] == ["t.evtx"]

    with tempfile.TemporaryDirectory() as tmp:
        empty_key = Path(tmp) / "key.json"
        empty_key.write_text('{"entries": []}', encoding="utf-8")
        refused = False
        try:
            build_summary([truncated_miss], empty_key, "evtx-to-mitre-attack")
        except SystemExit:
            refused = True
        assert refused

    baseline = score_baseline(
        [
            {
                "status": "ok",
                "relpath": "src-a/x.evtx",
                "evtx_header": {"record_count": 100, "records_beyond_header": 7, "error": None},
                "evtx_ecmd": {"record_count": 100, "event_ids": []},
                "hayabusa": {"alert_counts_by_level": {"medium": 1, "high": 1}},
            },
            {
                "status": "ok",
                "relpath": "src-b/empty.evtx",
                "evtx_header": {"record_count": 0, "error": None},
                "evtx_ecmd": {"record_count": 0, "event_ids": []},
                "hayabusa": {"alert_counts_by_level": {}},
            },
        ]
    )
    assert baseline["files_with_records"] == 1
    assert baseline["records_beyond_header_excluded"] == 7
    assert baseline["per_source"]["src-a"]["alerts_medium_plus"] == 2
    assert baseline["per_source"]["src-a"]["alerts_high_plus"] == 1
    assert baseline["largest_files"][0]["relpath"] == "src-a/x.evtx"


def test_review_round6_fixes() -> None:
    # Byte-limit kill: the exit code that comes with it is not a hard failure.
    byte_killed = {
        "record_count": 900,
        "truncated": True,
        "event_ids": ["1"],
        "warnings": [
            "EvtxECmd returned exit code 1.",
            "Derived output reached the configured byte limit.",
            "Returned records were truncated at max_records=1000.",
        ],
    }
    assert not evtx_ecmd_failed(byte_killed)
    assert evtx_ecmd_failed({**byte_killed, "record_count": 0})
    assert evtx_ecmd_failed({**byte_killed, "warnings": [*byte_killed["warnings"], "Analysis exceeded the 180-second timeout."]})
    baseline = score_baseline(
        [
            {
                "status": "ok",
                "relpath": "big.evtx",
                "evtx_header": {"record_count": 5000, "error": None},
                "evtx_ecmd": byte_killed,
                "hayabusa": {"alert_counts_by_level": {"medium": 5}},
            }
        ]
    )
    assert baseline["files_analyzed"] == 1 and baseline["files_tool_error"] == []
    assert baseline["total_event_records"] == 5000

    # The lower bound counts only indeterminate attack files.
    key_attack = {"expected_event_ids": ["4688"], "category": "tactic", "tactic_id": "TA0002"}
    key_av = {"expected_event_ids": ["1151"], "category": "antivirus"}
    hit = {
        "relpath": "hit.evtx",
        "evtx_ecmd": {"record_count": 1, "event_ids": ["4688"], "truncated": False},
        "hayabusa": {"alert_counts_by_level": {"medium": 1}, "alert_events": [{"level": "medium", "event_id": "4688"}]},
    }
    av_miss = {
        "relpath": "av.evtx",
        "evtx_ecmd": {"record_count": 1, "event_ids": ["1151"], "truncated": False},
        "hayabusa": {"truncated": True, "medium_truncated": True, "alert_counts_by_level": {"medium": 1}, "alert_events": [], "medium_alert_events": []},
    }
    labeled = accumulate_labeled([hit, av_miss], {"hit.evtx": key_attack, "av.evtx": key_av})
    lower = labeled["overall"]["detected_on_expected_id_medium_lower_bound"]
    assert lower["hits"] == 1 and lower["n"] == 1

    # Doubled backslashes (repr of an OSError path) are redacted; sibling names are not.
    roots = {"dataset": Path("D:/data/set")}
    doubled = r"denied: 'D:\\data\\set\\a.evtx'"
    assert redact_local_paths(doubled, roots) == r"denied: '<dataset>\\a.evtx'"
    sibling = r"D:\data\set_other\b"
    assert redact_local_paths(sibling, roots) == sibling

    # EVTX header: too short for the header block; dirty file listing 0 chunks; gap ends contiguity.
    with tempfile.TemporaryDirectory() as tmp:
        short = Path(tmp) / "short.evtx"
        short.write_bytes(FILE_HEADER_MAGIC + bytes(200))
        assert read_evtx_header(short)["error"] == "truncated EVTX file header"

        dirty = Path(tmp) / "dirty.evtx"
        dirty.write_bytes(build_synthetic_evtx([(1, 50, CHUNK_MAGIC), (51, 100, CHUNK_MAGIC)], header_chunk_count=0))
        stats = read_evtx_header(dirty)
        assert stats["record_count"] == 100 and stats["chunks_contiguous_beyond_header"] == 2

        gap = Path(tmp) / "gap.evtx"
        gap.write_bytes(
            build_synthetic_evtx(
                [(1, 10, CHUNK_MAGIC), (500, 510, CHUNK_MAGIC), (11, 20, CHUNK_MAGIC)], header_chunk_count=1
            )
        )
        stats = read_evtx_header(gap)
        assert stats["record_count"] == 10
        assert stats["chunks_beyond_header"] == 2 and stats["records_beyond_header"] == 21

    # Prefix tokens: only a single trailing x after digits.
    assert expected_id_matches_event("4724", "47x")
    assert not expected_id_matches_event("4708", "4x8")
    assert not expected_id_matches_event("4708", "x")


def test_review_round7_fixes() -> None:
    # A bare drive root only matches before a separator, never inside "failed:".
    msg = "EvtxECmd execution failed: Permission denied: 'D:\\a.evtx'"
    assert redact_local_paths(msg, {"dataset": Path("D:/")}) == (
        "EvtxECmd execution failed: Permission denied: '<dataset>\\a.evtx'"
    )
    # Rooted single-component paths keep their leading separator in the match.
    posix = _root_pattern(PurePosixPath("/work"))
    assert posix is not None
    assert posix.sub("<work>", "Network error at /work/a.evtx") == "Network error at <work>/a.evtx"
    out = _root_pattern(PurePosixPath("/out"))
    assert out is not None
    timeout = "Analysis exceeded the 180-second timeout."
    assert out.sub("<work>", timeout) == timeout
    nested = _root_pattern(PurePosixPath("/home/a/ds"))
    assert nested is not None
    assert nested.sub("<dataset>", "/home/a/ds/a.evtx and /other/home/a/ds/b.evtx") == (
        "<dataset>/a.evtx and /other/home/a/ds/b.evtx"
    )
    unc = _root_pattern(PureWindowsPath(r"\\server\share\data"))
    assert unc is not None
    assert unc.sub("<dataset>", r"denied: '\\server\share\data\a.evtx'") == r"denied: '<dataset>\a.evtx'"
    assert unc.sub("<dataset>", r"denied: '\\\\server\\share\\data\\a.evtx'") == r"denied: '<dataset>\\a.evtx'"
    repr_drive = r"OSError: 'C:\\server\\share\\data\\a.evtx'"
    assert unc.sub("<dataset>", repr_drive) == repr_drive
    assert posix.sub("<work>", "See https://work/docs") == "See https://work/docs"
    # Drive paths behind a verbatim prefix or in a file URI are still redacted.
    users = {"dataset": Path("C:/Users/x/ds")}
    assert redact_local_paths(r"Failed to open \\?\C:\Users\x\ds\a.evtx", users) == r"Failed to open \\?\<dataset>\a.evtx"
    assert redact_local_paths("file:///C:/Users/x/ds/a.evtx", users) == "file:///<dataset>/a.evtx"
    # Paths followed by a sentence end or a closing bracket are redacted; siblings are not.
    roots = {"dataset": Path("D:/data/set")}
    assert redact_local_paths(r"Missing directory D:\data\set.", roots) == "Missing directory <dataset>."
    assert redact_local_paths(r"Unreadable root [D:\data\set]", roots) == "Unreadable root [<dataset>]"
    assert redact_local_paths(r"x D:\data\set.bak", roots) == r"x D:\data\set.bak"

    # EVTX header: no contiguity after an invalid listed chunk.
    with tempfile.TemporaryDirectory() as tmp:
        bad_listed = Path(tmp) / "bad_listed.evtx"
        bad_listed.write_bytes(build_synthetic_evtx([(0, 0, b"BadChnk\x00"), (1, 10, CHUNK_MAGIC)], header_chunk_count=1))
        stats = read_evtx_header(bad_listed)
        assert stats["record_count"] == 0 and stats["chunks_contiguous_beyond_header"] == 0
        assert stats["error"] == "no valid chunk headers"
        gap_over_bad = Path(tmp) / "gap_over_bad.evtx"
        gap_over_bad.write_bytes(
            build_synthetic_evtx(
                [(1, 10, CHUNK_MAGIC), (0, 0, b"BadChnk\x00"), (11, 20, CHUNK_MAGIC)], header_chunk_count=2
            )
        )
        stats = read_evtx_header(gap_over_bad)
        assert stats["record_count"] == 10 and stats["chunks_contiguous_beyond_header"] == 0
        gap_over_empty = Path(tmp) / "gap_over_empty.evtx"
        gap_over_empty.write_bytes(
            build_synthetic_evtx(
                [(1, 10, CHUNK_MAGIC), (11, 0xFFFFFFFFFFFFFFFF, CHUNK_MAGIC), (11, 20, CHUNK_MAGIC)],
                header_chunk_count=2,
            )
        )
        stats = read_evtx_header(gap_over_empty)
        assert stats["record_count"] == 10 and stats["chunks_contiguous_beyond_header"] == 0
        assert stats["chunks_beyond_header"] == 1 and stats["records_beyond_header"] == 10

    # Indeterminate non-attack files are listed, but only attack files widen the lower bound.
    key_av = {"expected_event_ids": ["1151"], "category": "antivirus"}
    av_miss = {
        "relpath": "av.evtx",
        "evtx_ecmd": {"record_count": 1, "event_ids": ["1151"], "truncated": False},
        "hayabusa": {"truncated": True, "medium_truncated": True, "alert_counts_by_level": {"medium": 1}, "alert_events": [], "medium_alert_events": []},
    }
    labeled = accumulate_labeled([av_miss], {"av.evtx": key_av})
    assert labeled["detected_on_expected_id_indeterminate_files"] == ["av.evtx"]
    assert labeled["overall"]["detected_on_expected_id_medium_lower_bound"]["n"] == 0


def main() -> None:
    check_filename_grammar()
    check_technique_and_levels()
    check_metric_and_wilson()
    check_labeled_scoring()
    check_baseline_scoring()
    check_work_dir_guard()
    test_hayabusa_tool_error_excluded_from_detection_metrics()
    test_evtxecmd_tool_error_excludes_expected_ids_denominator()
    test_truncated_record_count_differences_no_double_count()
    test_detected_on_expected_id_denominators()
    test_overall_excludes_antivirus_category()
    test_baseline_tool_error_accounting()
    test_labeled_excludes_skipped_and_error_files()
    test_supplemental_hayabusa_failure_sets_tool_error()
    test_baseline_error_status_counted_as_skipped_not_analyzed()
    test_evtx_header_reader_synthetic()
    test_baseline_event_denominator_header_and_fallback()
    test_labeled_evtx_header_consistency()
    test_baseline_rule_titles_partial_files()
    test_review_round5_fixes()
    test_review_round6_fixes()
    test_review_round7_fixes()
    test_dataset_file_listing_guards()
    test_redact_local_paths_substitutes_roots()
    test_evtx_ecmd_failed_hard_warnings()
    test_unkeyed_per_file_excluded_from_labeled_groups()
    test_per_tactic_respects_attack_category()
    test_medium_alert_rows_and_lower_bound()
    test_label_description_unconsumed_remainder()
    test_evtx_header_round6_behaviors()
    test_hayabusa_degraded_skips_supplemental_reruns()
    test_hayabusa_paging_warning_is_not_a_failure()
    print("OK: validation scoring tests passed")


if __name__ == "__main__":
    main()

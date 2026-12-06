"""Standalone tests for the end-to-end report scorer and the Szechuan answer key."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from validation.score_e2e import apply_review, item_candidate, score_report  # noqa: E402

KEY_PATH = ROOT / "validation" / "answer_keys" / "szechuan-case001.json"


def expect_value_error(func, *args) -> None:  # type: ignore[no-untyped-def]
    try:
        func(*args)
    except ValueError:
        return
    raise AssertionError(f"{func.__name__} did not raise ValueError for {args!r}")


def test_szechuan_key_is_well_formed() -> None:
    key = json.loads(KEY_PATH.read_text(encoding="utf-8"))
    ids = [item["id"] for item in key["items"]]
    assert len(ids) == len(set(ids)), ids
    for item in key["items"]:
        assert item["host"] in key["hosts"], item["id"]
        assert item["fact"] and item["disk_source"], item["id"]
        assert item["match_all"] and all(group for group in item["match_all"]), item["id"]
        assert all(str(token).strip() for group in item["match_all"] for token in group), item["id"]
    # The scorer accepts the committed key as a whole.
    assert score_report("", key)["n"] == len(ids)


def test_item_candidate_needs_every_group() -> None:
    item = {"id": "x", "match_all": [["194.61.24.102"], ["brute", "4625"]]}
    assert item_candidate("RDP brute force from 194.61.24.102", item)["candidate"]
    partial = item_candidate("Logons from 194.61.24.102", item)
    assert not partial["candidate"] and partial["matched_tokens"] == ["194.61.24.102", None]
    expect_value_error(item_candidate, "text", {"id": "empty", "match_all": []})
    expect_value_error(item_candidate, "text", {"id": "empty-group", "match_all": [[]]})
    expect_value_error(item_candidate, "text", {"id": "blank-token", "match_all": [[" "]]})
    expect_value_error(item_candidate, "text", {"id": "flat", "match_all": ["foo"]})
    expect_value_error(item_candidate, "text", {"id": "null-token", "match_all": [[None]]})


def test_review_merges_and_rejects_bad_input() -> None:
    key = {"dataset_id": "d", "items": [{"id": "a", "match_all": [["foo"]]}, {"id": "b", "match_all": [["bar"]]}]}
    scored = score_report("foo only", key)
    assert scored["candidate_hits"] == 1 and scored["n"] == 2
    reviewed = apply_review(scored, {"a": False})
    assert reviewed["confirmed_hits"] == 0 and reviewed["reviewed"] == 1
    expect_value_error(apply_review, score_report("foo", key), {"zzz": True})
    expect_value_error(apply_review, score_report("foo", key), {"a": "false"})
    expect_value_error(apply_review, score_report("foo", key), {"a": None})
    duplicate = {"items": [{"id": "a", "match_all": [["x"]]}, {"id": "a", "match_all": [["y"]]}]}
    expect_value_error(score_report, "x", duplicate)
    expect_value_error(score_report, "x", {"items": []})


def main() -> None:
    test_szechuan_key_is_well_formed()
    test_item_candidate_needs_every_group()
    test_review_merges_and_rejects_bad_input()
    print("OK: end-to-end scoring tests passed")


if __name__ == "__main__":
    main()

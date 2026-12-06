from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from validation.score_e2e import apply_review, item_candidate, score_report  # noqa: E402

KEY_PATH = ROOT / "validation" / "answer_keys" / "szechuan-case001.json"


def test_szechuan_key_is_well_formed() -> None:
    key = json.loads(KEY_PATH.read_text(encoding="utf-8"))
    ids = [item["id"] for item in key["items"]]
    assert len(ids) == len(set(ids))
    for item in key["items"]:
        assert item["host"] in key["hosts"]
        assert item["fact"] and item["disk_source"]
        assert item["match_all"] and all(group for group in item["match_all"])


def test_item_candidate_needs_every_group() -> None:
    item = {"id": "x", "match_all": [["194.61.24.102"], ["brute", "4625"]]}
    assert item_candidate("RDP brute force from 194.61.24.102", item)["candidate"]
    partial = item_candidate("Logons from 194.61.24.102", item)
    assert not partial["candidate"] and partial["matched_tokens"] == ["194.61.24.102", None]
    with pytest.raises(ValueError):
        item_candidate("text", {"id": "empty", "match_all": []})


def test_review_merges_and_rejects_unknown_ids() -> None:
    key = {"dataset_id": "d", "items": [{"id": "a", "match_all": [["foo"]]}, {"id": "b", "match_all": [["bar"]]}]}
    scored = score_report("foo only", key)
    assert scored["candidate_hits"] == 1 and scored["n"] == 2
    reviewed = apply_review(scored, {"a": False})
    assert reviewed["confirmed_hits"] == 0 and reviewed["reviewed"] == 1
    with pytest.raises(ValueError):
        apply_review(scored, {"zzz": True})

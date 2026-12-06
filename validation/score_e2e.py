"""Score end-to-end investigation reports against a case answer key.

Each key item lists ``match_all`` token groups. An item is a candidate hit when every
group has at least one token in the report (case-insensitive). Token matching only finds
candidates: a reviewer must confirm that the report asserts the fact, so the output
keeps a ``confirmed`` field for that review and never treats a candidate as final.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def item_candidate(report: str, item: dict[str, Any]) -> dict[str, Any]:
    """Return which token groups of ``item`` the report text matches."""
    text = report.casefold()
    groups = item.get("match_all")
    if not isinstance(groups, list) or not groups:
        raise ValueError(f"key item {item.get('id')!r} needs a non-empty match_all list")
    for group in groups:
        if (
            not isinstance(group, list)
            or not group
            or any(not isinstance(token, str) or not token.strip() for token in group)
        ):
            raise ValueError(
                f"key item {item.get('id')!r} needs each match_all group to be a non-empty list of non-blank strings"
            )
    matched: list[str | None] = []
    for group in groups:
        hit = next((token for token in group if str(token).casefold() in text), None)
        matched.append(hit)
    return {
        "id": item["id"],
        "host": item.get("host"),
        "candidate": all(token is not None for token in matched),
        "matched_tokens": matched,
        "confirmed": None,
    }


def score_report(report: str, key: dict[str, Any]) -> dict[str, Any]:
    key_items = key.get("items", [])
    ids = [str(item.get("id")) for item in key_items]
    if len(ids) != len(set(ids)):
        raise ValueError("answer key has duplicate item ids")
    items = [item_candidate(report, item) for item in key_items]
    if not items:
        raise ValueError("answer key has no items")
    candidates = sum(1 for item in items if item["candidate"])
    return {
        "dataset_id": key.get("dataset_id"),
        "items": items,
        "candidate_hits": candidates,
        "n": len(items),
    }


def apply_review(scored: dict[str, Any], review: dict[str, bool]) -> dict[str, Any]:
    """Merge reviewer decisions (item id -> asserted correctly) into a scored report."""
    known = {item["id"] for item in scored["items"]}
    unknown = sorted(set(review) - known)
    if unknown:
        raise ValueError(f"review names unknown items: {unknown}")
    not_bool = sorted(item_id for item_id, value in review.items() if not isinstance(value, bool))
    if not_bool:
        raise ValueError(f"review values must be true or false: {not_bool}")
    for item in scored["items"]:
        if item["id"] in review:
            item["confirmed"] = review[item["id"]]
    decided = [item for item in scored["items"] if item["confirmed"] is not None]
    scored["confirmed_hits"] = sum(1 for item in decided if item["confirmed"])
    scored["reviewed"] = len(decided)
    return scored


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True, help="Report text (Markdown or plain)")
    parser.add_argument("--review", type=Path, default=None, help="JSON object: item id -> true/false")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    key = json.loads(args.key.read_text(encoding="utf-8"))
    report = args.report.read_text(encoding="utf-8")
    scored = score_report(report, key)
    if args.review is not None:
        review = json.loads(args.review.read_text(encoding="utf-8"))
        if not isinstance(review, dict):
            raise SystemExit("review JSON must be an object")
        scored = apply_review(scored, review)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(scored, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{scored['candidate_hits']}/{scored['n']} candidate hits -> {args.out}")


if __name__ == "__main__":
    main()

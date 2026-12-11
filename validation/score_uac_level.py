"""Score CAM-LDS UAC Guided Hunt leads without an LLM."""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from validation.score_tool_level import wilson95  # noqa: E402

DEFAULT_KEY = ROOT / "validation/answer_keys/cam-lds-uac.json"


def build_uac_summary(key: dict[str, Any], per_host: list[dict[str, Any]]) -> dict[str, Any]:
    by_host = {row["host"]: row for row in per_host}
    if len(by_host) != len(per_host):
        raise ValueError("duplicate host results")
    steps = []
    gaps: dict[str, list[str]] = {}
    review = []
    errors = []
    non_unix = 0
    analyzed = 0
    for host, spec in sorted(key["hosts"].items()):
        row = by_host.get(host)
        failed = row is None or row.get("error") is not None
        if failed:
            errors.append(host)
        else:
            analyzed += 1
        matches = (row or {}).get("rule_matches", [])
        fired = {m["id"] for m in matches}
        listed = {rid for step in spec["steps"] for rid in step["rules"]}
        for step in spec["steps"]:
            if not step["covered"]:
                gaps.setdefault(step["gap"], []).append(step["id"])
                continue
            found = sorted(fired.intersection(step["rules"]))
            steps.append({"host": host, "id": step["id"], "outcome": "host_error" if failed else "found" if found else "missed", "rule_ids": found})
        for match in matches:
            if not match["id"].startswith("GH-UNIX-"):
                non_unix += 1
            elif spec["role"] == "bystander" or match["id"] not in listed:
                review.append({"host": host, "id": match["id"], "severity": match["severity"]})
    found_count = sum(s["outcome"] == "found" for s in steps)
    total = sum(s["outcome"] != "host_error" for s in steps)
    return {
        "dataset": key.get("dataset", "cam-lds"),
        "covered_steps": {"found": found_count, "total": total, "wilson95": wilson95(found_count, total) if total else None, "steps": steps},
        "uncovered_steps": gaps,
        "leads_to_review": review,
        "review_leads_by_severity": dict(sorted(Counter(m["severity"] for m in review).items())),
        "hosts_analyzed": analyzed, "hosts_with_errors": len(errors), "host_errors": errors,
        "non_unix_rule_matches": non_unix,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key", type=Path, default=DEFAULT_KEY)
    parser.add_argument("--per-host", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=ROOT / "validation/results/cam-lds-uac/summary.json")
    args = parser.parse_args()
    summary = build_uac_summary(json.loads(args.key.read_text(encoding="utf-8")), json.loads(args.per_host.read_text(encoding="utf-8")))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

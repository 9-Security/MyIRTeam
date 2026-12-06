#!/usr/bin/env python3
"""Build the EVTX-to-MITRE-Attack answer key from a local dataset checkout."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from validation.dataset_files import iter_dataset_evtx  # noqa: E402
from validation.label_grammar import (  # noqa: E402
    classify_category,
    normalize_technique_id,
    parse_expected_event_ids_from_stem,
    parse_tactic_from_parts,
    token_is_short_for_review,
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_overrides(path: Path) -> dict[str, dict[str, object]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    raw = data.get("overrides", {})
    if not isinstance(raw, dict):
        raise ValueError("overrides must be an object")
    return {str(k): v for k, v in raw.items()}


def build_entry(evtx_path: Path, dataset_dir: Path) -> dict[str, object]:
    rel = evtx_path.relative_to(dataset_dir).as_posix()
    parts = evtx_path.relative_to(dataset_dir).parts
    tactic_id, tactic_name = parse_tactic_from_parts(parts)
    technique_id = None
    if len(parts) >= 2:
        technique_id = normalize_technique_id(parts[-2])

    category = classify_category(parts)
    stem = evtx_path.stem
    expected_ids, description, label_source = parse_expected_event_ids_from_stem(stem)

    return {
        "relpath": rel,
        "sha256": sha256_file(evtx_path),
        "size_bytes": evtx_path.stat().st_size,
        "tactic_id": tactic_id,
        "tactic_name": tactic_name,
        "technique_id": technique_id,
        "category": category,
        "description": description,
        "expected_event_ids": expected_ids,
        "label_source": label_source,
    }


def apply_override(entry: dict[str, object], override: dict[str, object]) -> None:
    if "expected_event_ids" in override:
        entry["expected_event_ids"] = override["expected_event_ids"]
        entry["label_source"] = "override"
    if "note" in override:
        entry["override_note"] = override["note"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--overrides",
        type=Path,
        default=ROOT / "validation" / "answer_keys" / "evtx-to-mitre-attack.overrides.json",
    )
    args = parser.parse_args()

    dataset_dir = args.dataset_dir.resolve()
    if not dataset_dir.is_dir():
        raise SystemExit(f"dataset-dir is not a directory: {dataset_dir}")

    overrides = load_overrides(args.overrides)
    entries: list[dict[str, object]] = []
    review: list[str] = []

    for evtx in iter_dataset_evtx(dataset_dir):
        entry = build_entry(evtx, dataset_dir)
        rel = str(entry["relpath"])
        if rel in overrides:
            apply_override(entry, overrides[rel])
        expected_ids = entry.get("expected_event_ids")
        expected = expected_ids if isinstance(expected_ids, list) else []
        if not expected or any(token_is_short_for_review(str(t)) for t in expected):
            review.append(rel)
        entries.append(entry)

    payload = {
        "dataset_id": "evtx-to-mitre-attack",
        "file_count": len(entries),
        "entries": entries,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(f"Wrote {len(entries)} entries to {args.out}")
    if review:
        print("\nFiles needing human review (empty expected_event_ids and/or short ID token):")
        for rel in review:
            print(f"  {rel}")


if __name__ == "__main__":
    main()

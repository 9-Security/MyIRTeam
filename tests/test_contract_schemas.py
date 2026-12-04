"""Validate published contract documents against their JSON Schemas.

Requires ``jsonschema`` (installed with the MCP SDK). Without it the test
prints SKIP and exits 0, like the other dependency-backed tests.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    try:
        import jsonschema
    except ImportError:
        print("SKIP: jsonschema is not installed; contract schema validation not run.")
        return 0

    workflow_schema = json.loads((ROOT / "schemas" / "workflow-v1.schema.json").read_text(encoding="utf-8"))
    envelope_schema = json.loads(
        (ROOT / "schemas" / "evidence-envelope-v1.schema.json").read_text(encoding="utf-8")
    )
    for schema in (workflow_schema, envelope_schema):
        jsonschema.Draft202012Validator.check_schema(schema)

    validator = jsonschema.Draft202012Validator(workflow_schema)
    failures: list[str] = []
    workflow_files = sorted((ROOT / "workflows").glob("*.json"))
    for path in workflow_files:
        document = json.loads(path.read_text(encoding="utf-8"))
        for error in validator.iter_errors(document):
            failures.append(f"{path.name}: {list(error.path)}: {error.message}")
    if failures:
        print("Contract schema validation failed:", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1

    sys.path.insert(0, str(ROOT))
    from myirteam_common.evidence import build_evidence_envelope

    sample = build_evidence_envelope(
        tool="local-forensic/collect_autoruns",
        target_type="live_host",
        target_identifier="HOST",
        data={"row_count": 0},
    )
    sample["provenance"]["ledger_ref"] = {"session_id": "ledger_x", "seq": 1, "ledger_file": "f.jsonl"}
    jsonschema.Draft202012Validator(envelope_schema).validate(sample)
    print(f"Contract schema validation passed ({len(workflow_files)} workflows, envelope sample).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

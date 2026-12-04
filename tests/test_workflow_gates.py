"""Regression tests for fail-closed integrity gates in workflow definitions.

These tests pin the routing that keeps unverified engines and unverified
triage ZIPs out of analysis. They read only the workflow JSON files.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def load_states(workflow_id: str) -> dict[str, dict[str, Any]]:
    workflow = json.loads((ROOT / "workflows" / f"{workflow_id}.json").read_text(encoding="utf-8"))
    return {state["id"]: state for state in workflow["states"]}


def reachable_from(states: dict[str, dict[str, Any]], start: str) -> set[str]:
    seen: set[str] = set()
    pending = [start]
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        pending.extend(states[current].get("transitions", {}).values())
    return seen


def test_engine_preflight_is_gated_on_a_matching_pin() -> None:
    states = load_states("deep-analysis")
    preflight = states["engine-preflight"]["transitions"]
    assert preflight["success"] == "engine-gate-decision"
    assert preflight["degraded"] == "engine-gate-decision"
    gate = states["engine-gate-decision"]
    assert gate["kind"] == "agent_reasoning"
    assert gate["transitions"] == {
        "verified_with_zip": "artifact-preflight",
        "verified_without_zip": "offline-analysis",
        "not_verified": "engine-unavailable-decision",
    }
    for marker in ("pin", "integrity.match"):
        assert marker in gate["description"], marker


def test_zip_sidecar_path_fails_closed() -> None:
    states = load_states("deep-analysis")
    assert states["artifact-preflight"]["tool"] == "artifact-forensic/get_artifact_forensic_info"
    assert states["artifact-preflight"]["transitions"]["failed"] == "stopped"

    discovery = states["sidecar-discovery"]
    assert discovery["tool"] == "artifact-forensic/inventory_evidence_path"
    assert discovery["arguments"]["recursive"] is False
    assert discovery["arguments"]["include_sha256"] is False
    # The server maximum: a smaller page stops on large but legitimate folders.
    assert discovery["arguments"]["max_files"] == 5000
    for state_id in ("sidecar-discovery", "sidecar-presence-decision"):
        assert "each supplied" in states[state_id]["description"], state_id
    assert "case-insensitively" in states["sidecar-presence-decision"]["description"]
    assert discovery["transitions"]["failed"] == "stopped"

    presence = states["sidecar-presence-decision"]["transitions"]
    assert presence == {
        "sidecar_available": "verify-sidecar",
        "sidecar_not_observed": "offline-analysis",
        "sidecar_not_observed_next_zip": "sidecar-discovery",
        "inventory_incomplete": "stopped",
    }

    verify = states["verify-sidecar"]
    assert verify["tool"] == "artifact-forensic/verify_sha256_manifest"
    assert verify["transitions"] == {
        "success": "sidecar-integrity-decision",
        "degraded": "sidecar-integrity-decision",
        "failed": "stopped",
    }
    assert states["sidecar-integrity-decision"]["transitions"] == {
        "verified_match": "offline-analysis",
        "verified_match_next_zip": "sidecar-discovery",
        "mismatch": "stopped",
        "unverifiable": "stopped",
    }


def test_analysis_is_reachable_only_through_the_gates() -> None:
    states = load_states("deep-analysis")
    predecessors = {
        source
        for source, state in states.items()
        for destination in state.get("transitions", {}).values()
        if destination == "offline-analysis"
    }
    assert predecessors == {
        "engine-gate-decision",
        "sidecar-presence-decision",
        "sidecar-integrity-decision",
    }
    # Every state must stay reachable from the initial state.
    workflow = json.loads((ROOT / "workflows" / "deep-analysis.json").read_text(encoding="utf-8"))
    assert reachable_from(states, workflow["initial_state"]) == set(states)


def main() -> None:
    test_engine_preflight_is_gated_on_a_matching_pin()
    test_zip_sidecar_path_fails_closed()
    test_analysis_is_reachable_only_through_the_gates()
    print("workflow gate tests passed (3 cases).")


if __name__ == "__main__":
    main()

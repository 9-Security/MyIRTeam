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


def reachable_without(
    states: dict[str, dict[str, Any]],
    start: str,
    removed: set[str],
) -> set[str]:
    filtered = {
        sid: {
            **state,
            "transitions": {
                name: target
                for name, target in state.get("transitions", {}).items()
                if target not in removed
            },
        }
        for sid, state in states.items()
        if sid not in removed
    }
    return reachable_from(filtered, start)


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


def test_unparsed_layouts_route_to_artifact_forensic() -> None:
    states = load_states("deep-analysis")
    router = "input-layout-decision"
    # A failed engine or ZIP extraction still reaches routing: input_layout comes with the error.
    assert set(states["offline-analysis"]["transitions"].values()) == {router}
    decision = states[router]
    assert decision["kind"] == "agent_reasoning"
    assert decision["transitions"] == {
        "engine_zip": "archive-enrichment-decision",
        "raw_layout_zip": "archive-inventory",
        "raw_layout_folder": "raw-folder-preflight",
        "ingest_report": "report-ingest",
        "all_inputs_routed": "optional-correlation",
        "all_inputs_routed_without_engine": "causal-analysis",
        "nothing_analyzable": "stopped",
    }
    for marker in (
        "one at a time",
        "unrecognized or undetermined",
        "fact_count 0",
        "failed",
        "mixed",
        "unmarked_subtrees",
        "UAC",
        "never as evidence",
    ):
        assert marker in decision["description"], marker

    # The folder branch uses only artifact-forensic and inventories recursively.
    folder_states = [s for s in states if s.startswith("raw-folder-")]
    for state_id in folder_states:
        tools = states[state_id].get("tools") or [states[state_id].get("tool")]
        assert all(t is None or t.startswith("artifact-forensic/") for t in tools), state_id
    inventory = states["raw-folder-inventory"]
    assert inventory["tool"] == "artifact-forensic/inventory_evidence_path"
    assert inventory["arguments"]["recursive"] is True
    assert inventory["arguments"]["max_files"] == 5000

    # Each per-item loop is bounded and hands back to the router for the next input.
    for state_id in ("raw-folder-artifact-decision", "archive-member-decision"):
        description = states[state_id]["description"]
        assert "at most 12" in description and "never the same" in description, state_id
        assert router in states[state_id]["transitions"].values(), state_id
    # No branch skips the remaining inputs: only the router leaves for correlation or the report.
    branch_states = folder_states + [s for s in states if s.startswith("archive-")]
    for state_id in branch_states:
        targets = set(states[state_id]["transitions"].values())
        assert not targets & {"optional-correlation", "causal-analysis", "stopped"}, (state_id, targets)
        assert router in reachable_from(states, state_id), state_id
    assert "causal-analysis" in reachable_from(states, router)

def test_unverified_engine_falls_back_to_raw_artifacts() -> None:
    states = load_states("deep-analysis")
    router = "input-layout-decision"
    decision = states["engine-unavailable-decision"]
    assert decision["transitions"] == {
        "with_zip": "engine-free-preflight",
        "without_zip": router,
        "nothing_analyzable": "stopped",
    }
    assert decision["outputs"] == ["engine_limitation", "engine_free_scope"]
    for marker in ("must not run", "raw artifacts", "check its sidecar first", "ir-collect server"):
        assert marker in decision["description"], marker

    assert "offline-analysis" not in reachable_from(states, "engine-unavailable-decision")

    assert states["engine-free-preflight"]["tool"] == "artifact-forensic/get_artifact_forensic_info"
    assert states["engine-free-preflight"]["transitions"] == {
        "success": "engine-free-sidecar-discovery",
        "degraded": "engine-free-sidecar-discovery",
        "failed": "stopped",
    }

    free_discovery = states["engine-free-sidecar-discovery"]
    assert free_discovery["tool"] == "artifact-forensic/inventory_evidence_path"
    assert free_discovery["arguments"]["recursive"] is False
    assert free_discovery["arguments"]["include_sha256"] is False
    assert free_discovery["arguments"]["max_files"] == 5000
    assert free_discovery["transitions"] == {
        "success": "engine-free-sidecar-presence-decision",
        "degraded": "engine-free-sidecar-presence-decision",
        "failed": "stopped",
    }

    assert states["engine-free-sidecar-presence-decision"]["transitions"] == {
        "sidecar_available": "engine-free-verify-sidecar",
        "sidecar_not_observed": router,
        "sidecar_not_observed_next_zip": "engine-free-sidecar-discovery",
        "inventory_incomplete": "stopped",
    }

    assert states["engine-free-verify-sidecar"]["tool"] == "artifact-forensic/verify_sha256_manifest"
    assert states["engine-free-verify-sidecar"]["transitions"] == {
        "success": "engine-free-sidecar-integrity-decision",
        "degraded": "engine-free-sidecar-integrity-decision",
        "failed": "stopped",
    }

    assert states["engine-free-sidecar-integrity-decision"]["transitions"] == {
        "verified_match": router,
        "verified_match_next_zip": "engine-free-sidecar-discovery",
        "mismatch": "stopped",
        "unverifiable": "stopped",
    }

    verify_removed = {"engine-free-verify-sidecar"}
    assert router in reachable_without(states, "engine-free-preflight", verify_removed)
    engine_free_router_sources = {
        sid
        for sid in states
        if sid.startswith("engine-free-")
        for target in states[sid].get("transitions", {}).values()
        if target == router
    }
    assert engine_free_router_sources == {
        "engine-free-sidecar-presence-decision",
        "engine-free-sidecar-integrity-decision",
    }

    engine_free_states = [sid for sid in states if sid.startswith("engine-free-")]
    forbidden_targets = {"offline-analysis", "archive-inventory", "raw-folder-preflight"}
    for state_id in engine_free_states:
        tools = states[state_id].get("tools") or [states[state_id].get("tool")]
        assert all(t is None or t.startswith("artifact-forensic/") for t in tools), state_id
        assert not set(states[state_id].get("transitions", {}).values()) & forbidden_targets, state_id

    sidecar_removed = {
        "engine-free-sidecar-presence-decision",
        "engine-free-sidecar-integrity-decision",
    }
    assert router not in reachable_without(states, "engine-free-preflight", sidecar_removed)

    correlation = states["optional-correlation"]
    assert correlation["condition"].startswith("Requires the verified engine; ")
    assert "refuses every engine operation" in correlation["description"]
    assert correlation["transitions"]["failed"] == "causal-analysis"

    layout = states[router]
    assert layout["transitions"]["all_inputs_routed_without_engine"] == "causal-analysis"
    assert set(states["report-ingest"]["transitions"].values()) == {router}
    assert "never to the engine ZIP enrichment check" in layout["description"]
    assert "all_inputs_routed_without_engine" in layout["description"]


def main() -> None:
    test_engine_preflight_is_gated_on_a_matching_pin()
    test_zip_sidecar_path_fails_closed()
    test_analysis_is_reachable_only_through_the_gates()
    test_unparsed_layouts_route_to_artifact_forensic()
    test_unverified_engine_falls_back_to_raw_artifacts()
    print("workflow gate tests passed (5 cases).")


if __name__ == "__main__":
    main()

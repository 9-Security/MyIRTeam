"""Deterministic helper tests for myirteam-core. No live host or evidence access."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import types


ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = ROOT / "server.py"
ROUTING_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "intent-routing-cases.json"


class FakeFastMCP:
    def __init__(self, _name: str, **kwargs) -> None:
        self.instructions = kwargs.get("instructions")

    def tool(self):
        def decorator(function):
            return function
        return decorator

    def run(self) -> None:
        pass


def load_module():
    mcp_pkg = types.ModuleType("mcp")
    mcp_server = types.ModuleType("mcp.server")
    mcp_fastmcp = types.ModuleType("mcp.server.fastmcp")
    mcp_fastmcp.FastMCP = FakeFastMCP
    sys.modules.setdefault("mcp", mcp_pkg)
    sys.modules.setdefault("mcp.server", mcp_server)
    sys.modules.setdefault("mcp.server.fastmcp", mcp_fastmcp)
    spec = importlib.util.spec_from_file_location("myirteam_core_test", MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def main() -> None:
    module = load_module()
    assert "resolve_investigation_intent" in module.mcp.instructions

    capabilities = module.project_capabilities_impl()
    assert capabilities["status"] == "SUCCESS", capabilities
    assert "myirteam-core" in capabilities["capabilities"]["servers"]
    assert capabilities["capabilities"]["project"]["required_agent_runtime"] is None
    assert capabilities["capabilities"]["policy"]["default_live_host_triage"] is True
    assert capabilities["capabilities"]["policy"]["default_live_collection"] is False
    assert capabilities["capabilities"]["policy"]["shell_fallback_allowed"] is False
    assert capabilities["capabilities"]["policy"]["legacy_response_default"] is False
    assert capabilities["capabilities"]["policy"]["sidecar_discovery_requires_mcp_inventory"] is True
    assert capabilities["capabilities"]["policy"]["analysis_report_requires_engine_preflight"] is False
    assert capabilities["capabilities"]["required_adapters"] == ["generic"]

    bootstrap = module.bootstrap_instructions_impl()
    assert bootstrap["status"] == "SUCCESS", bootstrap
    assert bootstrap["entry_tool"] == "myirteam-core/resolve_investigation_intent"
    assert "never edit source code" in bootstrap["instructions"]
    assert "current chat" in bootstrap["instructions"]

    generic = module.resolve_investigation_intent_impl("幫我分析電腦有沒有異常")
    assert generic["status"] == "SUCCESS", generic
    assert generic["resolution"]["route_id"] == "generic-endpoint-anomaly"
    assert generic["resolution"]["workflow_id"] == "infection-investigation"
    assert generic["resolution"]["requested_input_kind"] == "auto"
    assert generic["resolution"]["input_kind"] == "live_host"
    assert generic["resolution"]["input_kind_resolution"] == "single_route_kind"
    assert generic["resolution"]["servers"] == ["local-forensic"]
    assert generic["resolution"]["clarification_required"] is False
    assert generic["resolution"]["start_without_user_confirmation"] is True
    assert generic["execution_contract"]["live_collection_allowed_by_route"] is False
    assert generic["execution_contract"]["shell_fallback_allowed"] is False
    assert generic["execution_contract"]["self_repair_during_investigation_allowed"] is False
    assert generic["execution_contract"]["tool_repair_requires_new_investigation"] is True
    assert generic["execution_contract"]["dialog_report_delivery"] == "chat_only"
    assert "forensic_cli" in generic["execution_contract"]["prohibited_fallbacks"]

    event = module.resolve_investigation_intent_impl("請調查可疑 RDP 登入事件")
    assert event["resolution"]["workflow_id"] == "event-investigation"
    assert event["resolution"]["clarification_required"] is False

    triage_zip = module.resolve_investigation_intent_impl(
        "分析這個收集包",
        input_kind="triage_zip",
        input_path="X:/synthetic.zip",
    )
    assert triage_zip["resolution"]["workflow_id"] == "deep-analysis"
    assert triage_zip["resolution"]["clarification_required"] is False
    assert triage_zip["resolution"]["input_kind"] == "triage_zip"
    assert triage_zip["resolution"]["input_kind_resolution"] == "explicit"

    inferred_zip = module.resolve_investigation_intent_impl(
        "分析這個 triage zip",
        input_path="X:/synthetic.zip",
    )
    assert inferred_zip["resolution"]["input_kind"] == "triage_zip"
    assert inferred_zip["resolution"]["input_kind_resolution"] == "path_suffix"

    analysis_report = module.resolve_investigation_intent_impl(
        "納入這份既有 IR_Collect JSON 報告",
        input_kind="analysis_report",
        input_path="X:/summary.json",
    )
    assert analysis_report["resolution"]["workflow_id"] == "deep-analysis"
    assert analysis_report["resolution"]["clarification_required"] is False
    assert analysis_report["resolution"]["input_kind"] == "analysis_report"

    inferred_report = module.resolve_investigation_intent_impl(
        "納入這份既有 IR_Collect analysis report",
        input_path="X:/summary.json",
    )
    assert inferred_report["resolution"]["input_kind"] == "analysis_report"
    assert inferred_report["resolution"]["input_kind_resolution"] == "path_suffix"

    inferred_folder = module.resolve_investigation_intent_impl(
        "分析這個 KAPE artifact folder",
        input_path="X:/KAPE-CASE",
    )
    assert inferred_folder["resolution"]["input_kind"] == "artifact_folder"
    assert inferred_folder["resolution"]["input_kind_resolution"] == "keyword"

    missing_zip = module.resolve_investigation_intent_impl("分析這個 triage zip")
    assert missing_zip["resolution"]["workflow_id"] == "deep-analysis"
    assert missing_zip["resolution"]["clarification_required"] is True
    assert missing_zip["resolution"]["missing_inputs"] == ["input_path"]

    archive_member = module.resolve_investigation_intent_impl(
        "解析壓縮檔內的 MFT_Dump.bin",
        input_kind="archive_member",
        input_path="X:/synthetic.zip",
        member_path="ANON/NTFS/MFT_Dump.bin",
        artifact_type="ntfs",
    )
    assert archive_member["resolution"]["route_id"] == "offline-archive-member-investigation"
    assert archive_member["resolution"]["workflow_id"] == "offline-artifact-investigation"
    assert archive_member["resolution"]["clarification_required"] is False

    fallback = module.resolve_investigation_intent_impl("請幫忙看看")
    assert fallback["resolution"]["workflow_id"] is None
    assert fallback["resolution"]["clarification_required"] is True

    invalid_kind = module.resolve_investigation_intent_impl(
        "test",
        input_kind="unknown_kind",
    )
    assert invalid_kind["status"] == "FAILED"
    assert invalid_kind["error"]["code"] == "INVALID_INPUT_KIND"

    routing_fixture = json.loads(ROUTING_FIXTURE.read_text(encoding="utf-8"))
    assert routing_fixture["schema_version"] == "1.0"
    for case in routing_fixture["cases"]:
        result = module.resolve_investigation_intent_impl(
            case["user_request"],
            input_kind=case.get("input_kind", "auto"),
            input_path=case.get("input_path", ""),
            member_path=case.get("member_path", ""),
            artifact_type=case.get("artifact_type", ""),
        )
        assert result["status"] == "SUCCESS", (case["id"], result)
        resolution = result["resolution"]
        assert resolution["route_id"] == case["expected_route_id"], (case["id"], result)
        assert resolution["workflow_id"] == case["expected_workflow_id"], (case["id"], result)
        assert resolution["clarification_required"] is case["expected_clarification"], (
            case["id"],
            result,
        )
        assert resolution["missing_inputs"] == case.get("expected_missing_inputs", []), (
            case["id"],
            result,
        )
        if "expected_input_kind" in case:
            assert resolution["input_kind"] == case["expected_input_kind"], (case["id"], result)
        if "expected_input_kind_resolution" in case:
            assert (
                resolution["input_kind_resolution"]
                == case["expected_input_kind_resolution"]
            ), (case["id"], result)

    public_resolution = module.resolve_investigation_intent(
        "Check this computer for suspicious activity"
    )
    assert public_resolution["status"] == "SUCCESS", public_resolution
    assert public_resolution["resolution"]["workflow_id"] == "infection-investigation"

    workflow = module.workflow_impl("infection-investigation")
    assert workflow["status"] == "SUCCESS", workflow
    assert workflow["workflow"]["id"] == "infection-investigation"
    assert workflow["workflow"]["initial_state"] == "preflight"
    assert "current chat only" in next(
        state["description"]
        for state in workflow["workflow"]["states"]
        if state["id"] == "dialog-report"
    )

    deep_workflow = module.workflow_impl("deep-analysis")
    assert deep_workflow["status"] == "SUCCESS", deep_workflow
    deep_document = deep_workflow["workflow"]
    assert deep_document["initial_state"] == "input-type-decision"
    deep_states = {state["id"]: state for state in deep_document["states"]}
    assert deep_states["input-type-decision"]["transitions"]["analysis_report"] == "report-ingestion"
    assert deep_states["report-ingestion"]["tool"] == "ir-collect/ingest_analysis_report"
    assert deep_states["report-ingestion"]["transitions"]["success"] == "causal-analysis"
    assert (
        deep_states["artifact-preflight"]["tool"]
        == "artifact-forensic/get_artifact_forensic_info"
    )
    assert (
        deep_states["artifact-preflight"]["transitions"]["degraded"]
        == "sidecar-directory-inventory"
    )
    assert (
        deep_states["sidecar-directory-inventory"]["tool"]
        == "artifact-forensic/inventory_evidence_path"
    )
    for state in deep_document["states"]:
        if state["kind"] in {"mcp_call", "mcp_call_set"}:
            assert state["arguments"]["response_format"] == "evidence_v1", state["id"]

    invalid = module.workflow_impl("../infection-investigation")
    assert invalid["status"] == "FAILED"
    assert invalid["error"]["code"] == "INVALID_WORKFLOW_ID"

    unknown = module.workflow_impl("not-a-workflow")
    assert unknown["status"] == "FAILED"
    assert unknown["error"]["code"] == "UNKNOWN_WORKFLOW"

    evidence_schema = module.evidence_schema_impl()
    assert evidence_schema["status"] == "SUCCESS", evidence_schema
    assert evidence_schema["schema"]["title"] == "MyIRTeam Evidence Envelope v1"
    assert "snapshot_id" in evidence_schema["schema"]["required"]

    print("myirteam-core helper tests passed.")


if __name__ == "__main__":
    main()

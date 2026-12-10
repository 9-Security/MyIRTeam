"""Deterministic helper tests for myirteam-core. No live host or evidence access."""
from __future__ import annotations

import importlib.util
import json
import tempfile
from pathlib import Path
import sys
import types


ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = ROOT / "server.py"
ROUTING_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "intent-routing-cases.json"


def load_module():
    types.ModuleType("mcp")
    types.ModuleType("mcp.server")

    stub_root = Path(__file__).resolve()
    for _ in range(8):
        stub_path = stub_root / "tests" / "mcp_source_stub.py"
        if stub_path.is_file():
            break
        stub_root = stub_root.parent
    else:
        raise RuntimeError("mcp_source_stub.py not found")
    spec = importlib.util.spec_from_file_location("mcp_source_stub", stub_path)
    assert spec and spec.loader
    stub_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stub_mod)
    stub_mod.install_mcp_source_stubs()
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
    demo_request = module.resolve_investigation_intent_impl(
        "Analyze these IR_Collect reports with deep-analysis",
        input_path="examples/demo-case/evidence/WKSTN-DEMO-01.summary.json",
    )
    assert demo_request["resolution"]["workflow_id"] == "deep-analysis", demo_request
    assert demo_request["resolution"]["missing_inputs"] == []
    assert triage_zip["resolution"]["clarification_required"] is False

    missing_zip = module.resolve_investigation_intent_impl("分析這個 triage zip")
    assert missing_zip["resolution"]["workflow_id"] == "deep-analysis"
    assert missing_zip["resolution"]["clarification_required"] is True
    assert missing_zip["resolution"]["missing_inputs"] == ["input_path"]

    unix_with_path = module.resolve_investigation_intent_impl(
        "Check this Linux server collection",
        input_kind="unix_collection",
        input_path="X:/uac-web01-linux.tar.gz",
    )
    assert unix_with_path["status"] == "SUCCESS", unix_with_path
    assert unix_with_path["resolution"]["route_id"] == "deep-analysis"
    assert unix_with_path["resolution"]["workflow_id"] == "deep-analysis"
    assert unix_with_path["resolution"]["workflow_id"] != "infection-investigation"
    assert unix_with_path["resolution"]["matched_by"] == "input_kind"
    assert unix_with_path["resolution"]["matched_signal"] == "unix_collection"
    assert unix_with_path["resolution"]["resolved_input_kind"] == "unix_collection"
    assert unix_with_path["resolution"]["input_kind_resolution"] == "explicit"
    assert unix_with_path["resolution"]["clarification_required"] is False
    assert unix_with_path["resolution"]["missing_inputs"] == []
    assert unix_with_path["resolution"]["start_without_user_confirmation"] is True

    unix_missing_path = module.resolve_investigation_intent_impl(
        "Is my computer infected?",
        input_kind="unix_collection",
    )
    assert unix_missing_path["status"] == "SUCCESS", unix_missing_path
    assert unix_missing_path["resolution"]["route_id"] == "deep-analysis"
    assert unix_missing_path["resolution"]["workflow_id"] == "deep-analysis"
    assert unix_missing_path["resolution"]["workflow_id"] != "infection-investigation"
    assert unix_missing_path["resolution"]["resolved_input_kind"] == "unix_collection"
    assert unix_missing_path["resolution"]["input_kind_resolution"] == "explicit"
    assert unix_missing_path["resolution"]["clarification_required"] is True
    assert unix_missing_path["resolution"]["missing_inputs"] == ["input_path"]
    assert unix_missing_path["resolution"]["start_without_user_confirmation"] is False

    deep_spec = next(
        spec
        for spec in module.workflow_prompt_specs(capabilities["capabilities"])
        if spec["workflow_id"] == "deep-analysis"
    )
    assert module.infer_prompt_input_kind(deep_spec, {"input_path": "evidence/uac.tar"}) == "triage_zip"
    assert module.infer_prompt_input_kind(deep_spec, {"input_path": "evidence/uac.tar.gz"}) == "triage_zip"
    assert module.infer_prompt_input_kind(deep_spec, {"input_path": "evidence/uac.TGZ"}) == "triage_zip"
    assert module.infer_prompt_input_kind(deep_spec, {"input_path": "evidence/windows-ircollect.tar.gz"}) == "triage_zip"
    assert module.infer_prompt_input_kind(deep_spec, {"input_path": "evidence/triage.zip"}) == "triage_zip"
    assert module.infer_prompt_input_kind(deep_spec, {"input_path": "evidence/summary.json"}) == "analysis_report"
    assert module.infer_prompt_input_kind(deep_spec, {"input_path": "evidence/case1"}) == "artifact_folder"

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
        if "forbidden_workflow_id" in case:
            assert resolution["workflow_id"] != case["forbidden_workflow_id"], (case["id"], result)
        assert resolution["clarification_required"] is case["expected_clarification"], (
            case["id"],
            result,
        )
        assert resolution["missing_inputs"] == case.get("expected_missing_inputs", []), (
            case["id"],
            result,
        )
        # input_kind echoes the request; the resolved kind comes only from an
        # explicit kind or a route with a single declared kind, never a path.
        assert resolution["input_kind"] == case.get("input_kind", "auto"), (case["id"], result)
        assert resolution["input_kind_resolution"] in {
            "explicit",
            "single_route_kind",
            "unresolved",
        }, (case["id"], result)
        assert (resolution["resolved_input_kind"] is None) is (
            resolution["input_kind_resolution"] == "unresolved"
        ), (case["id"], result)
        if "expected_input_kind_resolution" in case:
            assert resolution["resolved_input_kind"] == case["expected_resolved_input_kind"], (
                case["id"],
                result,
            )
            assert (
                resolution["input_kind_resolution"] == case["expected_input_kind_resolution"]
            ), (case["id"], result)

    public_resolution = module.resolve_investigation_intent(
        "Check this computer for suspicious activity"
    )
    assert public_resolution["status"] == "SUCCESS", public_resolution
    assert public_resolution["resolution"]["workflow_id"] == "infection-investigation"

    # Explicit input_kind still routes to deep-analysis despite ignore_phrases hits.
    excluded_but_explicit = module.resolve_investigation_intent_impl(
        "Docker debian image on this PC",
        input_kind="unix_collection",
        input_path="X:/uac-web01.tar.gz",
    )
    assert excluded_but_explicit["status"] == "SUCCESS", excluded_but_explicit
    assert excluded_but_explicit["resolution"]["route_id"] == "deep-analysis"
    assert excluded_but_explicit["resolution"]["workflow_id"] == "deep-analysis"
    assert excluded_but_explicit["resolution"]["matched_by"] == "input_kind"
    assert excluded_but_explicit["resolution"]["matched_signal"] == "unix_collection"
    assert excluded_but_explicit["resolution"]["clarification_required"] is False

    excluded_explicit_missing = module.resolve_investigation_intent_impl(
        "Check my MAC address for suspicious activity",
        input_kind="unix_collection",
    )
    assert excluded_explicit_missing["status"] == "SUCCESS", excluded_explicit_missing
    assert excluded_explicit_missing["resolution"]["route_id"] == "deep-analysis"
    assert excluded_explicit_missing["resolution"]["workflow_id"] == "deep-analysis"
    assert excluded_explicit_missing["resolution"]["matched_by"] == "input_kind"
    assert excluded_explicit_missing["resolution"]["missing_inputs"] == ["input_path"]

    # Unit-test ignore_phrases masking mechanics directly with a synthetic manifest:
    # (1) masking removes only the ignored phrase (longest first, replaced with a single
    #     space), so other keywords in the same request still match the same route;
    # (2) masking for one route does not affect another route (which still sees original text);
    # (3) an explicit input_kind is unaffected by ignore_phrases.
    original_manifest_path = module.MANIFEST_PATH
    with tempfile.TemporaryDirectory() as temp_dir:
        synthetic_manifest = {
            "policy": {},
            "workflows": [
                {"id": "deep-analysis", "definition": "workflows/deep-analysis.json", "servers": ["ir-collect"]},
                {"id": "infection-investigation", "definition": "workflows/infection-investigation.json", "servers": ["local-forensic"]},
            ],
            "intent_routing": {
                "routes": [
                    {
                        "id": "high-priority-route",
                        "priority": 100,
                        "input_kinds": ["unix_collection"],
                        "workflow_id": "deep-analysis",
                        "target": "already_collected_artifacts",
                        "required_inputs": ["input_path"],
                        "keywords": ["mac", "ubuntu", "kape"],
                        "ignore_phrases": ["wsl", "wsl ubuntu", "mac address", "hmac"],
                    },
                    {
                        "id": "next-priority-route",
                        "priority": 10,
                        "input_kinds": ["auto", "live_host"],
                        "workflow_id": "infection-investigation",
                        "target": "local_forensic_host",
                        "required_inputs": [],
                        "keywords": ["mac address", "hmac", "wsl ubuntu"],
                    },
                ],
                "fallback": {
                    "workflow_id": None,
                    "target": "unresolved",
                    "required_inputs": ["investigation_target_or_evidence_path"],
                },
            },
        }
        manifest_file = Path(temp_dir) / "agent-manifest.json"
        manifest_file.write_text(json.dumps(synthetic_manifest), encoding="utf-8")
        try:
            module.MANIFEST_PATH = manifest_file

            direct_hit = module.resolve_investigation_intent_impl("check this mac")
            assert direct_hit["status"] == "SUCCESS", direct_hit
            assert direct_hit["resolution"]["route_id"] == "high-priority-route"
            assert direct_hit["resolution"]["matched_by"] == "keyword"
            assert direct_hit["resolution"]["matched_signal"] == "mac"

            # Masking removes only the ignored phrase, so another keyword on the same route matches.
            other_keyword_still_matches = module.resolve_investigation_intent_impl(
                "check KAPE output and my MAC address"
            )
            assert other_keyword_still_matches["status"] == "SUCCESS", other_keyword_still_matches
            assert other_keyword_still_matches["resolution"]["route_id"] == "high-priority-route"
            assert other_keyword_still_matches["resolution"]["workflow_id"] == "deep-analysis"
            assert other_keyword_still_matches["resolution"]["matched_by"] == "keyword"
            assert other_keyword_still_matches["resolution"]["matched_signal"] == "kape"

            # Longest phrase is masked first ("wsl ubuntu" before "wsl"), and the masked phrase
            # remains visible to the next route's keyword matching.
            longest_first_and_isolated = module.resolve_investigation_intent_impl("WSL ubuntu issue")
            assert longest_first_and_isolated["status"] == "SUCCESS", longest_first_and_isolated
            assert longest_first_and_isolated["resolution"]["route_id"] == "next-priority-route"
            assert longest_first_and_isolated["resolution"]["workflow_id"] == "infection-investigation"
            assert longest_first_and_isolated["resolution"]["matched_by"] == "keyword"
            assert longest_first_and_isolated["resolution"]["matched_signal"] == "wsl ubuntu"

            # Masking for route 1 does not hide "mac address" or "hmac" from route 2.
            masked_mac_address = module.resolve_investigation_intent_impl("check my MAC address")
            assert masked_mac_address["status"] == "SUCCESS", masked_mac_address
            assert masked_mac_address["resolution"]["route_id"] == "next-priority-route"
            assert masked_mac_address["resolution"]["workflow_id"] == "infection-investigation"
            assert masked_mac_address["resolution"]["matched_by"] == "keyword"
            assert masked_mac_address["resolution"]["matched_signal"] == "mac address"

            masked_hmac = module.resolve_investigation_intent_impl("invalid HMAC value")
            assert masked_hmac["status"] == "SUCCESS", masked_hmac
            assert masked_hmac["resolution"]["route_id"] == "next-priority-route"
            assert masked_hmac["resolution"]["workflow_id"] == "infection-investigation"
            assert masked_hmac["resolution"]["matched_signal"] == "hmac"

            # Replacing with a single space does not glue adjacent characters into a false match.
            space_keeps_tokens_apart = module.resolve_investigation_intent_impl("kahmacpe")
            assert space_keeps_tokens_apart["status"] == "SUCCESS", space_keeps_tokens_apart
            assert space_keeps_tokens_apart["resolution"]["route_id"] == "next-priority-route"
            assert space_keeps_tokens_apart["resolution"]["matched_signal"] == "hmac"

            # Explicit input_kind is unaffected by ignore_phrases.
            explicit_unaffected = module.resolve_investigation_intent_impl(
                "check my MAC address",
                input_kind="unix_collection",
                input_path="X:/uac.tar.gz",
            )
            assert explicit_unaffected["status"] == "SUCCESS", explicit_unaffected
            assert explicit_unaffected["resolution"]["route_id"] == "high-priority-route"
            assert explicit_unaffected["resolution"]["workflow_id"] == "deep-analysis"
            assert explicit_unaffected["resolution"]["matched_by"] == "input_kind"
            assert explicit_unaffected["resolution"]["matched_signal"] == "unix_collection"
            assert explicit_unaffected["resolution"]["clarification_required"] is False
        finally:
            module.MANIFEST_PATH = original_manifest_path

    workflow = module.workflow_impl("infection-investigation")
    assert workflow["status"] == "SUCCESS", workflow
    assert workflow["workflow"]["id"] == "infection-investigation"
    assert workflow["workflow"]["initial_state"] == "preflight"
    assert "current chat only" in next(
        state["description"]
        for state in workflow["workflow"]["states"]
        if state["id"] == "dialog-report"
    )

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

    template = module.report_template_impl()
    assert template["status"] == "SUCCESS", template
    assert template["template_version"] == "1.0" and template["media_type"] == "text/markdown"
    for heading in ("## 1. Summary", "## 7. Indicators of compromise", "## 9. Escalation decision", "## 11. Chain of custody"):
        assert heading in template["template"], heading
    for state in ("CONFIRMED", "LIKELY", "UNCONFIRMED", "CONTRADICTED", "NOT_OBSERVED"):
        assert f"`{state}`" in template["template"], state
    original_template_path = module.REPORT_TEMPLATE_PATH
    with tempfile.TemporaryDirectory() as temp_dir:
        try:
            module.REPORT_TEMPLATE_PATH = Path(temp_dir) / "missing.md"
            assert module.report_template_impl()["error"]["code"] == "REPORT_TEMPLATE_UNAVAILABLE"
            unmarked = Path(temp_dir) / "unmarked.md"
            unmarked.write_text("# no marker\n", encoding="utf-8")
            module.REPORT_TEMPLATE_PATH = unmarked
            assert module.report_template_impl()["error"]["code"] == "REPORT_TEMPLATE_UNAVAILABLE"
        finally:
            module.REPORT_TEMPLATE_PATH = original_template_path

    print("myirteam-core helper tests passed.")


if __name__ == "__main__":
    main()

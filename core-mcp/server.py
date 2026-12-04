"""Agent-neutral discovery and workflow MCP server for MyIRTeam.

This server is deliberately cross-platform and read-only. It never touches a live
host or evidence path. It exposes only versioned project capabilities, workflow
definitions, deterministic intent routing, and the shared evidence-envelope schema
so any MCP-capable agent can execute the same contract without runtime-specific logic.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
from typing import Any

from mcp.server.fastmcp import FastMCP

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from myirteam_common.annotations import CORE_CONTRACT_ANNOTATIONS  # noqa: E402


CORE_SERVER_INSTRUCTIONS = (
    "MyIRTeam is runtime-neutral. Before every forensic investigation, call "
    "resolve_investigation_intent with the complete user request, then call "
    "get_workflow when no inputs are missing. If workspace instructions were not "
    "loaded, use get_bootstrap_instructions. Never access evidence through Shell, "
    "PowerShell, Python, or a direct forensic CLI."
)
mcp = FastMCP("myirteam-core", instructions=CORE_SERVER_INSTRUCTIONS)

CORE_VERSION = "1.3.0"
SERVER_SCHEMA_VERSION = "1.0"
MANIFEST_PATH = ROOT / "agent-manifest.json"
BOOTSTRAP_PATH = ROOT / "BOOTSTRAP.md"
EVIDENCE_SCHEMA_PATH = ROOT / "schemas" / "evidence-envelope-v1.schema.json"
WORKFLOWS_DIR = ROOT / "workflows"
WORKFLOW_ID_RE = re.compile(r"^[a-z][a-z0-9-]{0,63}$")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_json_object(path: Path) -> dict[str, Any]:
    """Read a fixed project JSON file and require an object at the document root."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError(f"JSON document is not an object: {path.name}")
    return data


def error_response(code: str, message: str) -> dict[str, Any]:
    return {
        "schema_version": SERVER_SCHEMA_VERSION,
        "collected_at_utc": utc_now(),
        "status": "FAILED",
        "error": {"code": code, "message": message},
    }


def project_capabilities_impl() -> dict[str, Any]:
    try:
        manifest = read_json_object(MANIFEST_PATH)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return error_response("MANIFEST_UNAVAILABLE", f"Unable to read agent-manifest.json: {exc}")
    return {
        "schema_version": SERVER_SCHEMA_VERSION,
        "collected_at_utc": utc_now(),
        "status": "SUCCESS",
        "core_version": CORE_VERSION,
        "manifest_path": "agent-manifest.json",
        "capabilities": manifest,
    }


def bootstrap_instructions_impl() -> dict[str, Any]:
    """Return the runtime-neutral investigation bootstrap contract."""
    try:
        instructions = BOOTSTRAP_PATH.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return error_response(
            "BOOTSTRAP_UNAVAILABLE",
            f"Unable to read BOOTSTRAP.md: {exc}",
        )
    return {
        "schema_version": SERVER_SCHEMA_VERSION,
        "collected_at_utc": utc_now(),
        "status": "SUCCESS",
        "core_version": CORE_VERSION,
        "instruction_path": "BOOTSTRAP.md",
        "entry_tool": "myirteam-core/resolve_investigation_intent",
        "instructions": instructions,
        "note": (
            "Load these instructions as project context before starting an investigation. "
            "They are runtime-neutral and do not authorize evidence access by any non-MCP path."
        ),
    }


def resolve_investigation_intent_impl(
    user_request: str,
    input_kind: str = "auto",
    input_path: str = "",
    member_path: str = "",
    artifact_type: str = "",
) -> dict[str, Any]:
    """Resolve a request from manifest routing only; never inspect an evidence path."""
    try:
        manifest = read_json_object(MANIFEST_PATH)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return error_response("MANIFEST_UNAVAILABLE", f"Unable to read agent-manifest.json: {exc}")

    routing = manifest.get("intent_routing")
    routes = routing.get("routes") if isinstance(routing, dict) else None
    if not isinstance(routes, list) or not routes:
        return error_response(
            "INTENT_ROUTING_UNAVAILABLE",
            "agent-manifest.json has no usable intent_routing routes.",
        )
    route_rows = [route for route in routes if isinstance(route, dict)]
    route_rows.sort(key=lambda route: int(route.get("priority") or 0), reverse=True)
    allowed_input_kinds = {"auto"}
    for route in route_rows:
        allowed_input_kinds.update(
            str(value) for value in route.get("input_kinds", []) if isinstance(value, str)
        )
    normalized_kind = str(input_kind or "auto").strip().lower().replace("-", "_")
    if normalized_kind not in allowed_input_kinds:
        return error_response(
            "INVALID_INPUT_KIND",
            f"input_kind must be one of: {sorted(allowed_input_kinds)}",
        )

    selected: dict[str, Any] | None = None
    matched_by = "fallback"
    matched_signal: str | None = None
    if normalized_kind != "auto":
        for route in route_rows:
            if normalized_kind in route.get("input_kinds", []):
                selected = route
                matched_by = "input_kind"
                matched_signal = normalized_kind
                break
    else:
        request_text = str(user_request or "").casefold()
        for route in route_rows:
            for keyword in route.get("keywords", []):
                normalized_keyword = str(keyword or "").casefold()
                if normalized_keyword and normalized_keyword in request_text:
                    selected = route
                    matched_by = "keyword"
                    matched_signal = str(keyword)
                    break
            if selected is not None:
                break

    provided_inputs = {
        "input_path": bool(str(input_path or "").strip()),
        "member_path": bool(str(member_path or "").strip()),
        "artifact_type": bool(str(artifact_type or "").strip()),
    }
    fallback = routing.get("fallback") if isinstance(routing, dict) else {}
    if selected is None:
        workflow_id = None
        target = fallback.get("target", "unresolved") if isinstance(fallback, dict) else "unresolved"
        required_inputs = list(fallback.get("required_inputs", [])) if isinstance(fallback, dict) else []
        route_id = "fallback"
        missing_inputs = required_inputs
        clarification_required = True
    else:
        workflow_id = selected.get("workflow_id")
        target = selected.get("target")
        required_inputs = [
            str(value) for value in selected.get("required_inputs", []) if isinstance(value, str)
        ]
        route_id = str(selected.get("id"))
        missing_inputs = [
            name for name in required_inputs if not provided_inputs.get(name, False)
        ]
        clarification_required = bool(missing_inputs)

    workflow_manifest = next(
        (
            row
            for row in manifest.get("workflows", [])
            if isinstance(row, dict) and row.get("id") == workflow_id
        ),
        None,
    )
    if workflow_id and workflow_manifest is None:
        return error_response(
            "ROUTED_WORKFLOW_UNAVAILABLE",
            f"Intent route {route_id!r} references undeclared workflow {workflow_id!r}.",
        )
    policy = manifest.get("policy") if isinstance(manifest.get("policy"), dict) else {}
    return {
        "schema_version": SERVER_SCHEMA_VERSION,
        "collected_at_utc": utc_now(),
        "status": "SUCCESS",
        "core_version": CORE_VERSION,
        "resolution": {
            "route_id": route_id,
            "matched_by": matched_by,
            "matched_signal": matched_signal,
            "input_kind": normalized_kind,
            "workflow_id": workflow_id,
            "workflow_definition": (
                workflow_manifest.get("definition") if workflow_manifest else None
            ),
            "servers": list(workflow_manifest.get("servers", [])) if workflow_manifest else [],
            "target": target,
            "clarification_required": clarification_required,
            "required_inputs": required_inputs,
            "missing_inputs": missing_inputs,
            "start_without_user_confirmation": bool(
                workflow_id and not clarification_required
            ),
        },
        "execution_contract": {
            "next_tool": (
                "myirteam-core/get_workflow" if workflow_id and not clarification_required else None
            ),
            "preferred_response_format": policy.get("preferred_response_format"),
            "default_live_host_triage": policy.get("default_live_host_triage"),
            "live_collection_allowed_by_route": False,
            "shell_fallback_allowed": policy.get("shell_fallback_allowed"),
            "investigation_workspace_mutation_allowed": policy.get(
                "investigation_workspace_mutation_allowed"
            ),
            "temporary_analysis_scripts_allowed": policy.get(
                "temporary_analysis_scripts_allowed"
            ),
            "self_repair_during_investigation_allowed": policy.get(
                "self_repair_during_investigation_allowed"
            ),
            "tool_repair_requires_new_investigation": policy.get(
                "tool_repair_requires_new_investigation"
            ),
            "dialog_report_delivery": policy.get("dialog_report_delivery"),
            "report_file_requires_explicit_user_request": policy.get(
                "report_file_requires_explicit_user_request"
            ),
            "prohibited_fallbacks": list(routing.get("prohibited_fallbacks", [])),
            "assessment_owner": policy.get("assessment_owner"),
        },
        "note": (
            "This resolver selects a workflow and reports missing inputs only. It does not "
            "read evidence, collect a host, run a gated tool, or make a security verdict."
        ),
    }


def workflow_impl(workflow_id: str) -> dict[str, Any]:
    normalized = str(workflow_id or "").strip().lower()
    if not WORKFLOW_ID_RE.fullmatch(normalized):
        return error_response(
            "INVALID_WORKFLOW_ID",
            "workflow_id must use lowercase letters, digits, and dashes.",
        )

    try:
        manifest = read_json_object(MANIFEST_PATH)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return error_response("MANIFEST_UNAVAILABLE", f"Unable to read agent-manifest.json: {exc}")

    declared = {
        str(item.get("id"))
        for item in manifest.get("workflows", [])
        if isinstance(item, dict) and item.get("id")
    }
    if normalized not in declared:
        return error_response(
            "UNKNOWN_WORKFLOW",
            f"Unknown workflow_id {normalized!r}. Available: {sorted(declared)}",
        )

    workflow_path = WORKFLOWS_DIR / f"{normalized}.json"
    try:
        workflow = read_json_object(workflow_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return error_response("WORKFLOW_UNAVAILABLE", f"Unable to read {workflow_path.name}: {exc}")
    if workflow.get("id") != normalized:
        return error_response(
            "WORKFLOW_ID_MISMATCH",
            f"Workflow document id does not match {normalized!r}.",
        )

    return {
        "schema_version": SERVER_SCHEMA_VERSION,
        "collected_at_utc": utc_now(),
        "status": "SUCCESS",
        "core_version": CORE_VERSION,
        "workflow": workflow,
    }


def evidence_schema_impl() -> dict[str, Any]:
    try:
        schema = read_json_object(EVIDENCE_SCHEMA_PATH)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return error_response(
            "EVIDENCE_SCHEMA_UNAVAILABLE",
            f"Unable to read evidence-envelope-v1.schema.json: {exc}",
        )
    return {
        "schema_version": SERVER_SCHEMA_VERSION,
        "collected_at_utc": utc_now(),
        "status": "SUCCESS",
        "core_version": CORE_VERSION,
        "schema": schema,
    }


@mcp.tool(annotations=CORE_CONTRACT_ANNOTATIONS)
def get_project_capabilities() -> dict[str, Any]:
    """Return MyIRTeam's agent-neutral capability manifest: MCP servers, tool
    classifications, workflows, policies, schemas, and optional runtime adapters.
    Call this first when the agent cannot read project files directly."""
    return project_capabilities_impl()


@mcp.tool(annotations=CORE_CONTRACT_ANNOTATIONS)
def get_bootstrap_instructions() -> dict[str, Any]:
    """Return the runtime-neutral startup and safety contract.

    Call this before resolve_investigation_intent when the current AI runtime did
    not automatically load BOOTSTRAP.md, AGENTS.md, or another declared adapter.
    This tool reads only a fixed project document and never accesses evidence.
    """
    return bootstrap_instructions_impl()


@mcp.tool(annotations=CORE_CONTRACT_ANNOTATIONS)
def resolve_investigation_intent(
    user_request: str,
    input_kind: str = "auto",
    input_path: str = "",
    member_path: str = "",
    artifact_type: str = "",
) -> dict[str, Any]:
    """Deterministically route a new request using agent-manifest.json.

    Call this at the start of every investigation chat. input_kind can explicitly
    identify live_host, event, live_file, artifact_folder, triage_zip,
    analysis_report, offline_artifact, archive_member, or offline_file; auto uses
    ordered multilingual keyword rules. Paths are checked only for presence and are
    never opened. The result identifies the workflow, required inputs, evidence
    servers, clarification state, and prohibited fallbacks. It never authorizes the
    gated live-collection tool.
    """
    return resolve_investigation_intent_impl(
        user_request,
        input_kind,
        input_path,
        member_path,
        artifact_type,
    )


@mcp.tool(annotations=CORE_CONTRACT_ANNOTATIONS)
def get_workflow(workflow_id: str) -> dict[str, Any]:
    """Return one versioned, machine-readable investigation workflow by ID.
    Available IDs are declared by get_project_capabilities. The workflow defines
    tool calls, AI reasoning phases, transitions, completion criteria, and forbidden
    actions; this function performs no collection or analysis itself."""
    return workflow_impl(workflow_id)


@mcp.tool(annotations=CORE_CONTRACT_ANNOTATIONS)
def get_evidence_schema() -> dict[str, Any]:
    """Return the versioned JSON Schema for MyIRTeam's common Evidence Envelope.
    Capability servers can adopt this envelope without changing the rule that MCP
    returns evidence while the calling AI agent owns assessment and verdicts."""
    return evidence_schema_impl()


if __name__ == "__main__":
    mcp.run()

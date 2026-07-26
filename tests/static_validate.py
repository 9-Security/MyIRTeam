from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
MACHINE_WORKFLOWS_DIR = ROOT / "workflows"
MCP_SERVER = ROOT / "mcp-server" / "autoruns_mcp.py"
IR_MCP_SERVER = ROOT / "ir-collect-mcp" / "server.py"
CORE_MCP_SERVER = ROOT / "core-mcp" / "server.py"
ARTIFACT_MCP_SERVER = ROOT / "artifact-forensic-mcp" / "server.py"
AGENT_MANIFEST = ROOT / "agent-manifest.json"
GENERIC_MCP_CONFIG = ROOT / "mcp-config.example.json"
EXTERNAL_TOOL_MANIFEST = ROOT / "External Tools" / "external_tools_manifest.json"
PORTABLE_LAUNCHER = ROOT / "portable_mcp.py"
PORTABLE_SETUP = ROOT / "portable_setup.py"
BOOTSTRAP = ROOT / "BOOTSTRAP.md"
AI_AGENT_GUIDE = ROOT / "AI_AGENT_GUIDE.md"
ROOT_README = ROOT / "README.md"
PORTABLE_GUIDE = ROOT / "PORTABLE.md"
IR_MCP_README = ROOT / "ir-collect-mcp" / "README.md"
LOCAL_MCP_README = ROOT / "mcp-server" / "README.md"
SCHEMAS_README = ROOT / "schemas" / "README.md"
WORKFLOWS_README = ROOT / "workflows" / "README.md"
USB_MANUAL = ROOT / "usb-collect" / "MANUAL.md"
GITIGNORE = ROOT / ".gitignore"
SOURCE_CI = ROOT / ".github" / "workflows" / "ci.yml"
LICENSE_PATH = ROOT / "LICENSE"


def fail(message: str) -> None:
    raise AssertionError(message)


def mcp_tool_names(server_path: Path) -> set[str]:
    tree = ast.parse(server_path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute):
                if (
                    isinstance(decorator.func.value, ast.Name)
                    and decorator.func.value.id == "mcp"
                    and decorator.func.attr == "tool"
                ):
                    names.add(node.name)
    return names


def mcp_tool_parameters(server_path: Path) -> dict[str, set[str]]:
    tree = ast.parse(server_path.read_text(encoding="utf-8"))
    parameters: dict[str, set[str]] = {}
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        is_tool = False
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute):
                if (
                    isinstance(decorator.func.value, ast.Name)
                    and decorator.func.value.id == "mcp"
                    and decorator.func.attr == "tool"
                ):
                    is_tool = True
        if is_tool:
            parameters[node.name] = {
                argument.arg
                for argument in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
            }
    return parameters


def mcp_tool_parameter_defaults(server_path: Path, parameter_name: str) -> dict[str, str | None]:
    """Return a compact AST description of one public tool parameter default."""
    tree = ast.parse(server_path.read_text(encoding="utf-8"))
    defaults: dict[str, str | None] = {}
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        is_tool = any(
            isinstance(decorator, ast.Call)
            and isinstance(decorator.func, ast.Attribute)
            and isinstance(decorator.func.value, ast.Name)
            and decorator.func.value.id == "mcp"
            and decorator.func.attr == "tool"
            for decorator in node.decorator_list
        )
        if not is_tool:
            continue

        positional = [*node.args.posonlyargs, *node.args.args]
        positional_defaults: dict[str, ast.expr] = {}
        offset = len(positional) - len(node.args.defaults)
        for index, default in enumerate(node.args.defaults, start=offset):
            positional_defaults[positional[index].arg] = default
        keyword_defaults = {
            argument.arg: default
            for argument, default in zip(node.args.kwonlyargs, node.args.kw_defaults)
            if default is not None
        }
        default_node = positional_defaults.get(parameter_name) or keyword_defaults.get(parameter_name)
        defaults[node.name] = ast.unparse(default_node) if default_node is not None else None
    return defaults


def string_constants(source_path: Path) -> dict[str, str]:
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    constants: dict[str, str] = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if isinstance(target, ast.Name) and isinstance(node.value, ast.Constant):
            if isinstance(node.value.value, str):
                constants[target.id] = node.value.value
    return constants


def main() -> int:
    ignore_text = GITIGNORE.read_text(encoding="utf-8")
    for required_pattern in (
        "/evidence/",
        "/mcp-config*.generated.json",
        "/mcp-config*.generated.toml",
        "/diagnostic_report*.md",
        "/.claude/",
        "/.codex/",
        "/External Tools/*",
        "/Sysinternals Suite/",
        "/usb-collect/IR_Collect.exe",
        "*.exe",
        "*.dll",
    ):
        if required_pattern not in ignore_text:
            fail(f".gitignore is missing public-repository guard: {required_pattern}")
    for tracked_external_file in (
        "!/External Tools/README.md",
        "!/External Tools/external_tools_manifest.json",
    ):
        if tracked_external_file not in ignore_text:
            fail(f".gitignore must retain external tool metadata: {tracked_external_file}")
    if not SOURCE_CI.is_file():
        fail("Missing source-only GitHub Actions validation workflow.")
    license_text = LICENSE_PATH.read_text(encoding="utf-8")
    if not license_text.startswith("MIT License\n"):
        fail("The public repository must include the selected MIT License.")
    if "Copyright (c) 2026 MyIRTeam contributors" not in license_text:
        fail("MIT License copyright attribution is missing or unexpected.")

    workflow_files = sorted(MACHINE_WORKFLOWS_DIR.glob("*.json"))
    if not workflow_files:
        fail("No machine-readable core workflows were found.")
    if not BOOTSTRAP.is_file():
        fail("Missing runtime-neutral BOOTSTRAP.md.")
    bootstrap_text = BOOTSTRAP.read_text(encoding="utf-8")
    for marker in (
        "myirteam-core/resolve_investigation_intent",
        "myirteam-core/get_workflow",
        "infection-investigation",
        "local-forensic",
        "SHA-256 pin",
        "get_artifact_forensic_info",
        "inventory_evidence_path",
        "existing IR_Collect JSON report",
        "clean, complete MATCH",
        "never edit source code",
        "temporary",
        "current chat",
    ):
        if marker not in bootstrap_text:
            fail(f"BOOTSTRAP.md is missing invariant: {marker}")

    if not AI_AGENT_GUIDE.is_file():
        fail("Missing agent-neutral AI_AGENT_GUIDE.md.")
    # The core-only distribution test intentionally omits narrative README files.
    # In a complete source tree, require all drift-guarded documentation together.
    if ROOT_README.is_file():
        required_doc_markers = {
            IR_MCP_README: (
                '`response_format="evidence_v1"` by default',
                '`response_format="legacy"` as a compatibility mode',
                "folder-or-zip-or-report",
                "six analysis tools are read-only",
                "report ingestion does not require",
            ),
            LOCAL_MCP_README: (
                '預設回傳 `response_format="evidence_v1"`',
                '`response_format="legacy"`',
            ),
            SCHEMAS_README: (
                "`local-forensic`, `ir-collect`, and `artifact-forensic`",
                '`response_format="evidence_v1"` by default',
            ),
            WORKFLOWS_README: (
                "`local-forensic`",
                "`ir-collect`",
                "`artifact-forensic`",
            ),
            USB_MANUAL: (
                "不得為繞過 MCP 而自行解壓 ZIP",
                "/deep-analysis <資料夾或ZIP>",
            ),
            PORTABLE_GUIDE: (
                "git archive --format=zip",
                "不要直接",
                "ignored／untracked",
            ),
        }
        for path, markers in required_doc_markers.items():
            if not path.is_file():
                fail(f"Complete source tree is missing {path.relative_to(ROOT)}.")
            text = path.read_text(encoding="utf-8")
            for marker in markers:
                if marker not in text:
                    fail(f"{path.relative_to(ROOT)} is missing documentation invariant: {marker}")
        forbidden_doc_phrases = {
            IR_MCP_README: (
                "preserves its legacy response by default",
                "Read-only vs a live host; never collects",
                "/deep-analysis <folder>",
            ),
            LOCAL_MCP_README: ("預設保留原有回傳格式",),
            SCHEMAS_README: ("retain their current response shapes by",),
            USB_MANUAL: ("或先自行解壓成資料夾",),
        }
        for path, phrases in forbidden_doc_phrases.items():
            text = path.read_text(encoding="utf-8")
            for phrase in phrases:
                if phrase in text:
                    fail(f"{path.relative_to(ROOT)} retains stale documentation text: {phrase}")

    manifest = json.loads(AGENT_MANIFEST.read_text(encoding="utf-8"))
    if manifest.get("project", {}).get("license") != "MIT":
        fail("agent-manifest project.license must match LICENSE.")
    policy = manifest.get("policy", {})
    if policy.get("default_live_host_triage") is not True:
        fail("Generic endpoint requests must enable read-only default_live_host_triage.")
    if policy.get("default_live_collection") is not False:
        fail("Gated live collection must remain disabled by default.")
    if policy.get("generic_endpoint_request_requires_clarification") is not False:
        fail("Generic endpoint anomaly requests must not require target clarification.")
    if policy.get("evidence_access_requires_mcp") is not True:
        fail("Evidence access must require MCP.")
    if policy.get("shell_fallback_allowed") is not False:
        fail("Shell fallback must remain prohibited.")
    for policy_name, expected in (
        ("investigation_workspace_mutation_allowed", False),
        ("temporary_analysis_scripts_allowed", False),
        ("self_repair_during_investigation_allowed", False),
        ("tool_repair_requires_new_investigation", True),
        ("dialog_report_delivery", "chat_only"),
        ("report_file_requires_explicit_user_request", True),
        ("legacy_response_default", False),
        ("legacy_response_available", True),
        ("analysis_engine_requires_verified_sha256", True),
        ("sidecar_mismatch_stops_analysis", True),
        ("sidecar_discovery_requires_mcp_inventory", True),
        ("analysis_report_requires_engine_preflight", False),
    ):
        if policy.get(policy_name) != expected:
            fail(f"Unexpected policy value for {policy_name}.")

    routing = manifest.get("intent_routing", {})
    if routing.get("schema_version") != "1.0":
        fail("intent_routing must use schema_version 1.0.")
    routes = routing.get("routes", [])
    if not routes or not all(isinstance(route, dict) for route in routes):
        fail("intent_routing must declare route objects.")
    route_ids = [route.get("id") for route in routes]
    if None in route_ids or len(route_ids) != len(set(route_ids)):
        fail("intent_routing contains missing or duplicate route IDs.")
    priorities = [route.get("priority") for route in routes]
    if not all(isinstance(value, int) for value in priorities) or len(priorities) != len(set(priorities)):
        fail("intent routes must have unique integer priorities.")
    valid_required_inputs = {"input_path", "member_path", "artifact_type"}
    input_kind_owners: dict[str, str] = {}
    workflow_file_ids = {path.stem for path in workflow_files}
    for route in routes:
        workflow_id = route.get("workflow_id")
        if workflow_id not in workflow_file_ids:
            fail(f"Intent route {route.get('id')} references unknown workflow {workflow_id!r}.")
        input_kinds = route.get("input_kinds", [])
        keywords = route.get("keywords", [])
        if not input_kinds or not all(isinstance(value, str) and value for value in input_kinds):
            fail(f"Intent route {route.get('id')} requires input_kinds.")
        if not keywords or not all(isinstance(value, str) and value for value in keywords):
            fail(f"Intent route {route.get('id')} requires keywords.")
        for input_kind in input_kinds:
            if input_kind in input_kind_owners:
                fail(
                    f"Input kind {input_kind!r} is owned by both "
                    f"{input_kind_owners[input_kind]} and {route.get('id')}."
                )
            input_kind_owners[input_kind] = str(route.get("id"))
        unknown_inputs = set(route.get("required_inputs", [])) - valid_required_inputs
        if unknown_inputs:
            fail(f"Intent route {route.get('id')} has unknown required inputs: {sorted(unknown_inputs)}")
        for rule in route.get("auto_input_kind_rules", []):
            if not isinstance(rule, dict):
                fail(f"Intent route {route.get('id')} has a non-object auto input-kind rule.")
            rule_kind = rule.get("input_kind")
            if rule_kind not in input_kinds or rule_kind == "auto":
                fail(
                    f"Intent route {route.get('id')} auto input-kind rule references "
                    f"unknown kind {rule_kind!r}."
                )
            suffixes = rule.get("path_suffixes", [])
            rule_keywords = rule.get("keywords", [])
            if not suffixes and not rule_keywords:
                fail(
                    f"Intent route {route.get('id')} auto input-kind rule requires "
                    "a path suffix or keyword."
                )
            if not all(
                isinstance(value, str) and value.startswith(".")
                for value in suffixes
            ):
                fail(f"Intent route {route.get('id')} has an invalid path suffix hint.")
            if not all(
                isinstance(value, str) and value in keywords
                for value in rule_keywords
            ):
                fail(
                    f"Intent route {route.get('id')} auto input-kind keywords must "
                    "also be declared route keywords."
                )
    generic_route = next(
        (route for route in routes if route.get("id") == "generic-endpoint-anomaly"),
        None,
    )
    if not generic_route:
        fail("intent_routing must declare generic-endpoint-anomaly.")
    if generic_route.get("workflow_id") != "infection-investigation":
        fail("Generic endpoint anomaly must route to infection-investigation.")
    if generic_route.get("target") != "local_forensic_host":
        fail("Generic endpoint anomaly must target the local-forensic host.")
    if generic_route.get("required_inputs") != []:
        fail("Generic endpoint anomaly must start without additional inputs.")
    if set(generic_route.get("input_kinds", [])) != {"auto", "live_host"}:
        fail("Generic endpoint anomaly must own auto and live_host input kinds.")
    fallback = routing.get("fallback", {})
    if fallback.get("workflow_id") is not None or fallback.get("clarification_required") is not True:
        fail("Unresolved intent fallback must require clarification and select no workflow.")
    required_fallback_blocks = {"shell", "powershell", "python_evidence_reader", "forensic_cli"}
    if not required_fallback_blocks.issubset(set(routing.get("prohibited_fallbacks", []))):
        fail("intent_routing is missing prohibited evidence fallbacks.")

    core_constants = string_constants(CORE_MCP_SERVER)
    if core_constants.get("CORE_VERSION") != manifest.get("project", {}).get("core_version"):
        fail("Core MCP version must match agent-manifest project.core_version.")
    portable = manifest.get("portable", {})
    if portable.get("relative_paths_base") != "project_root":
        fail("Portable relative paths must be based on project_root.")
    for key, expected in (
        ("launcher", "portable_mcp.py"),
        ("setup", "portable_setup.py"),
        ("default_evidence_root", "evidence"),
        ("default_yara_rule_root", "yara-rules"),
    ):
        if portable.get(key) != expected:
            fail(f"Unexpected portable manifest value for {key}.")
    expected_generated_configs = {
        "generic": "mcp-config.generated.json",
        "claude": "mcp-config.claude.generated.json",
        "cursor": "mcp-config.cursor.generated.json",
        "agy": "mcp-config.agy.generated.json",
        "codex": "mcp-config.codex.generated.toml",
    }
    if portable.get("generated_configs") != expected_generated_configs:
        fail("Portable client-specific generated config declarations are incomplete.")
    manifest_servers = manifest.get("servers", {})
    source_by_server = {
        "myirteam-core": CORE_MCP_SERVER,
        "local-forensic": MCP_SERVER,
        "ir-collect": IR_MCP_SERVER,
        "artifact-forensic": ARTIFACT_MCP_SERVER,
    }
    requirements_by_server = {
        "myirteam-core": ROOT / "core-mcp" / "requirements.txt",
        "local-forensic": ROOT / "mcp-server" / "requirements.txt",
        "ir-collect": ROOT / "ir-collect-mcp" / "requirements.txt",
        "artifact-forensic": ROOT / "artifact-forensic-mcp" / "requirements.txt",
    }
    if set(manifest_servers) != set(source_by_server):
        fail(
            f"Agent manifest server mismatch. Found={sorted(manifest_servers)} "
            f"Expected={sorted(source_by_server)}"
        )

    tool_names_by_server: dict[str, set[str]] = {}
    evidence_servers = set(manifest.get("policy", {}).get("evidence_servers", []))
    for server_id, source_path in source_by_server.items():
        server_manifest = manifest_servers[server_id]
        declared_entrypoint = ROOT / server_manifest.get("entrypoint", "")
        if declared_entrypoint.resolve() != source_path.resolve():
            fail(f"Agent manifest entrypoint mismatch for {server_id}.")
        if requirements_by_server[server_id].read_text(encoding="utf-8").strip() != "mcp>=1.27,<2":
            fail(f"{server_id} must pin the stable MCP Python SDK v1 line.")
        source_text = source_path.read_text(encoding="utf-8")
        if "instructions=" not in source_text:
            fail(f"{server_id} must expose runtime-neutral MCP server instructions.")
        source_constants = string_constants(source_path)
        instruction_name = (
            "CORE_SERVER_INSTRUCTIONS" if server_id == "myirteam-core" else "SERVER_INSTRUCTIONS"
        )
        instruction_text = source_constants.get(instruction_name, "")
        required_instruction_marker = (
            "resolve_investigation_intent" if server_id == "myirteam-core" else "myirteam-core"
        )
        if required_instruction_marker not in instruction_text:
            fail(f"{server_id} MCP server instructions are missing the shared entry contract.")

        actual_tools = mcp_tool_names(source_path)
        declared_tools = set(server_manifest.get("tools", []))
        if actual_tools != declared_tools:
            fail(
                f"MCP tool mismatch for {server_id}. Found={sorted(actual_tools)} "
                f"Manifest={sorted(declared_tools)}"
            )

        read_only = set(server_manifest.get("read_only_tools", []))
        gated = set(server_manifest.get("gated_tools", []))
        if read_only & gated:
            fail(f"Tools cannot be both read-only and gated for {server_id}: {sorted(read_only & gated)}")
        if read_only | gated != declared_tools:
            fail(f"Every {server_id} tool must be classified as read-only or gated in agent-manifest.json.")
        declared_formats = set(server_manifest.get("supported_response_formats", []))
        if server_id in evidence_servers:
            if declared_formats != {"legacy", "evidence_v1"}:
                fail(f"Evidence server {server_id} must declare legacy and evidence_v1 response formats.")
            parameters = mcp_tool_parameters(source_path)
            missing_response_format = sorted(
                tool_name
                for tool_name in declared_tools
                if "response_format" not in parameters.get(tool_name, set())
            )
            if missing_response_format:
                fail(
                    f"Evidence server {server_id} tools missing response_format: "
                    f"{missing_response_format}"
                )
            response_defaults = mcp_tool_parameter_defaults(source_path, "response_format")
            wrong_defaults = sorted(
                tool_name
                for tool_name in declared_tools
                if response_defaults.get(tool_name) != "EVIDENCE_RESPONSE_FORMAT"
            )
            if wrong_defaults:
                fail(
                    f"Evidence server {server_id} tools must default to evidence_v1: "
                    f"{wrong_defaults}"
                )
        tool_names_by_server[server_id] = actual_tools

    bootstrap_tool = str(policy.get("bootstrap_tool", ""))
    if "/" not in bootstrap_tool:
        fail("policy.bootstrap_tool must be a qualified MCP tool name.")
    bootstrap_server, bootstrap_name = bootstrap_tool.split("/", 1)
    if bootstrap_name not in tool_names_by_server.get(bootstrap_server, set()):
        fail(f"Unknown policy bootstrap tool: {bootstrap_tool}")

    manifest_workflows = {item.get("id") for item in manifest.get("workflows", [])}
    workflow_ids = {path.stem for path in workflow_files}
    if manifest_workflows != workflow_ids:
        fail(
            f"Agent manifest workflow mismatch. Found={sorted(manifest_workflows)} "
            f"Expected={sorted(workflow_ids)}"
        )
    for workflow in manifest.get("workflows", []):
        unknown_servers = set(workflow.get("servers", [])) - set(source_by_server)
        if unknown_servers:
            fail(f"Workflow {workflow.get('id')} references unknown servers: {sorted(unknown_servers)}")

        definition = str(workflow.get("definition", ""))
        definition_path = (ROOT / definition).resolve()
        workflows_root = (ROOT / "workflows").resolve()
        if not definition or not definition_path.is_relative_to(workflows_root):
            fail(f"Workflow {workflow.get('id')} has an unsafe or missing definition path.")
        if not definition_path.is_file():
            fail(f"Workflow definition is missing: {definition}")

        document = json.loads(definition_path.read_text(encoding="utf-8"))
        workflow_id = workflow.get("id")
        if document.get("id") != workflow_id or definition_path.stem != workflow_id:
            fail(f"Workflow identity mismatch for {workflow_id}.")
        if document.get("schema_version") != "1.0":
            fail(f"Unsupported workflow schema version for {workflow_id}.")
        if document.get("response_contract") != "evidence-envelope-v1":
            fail(f"Workflow {workflow_id} must require evidence-envelope-v1 responses.")
        if set(document.get("servers", [])) != set(workflow.get("servers", [])):
            fail(f"Workflow server mismatch for {workflow_id}.")
        prohibited_text = "\n".join(document.get("prohibited_actions", []))
        for marker in (
            "Do not modify project source",
            "temporary analysis, repair, or scratch scripts",
            "start a new investigation after separate maintenance",
            "Return dialog reports in chat only",
        ):
            if marker not in prohibited_text:
                fail(f"Workflow {workflow_id} is missing prohibition: {marker}")

        states = document.get("states", [])
        if not states or not all(isinstance(state, dict) for state in states):
            fail(f"Workflow {workflow_id} must contain state objects.")
        state_ids = [state.get("id") for state in states]
        if None in state_ids or len(state_ids) != len(set(state_ids)):
            fail(f"Workflow {workflow_id} contains missing or duplicate state IDs.")
        known_states = set(state_ids)
        if document.get("initial_state") not in known_states:
            fail(f"Workflow {workflow_id} has an unknown initial state.")
        declared_terminals = set(document.get("terminal_states", []))
        actual_terminals = {state.get("id") for state in states if state.get("kind") == "terminal"}
        if not declared_terminals.issubset(known_states):
            fail(f"Workflow {workflow_id} has unknown terminal states.")
        if declared_terminals != actual_terminals:
            fail(f"Workflow {workflow_id} terminal-state declarations do not match terminal state objects.")
        if document.get("initial_state") in declared_terminals:
            fail(f"Workflow {workflow_id} cannot start in a terminal state.")

        if workflow_id == "deep-analysis":
            state_by_id = {state["id"]: state for state in states}
            required_deep_states = {
                "input-type-decision",
                "engine-preflight",
                "engine-input-decision",
                "artifact-preflight",
                "sidecar-directory-inventory",
                "sidecar-presence-decision",
                "verify-sidecar",
                "sidecar-integrity-decision",
                "report-ingestion",
                "folder-analysis",
                "zip-analysis",
                "stopped",
            }
            if not required_deep_states.issubset(known_states):
                fail("deep-analysis is missing input routing or fail-closed integrity states.")
            if document.get("initial_state") != "input-type-decision":
                fail("deep-analysis must route by input kind before engine preflight.")
            if state_by_id["input-type-decision"].get("transitions") != {
                "analysis_report": "report-ingestion",
                "artifact_folder": "engine-preflight",
                "triage_zip": "engine-preflight",
            }:
                fail("deep-analysis input routing must let reports bypass engine preflight.")
            if state_by_id["report-ingestion"].get("tool") != "ir-collect/ingest_analysis_report":
                fail("deep-analysis report path must use pure report ingestion.")
            if state_by_id["report-ingestion"].get("transitions") != {
                "success": "causal-analysis",
                "degraded": "causal-analysis",
                "failed": "stopped",
            }:
                fail("deep-analysis report path must bypass all engine-backed post-processing.")
            if state_by_id["engine-preflight"].get("transitions") != {
                "success": "engine-input-decision",
                "degraded": "stopped",
                "failed": "stopped",
            }:
                fail("deep-analysis engine preflight must fail closed.")
            if state_by_id["engine-input-decision"].get("transitions") != {
                "artifact_folder": "folder-analysis",
                "triage_zip": "artifact-preflight",
            }:
                fail("deep-analysis engine-backed input routing is incomplete.")
            if (
                state_by_id["artifact-preflight"].get("tool")
                != "artifact-forensic/get_artifact_forensic_info"
            ):
                fail("deep-analysis ZIP path must preflight artifact-forensic.")
            artifact_preflight_transitions = state_by_id["artifact-preflight"].get(
                "transitions",
                {},
            )
            if (
                artifact_preflight_transitions.get("success")
                != "sidecar-directory-inventory"
                or artifact_preflight_transitions.get("degraded")
                != "sidecar-directory-inventory"
                or artifact_preflight_transitions.get("failed") != "stopped"
            ):
                fail("deep-analysis artifact-forensic preflight routing is invalid.")
            sidecar_inventory = state_by_id["sidecar-directory-inventory"]
            if sidecar_inventory.get("tool") != "artifact-forensic/inventory_evidence_path":
                fail("deep-analysis must discover adjacent sidecars through MCP inventory.")
            if sidecar_inventory.get("arguments", {}).get("recursive") is not False:
                fail("deep-analysis sidecar discovery must use non-recursive inventory.")
            if state_by_id["sidecar-presence-decision"].get("transitions") != {
                "sidecar_available": "verify-sidecar",
                "sidecar_not_observed": "zip-analysis",
                "inventory_incomplete": "stopped",
            }:
                fail("deep-analysis must stop when sidecar discovery is incomplete.")
            if state_by_id["verify-sidecar"].get("transitions") != {
                "success": "sidecar-integrity-decision",
                "degraded": "sidecar-integrity-decision",
                "failed": "stopped",
            }:
                fail("deep-analysis sidecar verification must route through an integrity decision.")
            if state_by_id["sidecar-integrity-decision"].get("transitions") != {
                "verified_match": "zip-analysis",
                "mismatch": "stopped",
                "unverifiable": "stopped",
            }:
                fail("deep-analysis sidecar mismatch and unverifiable states must stop.")
            if state_by_id["folder-analysis"].get("tool") != "ir-collect/analyze_artifact_folder":
                fail("deep-analysis folder path must use analyze_artifact_folder.")
            if state_by_id["zip-analysis"].get("tool") != "ir-collect/analyze_triage_zip":
                fail("deep-analysis ZIP path must use analyze_triage_zip.")

        workflow_servers = set(document.get("servers", []))
        dialog_states = [state for state in states if state.get("id") == "dialog-report"]
        if len(dialog_states) != 1 or "current chat only" not in dialog_states[0].get(
            "description", ""
        ):
            fail(f"Workflow {workflow_id} must define chat-only dialog-report delivery.")
        for state in states:
            kind = state.get("kind")
            if kind == "mcp_call" and not state.get("tool"):
                fail(f"Workflow {workflow_id} state {state.get('id')} requires one tool.")
            if kind == "mcp_call_set" and not state.get("tools"):
                fail(f"Workflow {workflow_id} state {state.get('id')} requires a non-empty tool set.")
            if kind in {"mcp_call", "mcp_call_set"}:
                arguments = state.get("arguments")
                if not isinstance(arguments, dict) or arguments.get("response_format") != "evidence_v1":
                    fail(
                        f"Workflow {workflow_id} state {state.get('id')} must explicitly "
                        "request response_format=evidence_v1."
                    )
            if kind == "terminal" and state.get("transitions"):
                fail(f"Workflow {workflow_id} terminal state {state.get('id')} must not transition.")
            if kind == "user_opt_in" and state.get("owner") != "user":
                fail(f"Workflow {workflow_id} user opt-in state must be owned by the user.")
            for destination in state.get("transitions", {}).values():
                if destination not in known_states:
                    fail(
                        f"Workflow {workflow_id} state {state.get('id')} transitions "
                        f"to unknown state {destination}."
                    )
            referenced_tools = []
            if state.get("tool"):
                referenced_tools.append(state["tool"])
            referenced_tools.extend(state.get("tools", []))
            for qualified_name in referenced_tools:
                if not isinstance(qualified_name, str) or "/" not in qualified_name:
                    fail(f"Workflow {workflow_id} has an invalid tool reference: {qualified_name!r}")
                server_id, tool_name = qualified_name.split("/", 1)
                if server_id not in workflow_servers:
                    fail(f"Workflow {workflow_id} uses undeclared server {server_id}.")
                if tool_name not in tool_names_by_server.get(server_id, set()):
                    fail(f"Workflow {workflow_id} references unknown tool {qualified_name}.")
                if tool_name in set(manifest_servers[server_id].get("gated_tools", [])):
                    fail(f"Workflow {workflow_id} must not include gated tool {qualified_name}.")

    schema_paths = manifest.get("schemas", {})
    if set(schema_paths) != {"evidence_envelope", "workflow"}:
        fail("agent-manifest.json must declare evidence_envelope and workflow schemas.")
    for schema_id, relative in schema_paths.items():
        schema_path = (ROOT / str(relative)).resolve()
        schemas_root = (ROOT / "schemas").resolve()
        if not schema_path.is_relative_to(schemas_root) or not schema_path.is_file():
            fail(f"Missing or unsafe schema path for {schema_id}: {relative}")
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            fail(f"Schema {schema_id} must use JSON Schema draft 2020-12.")

    adapters = manifest.get("adapters", {})
    required_adapters = set(manifest.get("required_adapters", []))
    if required_adapters != {"generic"}:
        fail("The runtime-neutral core must require only the generic adapter.")
    if adapters.get("generic") != "BOOTSTRAP.md":
        fail("The generic adapter must resolve to BOOTSTRAP.md.")
    for adapter_name in required_adapters:
        relative = adapters.get(adapter_name)
        adapter_path = (ROOT / str(relative)).resolve()
        if not adapter_path.is_relative_to(ROOT) or not adapter_path.exists():
            fail(f"Missing or unsafe required runtime adapter {adapter_name}: {relative}")

    generic_config = json.loads(GENERIC_MCP_CONFIG.read_text(encoding="utf-8"))
    configured_servers = set(generic_config.get("mcpServers", {}))
    if configured_servers != set(source_by_server):
        fail(f"Generic MCP config server mismatch: {sorted(configured_servers)}")

    for server_id in manifest_servers:
        generic_args = generic_config["mcpServers"][server_id]["args"]
        if len(generic_args) != 2 or Path(generic_args[0]).name != "portable_mcp.py":
            fail(f"Generic config must use the portable launcher for {server_id}.")
        if generic_args[1] != server_id:
            fail(f"Generic config launcher server ID mismatch for {server_id}.")

    path_override_envs = {
        "IRCOLLECT_EXE",
        "HAYABUSA_EXE",
        "CAPA_EXE",
        "YARA_EXE",
        "YARAX_EXE",
        "EVTXECMD_EXE",
        "PECMD_EXE",
        "AMCACHEPARSER_EXE",
        "RECMD_EXE",
        "MFTECMD_EXE",
    }
    configured_env_names = {
        name
        for server in generic_config["mcpServers"].values()
        for name in server.get("env", {})
    }
    unexpected = configured_env_names & path_override_envs
    if unexpected:
        fail(f"Generic config hard-codes bundled tool paths: {sorted(unexpected)}")

    external_manifest = json.loads(EXTERNAL_TOOL_MANIFEST.read_text(encoding="utf-8"))
    pin_config_by_tool = {
        "hayabusa": ("artifact-forensic", "HAYABUSA_EXPECTED_SHA256"),
        "capa": ("artifact-forensic", "CAPA_EXPECTED_SHA256"),
        "yara_x": ("artifact-forensic", "YARAX_EXPECTED_SHA256"),
        "ir_collect": ("ir-collect", "IRCOLLECT_EXPECTED_SHA256"),
        "evtxecmd": ("artifact-forensic", "EVTXECMD_EXPECTED_SHA256"),
        "pecmd": ("artifact-forensic", "PECMD_EXPECTED_SHA256"),
        "amcacheparser": ("artifact-forensic", "AMCACHEPARSER_EXPECTED_SHA256"),
        "recmd": ("artifact-forensic", "RECMD_EXPECTED_SHA256"),
        "mftecmd": ("artifact-forensic", "MFTECMD_EXPECTED_SHA256"),
    }
    source_pin_by_tool = {
        "hayabusa": (ARTIFACT_MCP_SERVER, "BUNDLED_HAYABUSA_SHA256"),
        "capa": (ARTIFACT_MCP_SERVER, "BUNDLED_CAPA_SHA256"),
        "yara_x": (ARTIFACT_MCP_SERVER, "BUNDLED_YARAX_SHA256"),
        "ir_collect": (IR_MCP_SERVER, "BUNDLED_IRCOLLECT_SHA256"),
        "evtxecmd": (ARTIFACT_MCP_SERVER, "BUNDLED_EVTXECMD_SHA256"),
        "pecmd": (ARTIFACT_MCP_SERVER, "BUNDLED_PECMD_SHA256"),
        "amcacheparser": (ARTIFACT_MCP_SERVER, "BUNDLED_AMCACHEPARSER_SHA256"),
        "recmd": (ARTIFACT_MCP_SERVER, "BUNDLED_RECMD_SHA256"),
        "mftecmd": (ARTIFACT_MCP_SERVER, "BUNDLED_MFTECMD_SHA256"),
    }
    setup_pin_by_tool = {
        "hayabusa": "HAYABUSA_SHA256",
        "capa": "CAPA_SHA256",
        "yara_x": "YARAX_SHA256",
        "ir_collect": "IRCOLLECT_SHA256",
        "evtxecmd": "EVTXECMD_SHA256",
        "pecmd": "PECMD_SHA256",
        "amcacheparser": "AMCACHEPARSER_SHA256",
        "recmd": "RECMD_SHA256",
        "mftecmd": "MFTECMD_SHA256",
    }
    source_constant_cache: dict[Path, dict[str, str]] = {}
    setup_constants = string_constants(PORTABLE_SETUP)
    external_tools = external_manifest.get("tools", [])
    external_policy = external_manifest.get("policy", {})
    if external_policy.get("repository_includes_binaries") is not False:
        fail("The public source repository must not claim to include external binaries.")
    if external_policy.get("missing_tools_are_supported") is not True:
        fail("Source-only checkouts must support missing optional external tools.")
    for policy_name in (
        "require_sha256_for_automatic_selection",
        "require_version_for_automatic_selection",
        "unpinned_entries_are_placeholders",
    ):
        if external_policy.get(policy_name) is not True:
            fail(f"External tool policy is missing {policy_name}=true.")
    if "require_sha256" in external_policy or "require_version" in external_policy:
        fail("External tool policy must not imply that placeholder entries are fully pinned.")
    missing_optional_tools: list[str] = []
    for tool_id, (server_id, env_name) in pin_config_by_tool.items():
        entries = [item for item in external_tools if item.get("id") == tool_id]
        if len(entries) != 1:
            fail(f"External tool manifest must contain exactly one {tool_id} entry.")
        entry = entries[0]
        tool_path = (ROOT / entry.get("stable_relative_path", "")).resolve()
        if not tool_path.is_relative_to((ROOT / "External Tools").resolve()):
            fail(f"Pinned {tool_id} executable resolves outside External Tools.")
        expected_sha256 = str(entry.get("sha256", "")).lower()
        if not expected_sha256 or not entry.get("version"):
            fail(f"Pinned {tool_id} must declare both version and SHA-256.")
        if tool_path.is_file():
            digest = hashlib.sha256()
            with open(tool_path, "rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            if digest.hexdigest() != expected_sha256:
                fail(f"Installed {tool_id} SHA-256 does not match external_tools_manifest.json.")
        else:
            missing_optional_tools.append(tool_id)
        source_path, source_constant_name = source_pin_by_tool[tool_id]
        source_constants = source_constant_cache.setdefault(
            source_path, string_constants(source_path)
        )
        if source_constants.get(source_constant_name, "").lower() != expected_sha256:
            fail(f"{tool_id} built-in server pin does not match the external tool manifest.")
        setup_constant_name = setup_pin_by_tool[tool_id]
        if setup_constants.get(setup_constant_name, "").lower() != expected_sha256:
            fail(f"{tool_id} portable setup pin does not match the external tool manifest.")
        configured_hash = (
            generic_config["mcpServers"][server_id]["env"].get(env_name, "").lower()
        )
        if configured_hash != expected_sha256:
            fail(
                f"Generic config {tool_id} SHA-256 pin does not match "
                "the external tool manifest."
            )

    artifact_constants = string_constants(ARTIFACT_MCP_SERVER)
    recmd_profile_pins = {
        "DFIRBatch.reb": "BUNDLED_RECMD_DFIR_PROFILE_SHA256",
        "RegistryASEPs.reb": "BUNDLED_RECMD_REGISTRY_ASEPS_PROFILE_SHA256",
        "SystemASEPs.reb": "BUNDLED_RECMD_SYSTEM_ASEPS_PROFILE_SHA256",
        "SoftwareASEPs.reb": "BUNDLED_RECMD_SOFTWARE_ASEPS_PROFILE_SHA256",
        "UserActivity.reb": "BUNDLED_RECMD_USER_ACTIVITY_PROFILE_SHA256",
    }
    recmd_batch_root = ROOT / "External Tools" / "EZTools" / "RECmd" / "BatchExamples"
    if recmd_batch_root.is_dir():
        for filename, constant_name in recmd_profile_pins.items():
            profile_path = recmd_batch_root / filename
            if not profile_path.is_file():
                fail(f"Installed RECmd profile is incomplete; missing: {filename}")
            digest = hashlib.sha256(profile_path.read_bytes()).hexdigest()
            if artifact_constants.get(constant_name, "").lower() != digest:
                fail(f"Pinned RECmd profile SHA-256 mismatch: {filename}")

    prohibited = [
        ROOT / "mcp-server" / "__pycache__",
        ROOT / "artifact-forensic-mcp" / "__pycache__",
    ]
    existing = [str(path) for path in prohibited if path.exists()]
    if existing:
        fail(f"Stale files remain: {existing}")

    compile(MCP_SERVER.read_text(encoding="utf-8"), str(MCP_SERVER), "exec")
    compile(IR_MCP_SERVER.read_text(encoding="utf-8"), str(IR_MCP_SERVER), "exec")
    compile(CORE_MCP_SERVER.read_text(encoding="utf-8"), str(CORE_MCP_SERVER), "exec")
    compile(ARTIFACT_MCP_SERVER.read_text(encoding="utf-8"), str(ARTIFACT_MCP_SERVER), "exec")
    compile(PORTABLE_LAUNCHER.read_text(encoding="utf-8"), str(PORTABLE_LAUNCHER), "exec")
    compile(PORTABLE_SETUP.read_text(encoding="utf-8"), str(PORTABLE_SETUP), "exec")

    print("Static validation passed.")
    if missing_optional_tools:
        print(f"Optional external tools not installed: {sorted(missing_optional_tools)}")
    for server_id, tool_names in tool_names_by_server.items():
        print(f"MCP tools ({server_id}): {sorted(tool_names)}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as exc:
        print(f"Validation failed: {exc}", file=sys.stderr)
        raise SystemExit(1)

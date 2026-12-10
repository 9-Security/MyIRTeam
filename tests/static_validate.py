from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
MACHINE_WORKFLOWS_DIR = ROOT / "workflows"
MCP_SERVER = ROOT / "mcp-server" / "autoruns_mcp.py"
IR_MCP_SERVER = ROOT / "ir-collect-mcp" / "server.py"
CORE_MCP_SERVER = ROOT / "core-mcp" / "server.py"
ARTIFACT_MCP_SERVER = ROOT / "artifact-forensic-mcp" / "server.py"
LEDGER_PACKAGE_DIR = ROOT / "packages" / "mcp-evidence-ledger"
LEDGER_CORE_DIR = LEDGER_PACKAGE_DIR / "src" / "mcp_evidence_ledger"
AGENT_MANIFEST = ROOT / "agent-manifest.json"
REPORT_TEMPLATE = ROOT / "templates" / "report-template.md"
GENERIC_MCP_CONFIG = ROOT / "mcp-config.example.json"
EXTERNAL_TOOL_MANIFEST = ROOT / "External Tools" / "external_tools_manifest.json"
PORTABLE_LAUNCHER = ROOT / "portable_mcp.py"
PORTABLE_SETUP = ROOT / "portable_setup.py"
BOOTSTRAP_TOOLS = ROOT / "bootstrap_tools.py"
BOOTSTRAP_LIB = ROOT / "bootstrap_lib.py"
BOOTSTRAP_SIGNATURE = ROOT / "bootstrap_signature.py"
BOOTSTRAP_SYSINTERNALS = ROOT / "bootstrap_sysinternals.py"
BOOTSTRAP = ROOT / "BOOTSTRAP.md"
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


def tools_calling_tools(server_path: Path) -> list[str]:
    """Module-level functions that call an MCP tool of the same server directly.

    A tool must reach shared logic through a plain helper: calling another
    @audited tool returns an Evidence Envelope (or an MCP CallToolResult), not
    raw data, and adds an unrelated ledger record.
    """
    tools = mcp_tool_names(server_path)
    tree = ast.parse(server_path.read_text(encoding="utf-8"))
    offenders: list[str] = []
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        called = {
            inner.func.id
            for inner in ast.walk(node)
            if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name)
        }
        for name in sorted(called & tools):
            offenders.append(f"{server_path.parent.name}/{node.name} -> {name}")
    return offenders


def standalone_import_violations(package_dir: Path) -> list[str]:
    """Imports that would stop a package from being moved out of the repository.

    Allowed: the Python standard library and relative imports within the
    package. Anything else (MyIRTeam modules, the MCP SDK, third-party
    packages) is reported as "<file>:<line>: <module>". Dynamic imports
    (``importlib.import_module`` / ``__import__``) are checked too: a constant
    absolute name must be stdlib, and a non-constant name is always reported.
    """
    stdlib = set(sys.stdlib_module_names) | {"__future__"}
    violations: list[str] = []
    for source_path in sorted(package_dir.rglob("*.py")):
        tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
        # Names bound to importlib.import_module, including aliases.
        loaders = {"__import__", "import_module"} | {
            alias.asname
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module == "importlib"
            for alias in node.names
            if alias.name == "import_module" and alias.asname
        }
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                modules = [node.module or ""]
            elif isinstance(node, ast.Call) and (
                (isinstance(node.func, ast.Name) and node.func.id in loaders)
                or (isinstance(node.func, ast.Attribute) and node.func.attr == "import_module")
            ):
                target = node.args[0] if node.args else None
                if not (isinstance(target, ast.Constant) and isinstance(target.value, str)):
                    violations.append(f"{source_path.name}:{node.lineno}: <dynamic import>")
                    continue
                if target.value.startswith("."):
                    continue
                modules = [target.value]
            else:
                continue
            for module in modules:
                if module.split(".")[0] not in stdlib:
                    violations.append(f"{source_path.name}:{node.lineno}: {module}")
    return violations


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
            for argument, default in zip(node.args.kwonlyargs, node.args.kw_defaults, strict=True)
            if default is not None
        }
        default_node = positional_defaults.get(parameter_name) or keyword_defaults.get(parameter_name)
        defaults[node.name] = ast.unparse(default_node) if default_node is not None else None
    return defaults


READ_ONLY_ANNOTATION_PROFILE_BY_SERVER = {
    "myirteam-core": "CORE_CONTRACT_ANNOTATIONS",
    "local-forensic": "LIVE_READ_ONLY_ANNOTATIONS",
    "ir-collect": "OFFLINE_READ_ONLY_ANNOTATIONS",
    "artifact-forensic": "OFFLINE_READ_ONLY_ANNOTATIONS",
}
GATED_ANNOTATION_PROFILE = "GATED_HOST_CHANGING_ANNOTATIONS"


def _tool_decorators(server_path: Path) -> dict[str, list[ast.expr]]:
    tree = ast.parse(server_path.read_text(encoding="utf-8"))
    decorators: dict[str, list[ast.expr]] = {}
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if any(
            isinstance(decorator, ast.Call)
            and isinstance(decorator.func, ast.Attribute)
            and isinstance(decorator.func.value, ast.Name)
            and decorator.func.value.id == "mcp"
            and decorator.func.attr == "tool"
            for decorator in node.decorator_list
        ):
            decorators[node.name] = list(node.decorator_list)
    return decorators


def mcp_tool_annotation_profiles(server_path: Path) -> dict[str, str | None]:
    """Return the annotations=<NAME> profile used by each @mcp.tool(...)."""
    profiles: dict[str, str | None] = {}
    for tool_name, decorators in _tool_decorators(server_path).items():
        profile = None
        for decorator in decorators:
            if not (
                isinstance(decorator, ast.Call)
                and isinstance(decorator.func, ast.Attribute)
                and decorator.func.attr == "tool"
            ):
                continue
            for keyword in decorator.keywords:
                if keyword.arg == "annotations" and isinstance(keyword.value, ast.Name):
                    profile = keyword.value.id
        profiles[tool_name] = profile
    return profiles


def mcp_audited_tools(server_path: Path) -> set[str]:
    """Return tools decorated with @audited(LEDGER) directly below @mcp.tool(...)."""
    audited: set[str] = set()
    for tool_name, decorators in _tool_decorators(server_path).items():
        names = [
            decorator.func.id
            for decorator in decorators
            if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Name)
        ]
        if "audited" not in names:
            continue
        tool_index = next(
            index
            for index, decorator in enumerate(decorators)
            if isinstance(decorator, ast.Call)
            and isinstance(decorator.func, ast.Attribute)
            and decorator.func.attr == "tool"
        )
        audited_index = next(
            index
            for index, decorator in enumerate(decorators)
            if isinstance(decorator, ast.Call)
            and isinstance(decorator.func, ast.Name)
            and decorator.func.id == "audited"
        )
        # Decorators apply bottom-up: the MCP server must register the audited wrapper.
        if audited_index > tool_index:
            audited.add(tool_name)
    return audited



def validate_ca_signature_entry(
    entry: dict, download: dict, trust: dict, tool_id: str, exe_name: str
) -> None:
    """A Sysinternals download: Microsoft CA-chain trust, 64-bit exe and license text only."""
    thumbprint_re = re.compile(r"^[0-9A-F]{40}$")
    url = str(download.get("url", ""))
    if not re.fullmatch(r"https://download\.sysinternals\.com/files/[A-Za-z0-9]+\.zip", url):
        fail(f"{tool_id} download.url must be a download.sysinternals.com /files/<Tool>.zip URL.")
    if not str(entry.get("stable_relative_path", "")).startswith("Sysinternals Suite/"):
        fail(f"{tool_id} stable_relative_path must be in Sysinternals Suite.")
    if not exe_name.casefold().endswith("64.exe"):
        fail(f"{tool_id} must install the 64-bit executable (the 32-bit one starts an embedded image).")
    max_archive_size = download.get("max_archive_size")
    if isinstance(max_archive_size, bool) or not isinstance(max_archive_size, int) or max_archive_size <= 0:
        fail(f"{tool_id} download.max_archive_size must be a positive integer.")
    members = download.get("members")
    if not isinstance(members, dict) or list(members.values()).count(exe_name) != 1:
        fail(f"{tool_id} download.members must map exactly one archive member to {exe_name!r}.")
    for dest in members.values():
        if dest != exe_name and not str(dest).casefold().endswith(".txt"):
            fail(f"{tool_id} may install only its executable and .txt files.")
    if trust.get("signer_subject") != (
        "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
    ):
        fail(f"{tool_id} ca_signature_trust.signer_subject must be Microsoft Corporation.")
    for key in ("original_filename", "product_name"):
        if not str(trust.get(key, "")).strip():
            fail(f"{tool_id} ca_signature_trust.{key} must name the expected program.")
    for key, required in (
        ("intermediate_thumbprints", True),
        ("root_thumbprints", True),
        ("revoked_thumbprints", False),
    ):
        values = trust.get(key, [] if not required else None)
        if not isinstance(values, list) or (required and not values):
            fail(f"{tool_id} ca_signature_trust.{key} must be a {'non-empty ' if required else ''}list.")
        for item in values:
            if not isinstance(item, str) or not thumbprint_re.fullmatch(item):
                fail(f"{tool_id} ca_signature_trust.{key} must be 40-char uppercase hex.")
    if trust.get("require_timestamp") is not True:
        fail(f"{tool_id} ca_signature_trust.require_timestamp must be true.")


def dict_string_constant(path: Path, name: str) -> dict[str, str]:
    """Return a module-level dict of string literals, such as BUNDLED_EZTOOLS_VERSIONS."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == name for target in node.targets
        ):
            value = ast.literal_eval(node.value)
            if isinstance(value, dict):
                return {str(key): str(item) for key, item in value.items()}
    fail(f"{path.name} must define {name} as a dict of string literals.")
    return {}

def string_constants(source_path: Path) -> dict[str, str]:
    """Module-level ``NAME = "text"`` and ``NAME: str = "text"`` constants."""
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    constants: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            target, value = node.target, node.value
        else:
            continue
        if isinstance(target, ast.Name) and isinstance(value, ast.Constant):
            if isinstance(value.value, str):
                constants[target.id] = value.value
    return constants


def check_legacy_retirement(policy: dict, evidence_constants: dict[str, str]) -> None:
    """The manifest retirement phase must match the switch, error code, and code default."""
    retirement = policy.get("legacy_response_retirement", {})
    if (
        not isinstance(retirement, dict)
        or retirement.get("switch_env") != "MYIRTEAM_LEGACY_RESPONSE_FORMAT"
        or retirement.get("disabled_error_code") != "LEGACY_RESPONSE_FORMAT_DISABLED"
        or retirement.get("status") not in {"deprecated", "default_off", "removed"}
    ):
        fail("policy.legacy_response_retirement must declare the switch, error code, and status.")
    if (
        evidence_constants.get("ENV_LEGACY_RESPONSE_FORMAT") != retirement.get("switch_env")
        or evidence_constants.get("LEGACY_DISABLED_CODE") != retirement.get("disabled_error_code")
    ):
        fail("Legacy retirement policy does not match myirteam_common/evidence.py.")
    # The code default must match the declared phase: on while deprecated, off afterwards.
    expected_default = "on" if retirement.get("status") == "deprecated" else "off"
    if evidence_constants.get("LEGACY_RESPONSE_FORMAT_DEFAULT") != expected_default:
        fail(
            "LEGACY_RESPONSE_FORMAT_DEFAULT in myirteam_common/evidence.py must be "
            f"{expected_default!r} for retirement status {retirement.get('status')!r}."
        )
    if (retirement.get("status") == "removed") != (policy.get("legacy_response_available") is False):
        fail("legacy_response_available must be false exactly when legacy is removed.")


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
        "/usb-collect/9SEC_EvidW.exe",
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
        "never edit source code",
        "temporary",
        "current chat",
    ):
        if marker not in bootstrap_text:
            fail(f"BOOTSTRAP.md is missing invariant: {marker}")

    if not (ROOT / "AI_AGENT_GUIDE.md").is_file():
        fail("Missing agent-neutral AI_AGENT_GUIDE.md.")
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
        ("tool_annotations_required", True),
        ("evidence_ledger", "server_append_only_hash_chain"),
        ("gated_tool_operator_approval", "mcp_elicitation"),
        ("evidence_structured_content", True),
        ("workflow_prompts", "generated_from_manifest_workflows"),
    ):
        if policy.get(policy_name) != expected:
            fail(f"Unexpected policy value for {policy_name}.")

    for server_path in (MCP_SERVER, IR_MCP_SERVER, CORE_MCP_SERVER, ARTIFACT_MCP_SERVER):
        offenders = tools_calling_tools(server_path)
        if offenders:
            fail(f"MCP tools must not call other tools directly: {offenders}")

    check_legacy_retirement(
        policy, string_constants(ROOT / "myirteam_common" / "evidence.py")
    )

    if not LEDGER_CORE_DIR.is_dir():
        fail("Missing the standalone ledger package packages/mcp-evidence-ledger/src/mcp_evidence_ledger.")
    core_violations = standalone_import_violations(LEDGER_CORE_DIR)
    if core_violations:
        fail(
            "mcp_evidence_ledger must import only the standard library "
            f"and its own modules (relative imports): {core_violations}"
        )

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
        if "exclude_keywords" in route:
            fail(
                f"Intent route {route.get('id')} uses retired exclude_keywords; "
                "use ignore_phrases instead."
            )
        if "ignore_phrases" in route:
            ignore_phrases = route.get("ignore_phrases")
            if not isinstance(ignore_phrases, list) or not all(
                isinstance(value, str) and value.strip() and value == value.lower()
                for value in ignore_phrases
            ):
                fail(
                    f"Intent route {route.get('id')} ignore_phrases must be a list of "
                    "non-empty lowercase strings."
                )
            for phrase in ignore_phrases:
                folded_phrase = phrase.casefold()
                for keyword in keywords:
                    if folded_phrase in keyword.casefold():
                        fail(
                            f"Intent route {route.get('id')} ignore_phrases entry {phrase!r} "
                            f"masks its own keyword {keyword!r}."
                        )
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
    deep_route = next(
        (route for route in routes if route.get("id") == "deep-analysis"),
        None,
    )
    if not deep_route:
        fail("intent_routing must declare deep-analysis.")
    if deep_route.get("workflow_id") != "deep-analysis":
        fail("deep-analysis route must target the deep-analysis workflow.")
    if deep_route.get("required_inputs") != ["input_path"]:
        fail("deep-analysis route must require input_path.")
    required_deep_kinds = {"artifact_folder", "triage_zip", "unix_collection", "analysis_report"}
    if not required_deep_kinds.issubset(set(deep_route.get("input_kinds", []))):
        fail(
            "deep-analysis route must declare artifact_folder, triage_zip, "
            "unix_collection, and analysis_report input kinds."
        )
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
        if requirements_by_server[server_id].read_text(encoding="utf-8").strip() != "mcp>=2.3,<3":
            fail(f"{server_id} must pin the MCP Python SDK v2 line (mcp>=2.3,<3).")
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
        annotation_profiles = mcp_tool_annotation_profiles(source_path)
        read_only_profile = READ_ONLY_ANNOTATION_PROFILE_BY_SERVER[server_id]
        wrong_annotations = sorted(
            tool_name
            for tool_name in declared_tools
            if annotation_profiles.get(tool_name)
            != (GATED_ANNOTATION_PROFILE if tool_name in gated else read_only_profile)
        )
        if wrong_annotations:
            fail(
                f"{server_id} tool annotations disagree with the manifest classification "
                f"(read-only={read_only_profile}, gated={GATED_ANNOTATION_PROFILE}): "
                f"{wrong_annotations}"
            )
        declared_formats = set(server_manifest.get("supported_response_formats", []))
        if server_id in evidence_servers:
            unaudited = sorted(declared_tools - mcp_audited_tools(source_path))
            if unaudited:
                fail(
                    f"Evidence server {server_id} tools must record calls in the evidence "
                    f"ledger with @audited(LEDGER) below @mcp.tool(...): {unaudited}"
                )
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

        workflow_servers = set(document.get("servers", []))
        dialog_states = [state for state in states if state.get("id") == "dialog-report"]
        if len(dialog_states) != 1 or "current chat only" not in dialog_states[0].get(
            "description", ""
        ):
            fail(f"Workflow {workflow_id} must define chat-only dialog-report delivery.")
        if "myirteam-core/get_report_template" not in dialog_states[0].get("description", ""):
            fail(f"Workflow {workflow_id} dialog-report must reference the report template.")
        if workflow_id in {"infection-investigation", "event-investigation", "file-investigation"}:
            initial_state = next(state for state in states if state.get("id") == document.get("initial_state"))
            initial_condition = str(initial_state.get("condition", ""))
            for marker in (
                "Linux, macOS, or other non-Windows host",
                "do not execute this workflow",
                "myirteam-core/resolve_investigation_intent",
                'input_kind="unix_collection"',
            ):
                if marker not in initial_condition:
                    fail(
                        f"Live workflow {workflow_id} initial state is missing non-Windows "
                        f"precondition marker: {marker}"
                    )
            for marker in (
                "Linux, macOS, or other non-Windows host",
                "myirteam-core/resolve_investigation_intent",
                'input_kind="unix_collection"',
            ):
                if marker not in prohibited_text:
                    fail(
                        f"Live workflow {workflow_id} prohibited_actions is missing non-Windows "
                        f"invariant marker: {marker}"
                    )
        if workflow_id == "deep-analysis":
            router_state = next((state for state in states if state.get("id") == "input-layout-decision"), None)
            if router_state is None:
                fail("Workflow deep-analysis must define input-layout-decision.")
            router_desc = str(router_state.get("description", ""))
            for marker in (
                "input_layout.kind is uac",
                "parse_coverage",
                "not_parsed_by_engine",
                "never as evidence that activity did not occur",
                "only Windows parsers",
                "UacAuth",
                "UacJournalEvent",
                "Origin",
                "verified",
                "unverified",
                "user_suspicious",
                "remote_ambiguous",
            ):
                if marker not in router_desc:
                    fail(f"Workflow deep-analysis input-layout-decision is missing UAC guidance: {marker}")
        for state in states:
            kind = state.get("kind")
            if kind == "mcp_call" and not state.get("tool"):
                fail(f"Workflow {workflow_id} state {state.get('id')} requires one tool.")
            if kind == "mcp_call_set" and not state.get("tools"):
                fail(f"Workflow {workflow_id} state {state.get('id')} requires a non-empty tool set.")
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

    if not REPORT_TEMPLATE.is_file() or not re.search(
        r"<!-- myirteam-report-template: \d+\.\d+ -->", REPORT_TEMPLATE.read_text(encoding="utf-8")
    ):
        fail("templates/report-template.md must exist and carry a myirteam-report-template version marker.")
    if "myirteam://report-template" not in manifest.get("policy", {}).get("contract_resources", []):
        fail("agent-manifest.json must declare the myirteam://report-template contract resource.")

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
        if (
            len(generic_args) != 4
            or generic_args[:2] != ["-B", "-E"]
            or Path(generic_args[2]).name != "portable_mcp.py"
        ):
            fail(f"Generic config must use the portable launcher with -B -E for {server_id}.")
        if generic_args[3] != server_id:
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
        "autorunsc": ("local-forensic", "AUTORUNSC_EXPECTED_SHA256"),
        "sigcheck": ("local-forensic", "SIGCHECK_EXPECTED_SHA256"),
        "tcpvcon": ("local-forensic", "TCPVCON_EXPECTED_SHA256"),
        "handle": ("local-forensic", "HANDLE_EXPECTED_SHA256"),
    }
    # local-forensic keeps the tested Sysinternals pins in one dict per field.
    sysinternals_tools = ("autorunsc", "sigcheck", "tcpvcon", "handle")
    sysinternals_bundled = dict_string_constant(MCP_SERVER, "BUNDLED_SYSINTERNALS_SHA256")
    sysinternals_versions = dict_string_constant(MCP_SERVER, "BUNDLED_SYSINTERNALS_VERSIONS")
    for tool_id in sysinternals_tools:
        entries = [item for item in external_manifest.get("tools", []) if item.get("id") == tool_id]
        if len(entries) == 1 and entries[0].get("version") != sysinternals_versions.get(tool_id):
            fail(f"{tool_id} manifest version must equal BUNDLED_SYSINTERNALS_VERSIONS[{tool_id!r}].")
    ez_label_by_tool = {
        "evtxecmd": "EvtxECmd",
        "pecmd": "PECmd",
        "amcacheparser": "AmcacheParser",
        "recmd": "RECmd",
        "mftecmd": "MFTECmd",
    }
    tested_ez_versions = dict_string_constant(ARTIFACT_MCP_SERVER, "BUNDLED_EZTOOLS_VERSIONS")
    for tool_id, label in ez_label_by_tool.items():
        entries = [item for item in external_manifest.get("tools", []) if item.get("id") == tool_id]
        if len(entries) == 1 and entries[0].get("version") != tested_ez_versions.get(label):
            fail(f"{tool_id} manifest version must equal BUNDLED_EZTOOLS_VERSIONS[{label!r}].")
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
    source_constant_cache: dict[Path, dict[str, str]] = {}
    setup_constants = string_constants(PORTABLE_SETUP)
    hardcoded_setup_pins = sorted(
        name for name, value in setup_constants.items() if re.fullmatch(r"[0-9a-fA-F]{64}", value)
    )
    if hardcoded_setup_pins:
        fail(
            "portable_setup.py must read SHA-256 pins from external_tools_manifest.json, "
            f"not hard-code them: {hardcoded_setup_pins}"
        )
    external_tools = external_manifest.get("tools", [])
    external_policy = external_manifest.get("policy", {})
    if external_policy.get("repository_includes_binaries") is not False:
        fail("The public source repository must not claim to include external binaries.")
    if external_policy.get("missing_tools_are_supported") is not True:
        fail("Source-only checkouts must support missing optional external tools.")
    if external_policy.get("auto_download") is not False:
        fail("External tool policy.auto_download must remain false.")
    if external_policy.get("bootstrap_script") != "bootstrap_tools.py":
        fail("External tool policy.bootstrap_script must name bootstrap_tools.py.")
    if not str(external_policy.get("trust_modes", "")).strip():
        fail("External tool policy.trust_modes must document download trust models.")
    github_release_re = re.compile(
        r"^https://github\.com/[^/]+/[^/]+/releases/download/[^/]+/.+\Z"
    )
    ez_release_re = re.compile(
        r"^https://download\.ericzimmermanstools\.com/net/[^/]+\.zip\Z"
    )
    thumbprint_re = re.compile(r"^[0-9A-F]{40}$")

    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import bootstrap_lib as bootstrap_plain_names

    def validate_plain_dest_name(dest_name: str, tool_id: str) -> None:
        try:
            bootstrap_plain_names.plain_dest_name(dest_name)
        except ValueError as exc:
            fail(f"{tool_id}: {exc}")

    for entry in external_tools:
        download = entry.get("download")
        tool_id = str(entry.get("id", ""))
        signature_trust = entry.get("signature_trust")
        ca_trust = entry.get("ca_signature_trust")
        has_download = isinstance(download, dict) and bool(download)
        has_signature = isinstance(signature_trust, dict) and bool(signature_trust)
        has_ca_signature = isinstance(ca_trust, dict) and bool(ca_trust)
        has_archive_pins = has_download and "archive_sha256" in download
        if not has_download:
            continue
        if [has_archive_pins, has_signature, has_ca_signature].count(True) != 1:
            fail(f"{tool_id} must declare exactly one download trust mode.")
        if not isinstance(download, dict) or not download:
            fail(f"{tool_id} download must be a non-empty object when present.")
        version = str(entry.get("version", ""))
        stable = str(entry.get("stable_relative_path", ""))
        exe_name = Path(stable).name
        if not version:
            fail(f"{tool_id} download entry requires a pinned version.")
        url = str(download.get("url", ""))
        if not str(download.get("license", "")).strip():
            fail(f"{tool_id} download.license must be non-empty.")
        if has_archive_pins:
            if not github_release_re.match(url):
                fail(f"{tool_id} download.url must be a github.com releases asset URL.")
            tag = url.split("/releases/download/", 1)[1].split("/", 1)[0]
            if version not in tag:
                fail(f"{tool_id} download URL tag must contain version {version!r}.")
            archive_sha256 = str(download.get("archive_sha256", "")).lower()
            if not re.fullmatch(r"[0-9a-f]{64}", archive_sha256):
                fail(f"{tool_id} download.archive_sha256 must be a 64-char hex digest.")
            archive_size = download.get("archive_size")
            if isinstance(archive_size, bool) or not isinstance(archive_size, int) or archive_size <= 0:
                fail(f"{tool_id} download.archive_size must be a positive integer.")
            members = download.get("members")
            if not isinstance(members, dict) or not members:
                fail(f"{tool_id} download.members must be a non-empty object.")
            exe_dest_count = 0
            dest_folded: set[str] = set()
            for dest_name in members.values():
                if not isinstance(dest_name, str):
                    fail(f"{tool_id} download member destinations must be plain file names.")
                validate_plain_dest_name(dest_name, tool_id)
                folded = dest_name.casefold()
                if folded in dest_folded:
                    fail(f"{tool_id} download member destinations must be unique (case-insensitive).")
                dest_folded.add(folded)
                if dest_name.casefold() == exe_name.casefold():
                    exe_dest_count += 1
            if exe_dest_count != 1:
                fail(
                    f"{tool_id} download.members must map exactly one archive member to {exe_name!r}."
                )
        elif has_ca_signature:
            validate_ca_signature_entry(entry, download, ca_trust, tool_id, exe_name)
        else:
            if not ez_release_re.match(url):
                fail(f"{tool_id} download.url must be an EZ Tools /net/<Tool>.zip URL.")
            max_archive_size = download.get("max_archive_size")
            if (
                isinstance(max_archive_size, bool)
                or not isinstance(max_archive_size, int)
                or max_archive_size <= 0
            ):
                fail(f"{tool_id} download.max_archive_size must be a positive integer.")
            archive_root = download.get("archive_root", "")
            if not isinstance(archive_root, str):
                fail(f"{tool_id} download.archive_root must be a string.")
            if archive_root and not archive_root.endswith("/"):
                fail(f"{tool_id} download.archive_root must be empty or end with /.")
            if not isinstance(signature_trust, dict) or not signature_trust:
                fail(f"{tool_id} signature_trust must be present for EZ download entries.")
            if not str(signature_trust.get("signer_subject", "")).strip():
                fail(f"{tool_id} signature_trust.signer_subject must be non-empty.")
            if not str(signature_trust.get("signer_issuer", "")).strip():
                fail(f"{tool_id} signature_trust.signer_issuer must be non-empty.")
            thumbprints = signature_trust.get("signer_thumbprints")
            if not isinstance(thumbprints, list) or not thumbprints:
                fail(f"{tool_id} signature_trust.signer_thumbprints must be a non-empty list.")
            for item in thumbprints:
                if not isinstance(item, str) or not thumbprint_re.fullmatch(item):
                    fail(f"{tool_id} signature_trust.signer_thumbprints must be 40-char uppercase hex.")
            revoked = signature_trust.get("revoked_thumbprints", [])
            if not isinstance(revoked, list):
                fail(f"{tool_id} signature_trust.revoked_thumbprints must be a list.")
            for item in revoked:
                if not isinstance(item, str) or not thumbprint_re.fullmatch(item):
                    fail(f"{tool_id} signature_trust.revoked_thumbprints must be 40-char uppercase hex.")
            tested_tree = signature_trust.get("tested_tree_sha256")
            if not isinstance(tested_tree, str) or not re.fullmatch(r"[0-9a-f]{64}", tested_tree):
                fail(f"{tool_id} signature_trust.tested_tree_sha256 must be 64-char lowercase hex.")
            if not isinstance(signature_trust.get("require_timestamp"), bool):
                fail(f"{tool_id} signature_trust.require_timestamp must be boolean.")
            allowlist = signature_trust.get("unsigned_allowlist", {})
            if not isinstance(allowlist, dict):
                fail(f"{tool_id} signature_trust.unsigned_allowlist must be an object.")
            for name, digest in allowlist.items():
                validate_plain_dest_name(str(name), tool_id)
                if not re.fullmatch(r"[0-9a-f]{64}", str(digest)):
                    fail(f"{tool_id} unsigned_allowlist hashes must be 64-char lowercase hex.")
    hardcoded_bootstrap_pins: list[str] = []
    for bootstrap_path in (BOOTSTRAP_TOOLS, BOOTSTRAP_LIB, BOOTSTRAP_SIGNATURE, BOOTSTRAP_SYSINTERNALS):
        bootstrap_constants = string_constants(bootstrap_path)
        hardcoded_bootstrap_pins.extend(
            name
            for name, value in bootstrap_constants.items()
            if re.fullmatch(r"[0-9a-fA-F]{64}", value)
        )
    if hardcoded_bootstrap_pins:
        fail(
            "bootstrap installer modules must read SHA-256 pins from external_tools_manifest.json, "
            f"not hard-code them: {sorted(hardcoded_bootstrap_pins)}"
        )
    missing_optional_tools: list[str] = []
    for tool_id, (server_id, env_name) in pin_config_by_tool.items():
        entries = [item for item in external_tools if item.get("id") == tool_id]
        if len(entries) != 1:
            fail(f"External tool manifest must contain exactly one {tool_id} entry.")
        entry = entries[0]
        tool_path = (ROOT / entry.get("stable_relative_path", "")).resolve()
        tool_root = "Sysinternals Suite" if tool_id in sysinternals_tools else "External Tools"
        if not tool_path.is_relative_to((ROOT / tool_root).resolve()):
            fail(f"Pinned {tool_id} executable resolves outside {tool_root}.")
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
        if tool_id in sysinternals_tools:
            built_in = sysinternals_bundled.get(tool_id, "")
        else:
            source_path, source_constant_name = source_pin_by_tool[tool_id]
            source_constants = source_constant_cache.setdefault(
                source_path, string_constants(source_path)
            )
            built_in = source_constants.get(source_constant_name, "")
        if built_in.lower() != expected_sha256:
            fail(f"{tool_id} built-in server pin does not match the external tool manifest.")
        declared_pin = entry.get("mcp_env_pin")
        if declared_pin != {"server": server_id, "env": env_name}:
            fail(f"{tool_id} mcp_env_pin must be {{'server': {server_id!r}, 'env': {env_name!r}}}.")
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
    implementation_packages = (
        (ARTIFACT_MCP_SERVER, "artifact_forensic", True),
        (IR_MCP_SERVER, "ir_collect", True),
        (MCP_SERVER, "local_forensic", False),
    )
    for server_source, package_name, has_config in implementation_packages:
        package_dir = server_source.parent / package_name
        package_modules = sorted(package_dir.glob("*.py"))
        if not (package_dir / "__init__.py").is_file() or len(package_modules) < 2:
            fail(f"Implementation package {package_name}/ is missing next to {server_source.name}.")
        for module_path in package_modules:
            compile(module_path.read_text(encoding="utf-8"), str(module_path), "exec")
        imported_modules = {
            node.module.split(".", 1)[1]
            for node in ast.walk(ast.parse(server_source.read_text(encoding="utf-8")))
            if isinstance(node, ast.ImportFrom)
            and node.module
            and node.module.startswith(package_name + ".")
        }
        shipped_modules = {path.stem for path in package_modules} - {"__init__"}
        if not imported_modules <= shipped_modules:
            fail(
                f"{server_source.name} imports missing {package_name} modules: "
                f"{sorted(imported_modules - shipped_modules)}"
            )
        if has_config:
            config_source = (package_dir / "config.py").read_text(encoding="utf-8")
            if "PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent" not in config_source:
                fail(f"{package_name}/config.py must derive PROJECT_ROOT from its own location.")
    compile(PORTABLE_LAUNCHER.read_text(encoding="utf-8"), str(PORTABLE_LAUNCHER), "exec")
    compile(PORTABLE_SETUP.read_text(encoding="utf-8"), str(PORTABLE_SETUP), "exec")
    compile(BOOTSTRAP_TOOLS.read_text(encoding="utf-8"), str(BOOTSTRAP_TOOLS), "exec")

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
        raise SystemExit(1) from None

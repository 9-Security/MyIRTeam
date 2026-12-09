"""Generate an MCP client configuration for this project's current location."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Sequence


PROJECT_ROOT = Path(__file__).resolve().parent
SERVER_IDS = (
    "myirteam-core",
    "local-forensic",
    "ir-collect",
    "artifact-forensic",
)
CLIENT_OUTPUTS = {
    "generic": "mcp-config.generated.json",
    "claude": "mcp-config.claude.generated.json",
    "cursor": "mcp-config.cursor.generated.json",
    "agy": "mcp-config.agy.generated.json",
    "codex": "mcp-config.codex.generated.toml",
}
EXTERNAL_TOOL_MANIFEST = Path("External Tools") / "external_tools_manifest.json"
LOCAL_PINS_MANIFEST = Path("External Tools") / "local_pins.json"
READ_CHUNK = 256 * 1024
# Committed reference configs: relative launcher path, generated from the same data.
REFERENCE_OUTPUTS = {
    "generic": Path("mcp-config.example.json"),
    "agy": Path(".agents") / "mcp_config.json",
}
REFERENCE_EVIDENCE_ROOT = "evidence"
REFERENCE_RULE_ROOT = "yara-rules"
SHA256_HEX_LENGTH = 64


def resolve_portable_path(root: Path, value: str | Path) -> Path:
    """Resolve a user path from the project root while preserving absolutes."""
    expanded = Path(os.path.expandvars(os.path.expanduser(str(value))))
    if not expanded.is_absolute():
        expanded = root / expanded
    return expanded.resolve()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(READ_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_local_pins(root: Path) -> dict[str, dict[str, object]] | None:
    path = root / LOCAL_PINS_MANIFEST
    if not path.is_file():
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(doc, dict) or doc.get("schema_version") != "1.0":
        return None
    tools = doc.get("tools")
    if not isinstance(tools, dict):
        return None
    return {str(key): value for key, value in tools.items() if isinstance(value, dict)}


def load_tool_pins(root: Path, *, prefer_local_pins: bool = True) -> dict[str, dict[str, str]]:
    """Read SHA-256 pins per MCP server from the external tool manifest.

    The manifest is the single source of truth: each pinned tool declares
    ``mcp_env_pin: {"server": ..., "env": ...}`` next to its ``sha256``.
    Signature-trust tools (EZ Tools, Sysinternals) may override the env pin from
    ``local_pins.json`` when the installed executable matches the recorded pin.
    """
    manifest_path = root / EXTERNAL_TOOL_MANIFEST
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"Cannot read external tool manifest {manifest_path}: {exc}") from exc
    tools = manifest.get("tools") if isinstance(manifest, dict) else None
    if not isinstance(tools, list):
        raise ValueError(f"External tool manifest has no tools list: {manifest_path}")
    local_pins = _read_local_pins(root) if prefer_local_pins else None
    pins: dict[str, dict[str, str]] = {server_id: {} for server_id in SERVER_IDS}
    for tool in tools:
        if not isinstance(tool, dict) or "mcp_env_pin" not in tool:
            continue
        pin = tool["mcp_env_pin"]
        tool_id = str(tool.get("id", "?"))
        if not isinstance(pin, dict):
            raise ValueError(f"Invalid mcp_env_pin for {tool_id}")
        server_id = str(pin.get("server", ""))
        env_name = str(pin.get("env", ""))
        digest = str(tool.get("sha256", "")).lower()
        manifest_digest = digest
        tree_digest = ""
        signature_trusted = bool(tool.get("signature_trust") or tool.get("ca_signature_trust"))
        if signature_trusted and prefer_local_pins and local_pins is not None:
            stable = str(tool.get("stable_relative_path", ""))
            tool_path = root / stable
            if stable and tool_path.is_file():
                installed = _sha256_file(tool_path)
                entry = local_pins.get(tool_id)
                recorded = str(entry.get("sha256", "")).lower() if entry else ""
                if (
                    entry
                    and len(recorded) == SHA256_HEX_LENGTH
                    and all(c in "0123456789abcdef" for c in recorded)
                    and recorded == installed
                ):
                    digest = recorded
                    recorded_tree = str(entry.get("tree_sha256", "")).lower()
                    if _is_sha256(recorded_tree):
                        # The folder this install recorded; it can differ from the
                        # tested folder even when the executable is the tested one.
                        tree_digest = recorded_tree
                    tested = bool(entry.get("tested")) or digest == manifest_digest
                    label = "tested build" if tested else "signed local pin"
                    print(
                        f"Using local_pins.json SHA-256 for {tool_id} ({label}) in generated MCP config.",
                        file=sys.stderr,
                    )
        if server_id not in pins or not env_name.endswith("_EXPECTED_SHA256"):
            raise ValueError(f"Invalid mcp_env_pin target for {tool_id}: {pin}")
        if len(digest) != SHA256_HEX_LENGTH or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"Pinned tool {tool_id} has no valid SHA-256.")
        if env_name in pins[server_id]:
            raise ValueError(f"Duplicate pin {env_name} for server {server_id}")
        pins[server_id][env_name] = digest
        if tree_digest:
            pins[server_id][env_name.removesuffix("_EXPECTED_SHA256") + "_EXPECTED_TREE_SHA256"] = tree_digest
    return pins


def _is_sha256(value: str) -> bool:
    return len(value) == SHA256_HEX_LENGTH and all(c in "0123456789abcdef" for c in value)


# Interpreter flags for the launcher: -E ignores PYTHONPATH and other PYTHON*
# variables, so they cannot add code to the launcher (portable_mcp.py then
# starts the server with -E as well).
LAUNCHER_FLAGS = ["-B", "-E"]


def _server_definitions(
    command: str,
    launcher: str,
    common_env: dict[str, str],
    evidence_value: str,
    rules_value: str,
    pins: dict[str, dict[str, str]],
) -> dict[str, object]:
    servers: dict[str, object] = {}
    for server_id in SERVER_IDS:
        env = dict(common_env)
        env.update(pins.get(server_id, {}))
        if server_id == "ir-collect":
            env["IRCOLLECT_EVIDENCE_ROOTS"] = evidence_value
        elif server_id == "artifact-forensic":
            env["ARTIFACT_EVIDENCE_ROOTS"] = evidence_value
            env["YARA_RULE_ROOTS"] = rules_value
        servers[server_id] = {"command": command, "args": [*LAUNCHER_FLAGS, launcher, server_id], "env": env}
    return {"mcpServers": servers}


def build_mcp_config(
    root: Path,
    evidence_roots: Sequence[str | Path],
    rule_roots: Sequence[str | Path],
    python_command: str | None = None,
) -> dict[str, object]:
    """Build a client-neutral MCP stdio configuration with absolute anchors."""
    resolved_root = root.resolve()
    launcher = (resolved_root / "portable_mcp.py").resolve()
    if not launcher.is_file():
        raise FileNotFoundError(f"Portable launcher not found: {launcher}")

    evidence = [str(resolve_portable_path(resolved_root, item)) for item in evidence_roots]
    rules = [str(resolve_portable_path(resolved_root, item)) for item in rule_roots]
    if not evidence:
        raise ValueError("At least one evidence root is required.")
    if not rules:
        raise ValueError("At least one YARA rule root is required.")

    common_env = {
        "PYTHONUTF8": "1",
        "PYTHONUNBUFFERED": "1",
        "MYIRTEAM_ROOT": str(resolved_root),
    }
    return _server_definitions(
        python_command or sys.executable,
        str(launcher),
        common_env,
        os.pathsep.join(evidence),
        os.pathsep.join(rules),
        load_tool_pins(resolved_root, prefer_local_pins=True),
    )


def build_reference_config(root: Path) -> dict[str, object]:
    """Build the committed, location-independent example config.

    It uses a relative launcher and relative roots, so it works only when the
    client starts servers from the project root; portable_setup.py output is
    the recommended per-machine config.
    """
    common_env = {"PYTHONUTF8": "1", "PYTHONUNBUFFERED": "1"}
    return _server_definitions(
        "python",
        "portable_mcp.py",
        common_env,
        REFERENCE_EVIDENCE_ROOT,
        REFERENCE_RULE_ROOT,
        load_tool_pins(root.resolve(), prefer_local_pins=False),
    )


def reference_targets(root: Path) -> dict[str, Path]:
    """Committed reference configs present in this checkout (adapters are optional)."""
    targets: dict[str, Path] = {}
    for name, relative in REFERENCE_OUTPUTS.items():
        path = root / relative
        if name == "generic" or path.parent.is_dir():
            targets[name] = path
    return targets


def check_reference_configs(root: Path) -> list[str]:
    """Return drift messages between committed reference configs and the manifest."""
    expected = render_client_config("generic", build_reference_config(root))
    problems: list[str] = []
    for name, path in reference_targets(root).items():
        try:
            actual = path.read_text(encoding="utf-8")
        except OSError as exc:
            problems.append(f"{name}: cannot read {path}: {exc}")
            continue
        if actual.replace("\r\n", "\n") != expected:
            problems.append(
                f"{name}: {path} is out of date; run python portable_setup.py --write-reference"
            )
    return problems


def render_codex_toml(config: dict[str, object]) -> str:
    """Render the shared server definitions in Codex's config.toml shape."""

    def toml_string(value: object) -> str:
        return json.dumps(str(value), ensure_ascii=False)

    servers = config.get("mcpServers")
    if not isinstance(servers, dict):
        raise ValueError("MCP config has no mcpServers object.")

    lines = [
        "# Generated by MyIRTeam portable_setup.py.",
        "# Merge these tables into the Codex config.toml used by this machine.",
        "",
    ]
    for server_id, raw_server in servers.items():
        if not isinstance(raw_server, dict):
            raise ValueError(f"Invalid MCP server definition: {server_id}")
        command = raw_server.get("command")
        args = raw_server.get("args")
        env = raw_server.get("env")
        if not isinstance(command, str) or not isinstance(args, list) or not isinstance(env, dict):
            raise ValueError(f"Incomplete MCP server definition: {server_id}")

        table = f'mcp_servers.{toml_string(server_id)}'
        lines.append(f"[{table}]")
        lines.append(f"command = {toml_string(command)}")
        lines.append("args = [" + ", ".join(toml_string(value) for value in args) + "]")
        lines.append("")
        lines.append(f"[{table}.env]")
        for key, value in env.items():
            lines.append(f"{key} = {toml_string(value)}")
        lines.append("")
    return "\n".join(lines)


def render_client_config(client: str, config: dict[str, object]) -> str:
    """Render one supported client config without changing MCP semantics."""
    if client == "codex":
        return render_codex_toml(config)
    if client in {"generic", "claude", "cursor", "agy"}:
        return json.dumps(config, ensure_ascii=False, indent=2) + "\n"
    raise ValueError(f"Unsupported client: {client}")


def write_text_atomic(path: Path, rendered: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_name = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            prefix=f".{path.name}.",
            suffix=".tmp",
            dir=path.parent,
            delete=False,
        ) as handle:
            temporary_name = handle.name
            handle.write(rendered)
        os.replace(temporary_name, path)
    finally:
        if temporary_name:
            temporary = Path(temporary_name)
            if temporary.exists():
                temporary.unlink()


def write_json_atomic(path: Path, document: dict[str, object]) -> None:
    rendered = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    write_text_atomic(path, rendered)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate a portable MCP config for MyIRTeam's current path."
    )
    parser.add_argument(
        "--evidence-root",
        action="append",
        dest="evidence_roots",
        help="Allowed evidence folder; repeat for more. Relative paths use project root.",
    )
    parser.add_argument(
        "--yara-rule-root",
        action="append",
        dest="rule_roots",
        help="Allowed YARA rules folder; repeat for more. Relative paths use project root.",
    )
    parser.add_argument(
        "--python-command",
        default=None,
        help="Python executable for MCP servers. Default: this interpreter's absolute path.",
    )
    parser.add_argument(
        "--client",
        choices=(*CLIENT_OUTPUTS, "all"),
        default="all",
        help="Client config format to generate. Default: all supported formats.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Custom output path; valid only when --client selects one client.",
    )
    reference = parser.add_mutually_exclusive_group()
    reference.add_argument(
        "--write-reference",
        action="store_true",
        help="Regenerate the committed reference configs from the external tool manifest.",
    )
    reference.add_argument(
        "--check-reference",
        action="store_true",
        help="Exit 1 if the committed reference configs drift from the external tool manifest.",
    )
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="Print generated config data without writing files or creating folders.",
    )
    args = parser.parse_args(argv)
    if (args.write_reference or args.check_reference) and (
        args.stdout
        or args.output
        or args.client != "all"
        or args.evidence_roots
        or args.rule_roots
        or args.python_command
    ):
        parser.error(
            "--write-reference/--check-reference cannot be combined with --stdout, --output, "
            "--client, --evidence-root, --yara-rule-root, or --python-command."
        )
    return args


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        return run(args)
    except (OSError, ValueError) as exc:
        print(f"portable_setup: {exc}", file=sys.stderr)
        print(
            f"Keep '{EXTERNAL_TOOL_MANIFEST.as_posix()}' with every copy of the project; "
            "it holds the tool SHA-256 pins used in the generated MCP config.",
            file=sys.stderr,
        )
        return 2


def run(args: argparse.Namespace) -> int:
    if args.check_reference:
        problems = check_reference_configs(PROJECT_ROOT)
        for problem in problems:
            print(problem, file=sys.stderr)
        if not problems:
            print("Reference MCP configs match the external tool manifest.")
        return 1 if problems else 0
    if args.write_reference:
        rendered = render_client_config("generic", build_reference_config(PROJECT_ROOT))
        for name, path in reference_targets(PROJECT_ROOT).items():
            write_text_atomic(path, rendered)
            print(f"Wrote {name} reference config: {path}")
        return 0
    evidence_values = args.evidence_roots or ["evidence"]
    rule_values = args.rule_roots or ["yara-rules"]
    config = build_mcp_config(
        PROJECT_ROOT,
        evidence_values,
        rule_values,
        python_command=args.python_command,
    )

    selected_clients = (
        tuple(CLIENT_OUTPUTS) if args.client == "all" else (args.client,)
    )
    if args.output and len(selected_clients) != 1:
        raise SystemExit("--output requires one explicit --client value, not --client all.")

    if args.stdout:
        if len(selected_clients) == 1:
            print(render_client_config(selected_clients[0], config), end="")
        else:
            preview = {
                client: render_client_config(client, config)
                for client in selected_clients
            }
            print(json.dumps(preview, ensure_ascii=False, indent=2))
        return 0

    evidence_paths = [resolve_portable_path(PROJECT_ROOT, item) for item in evidence_values]
    rule_paths = [resolve_portable_path(PROJECT_ROOT, item) for item in rule_values]
    for directory in [*evidence_paths, *rule_paths]:
        directory.mkdir(parents=True, exist_ok=True)

    print(f"Project root: {PROJECT_ROOT}")
    for client in selected_clients:
        output_value = args.output or CLIENT_OUTPUTS[client]
        output_path = resolve_portable_path(PROJECT_ROOT, output_value)
        write_text_atomic(output_path, render_client_config(client, config))
        print(f"Generated {client} MCP config: {output_path}")
    print(f"Bootstrap instructions: {PROJECT_ROOT / 'BOOTSTRAP.md'}")
    print(
        "Load BOOTSTRAP.md as project instructions if the AI runtime does not "
        "automatically read AGENTS.md, CLAUDE.md, or .agents/."
    )
    print("Regenerate this file after moving the project or changing the USB drive letter.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

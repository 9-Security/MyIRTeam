"""Validate optional runtime adapters without making them core dependencies."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parent.parent
AGENTS_DIR = ROOT / ".agents"
SKILLS_DIR = AGENTS_DIR / "skills"
WORKFLOWS_DIR = AGENTS_DIR / "workflows"
MANIFEST_PATH = ROOT / "agent-manifest.json"
GENERIC_CONFIG_PATH = ROOT / "mcp-config.example.json"


def fail(message: str) -> None:
    raise AssertionError(message)


def frontmatter_name(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        fail(f"Missing front matter: {path}")
    end = text.find("\n---\n", 4)
    if end < 0:
        fail(f"Unclosed front matter: {path}")
    values: dict[str, str] = {}
    for line in text[4:end].splitlines():
        if not line.strip():
            continue
        if ":" not in line:
            fail(f"Invalid front matter line in {path}: {line}")
        key, value = line.split(":", 1)
        values[key.strip()] = value.strip()
    return values.get("name", "")


def main() -> int:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    adapters = manifest.get("adapters", {})
    expected_adapters = {"generic", "agy", "agents_md", "codex", "claude"}
    if set(adapters) != expected_adapters:
        fail(f"Runtime adapter declaration mismatch: {sorted(adapters)}")

    for adapter_name, relative in adapters.items():
        adapter_path = (ROOT / str(relative)).resolve()
        if not adapter_path.is_relative_to(ROOT) or not adapter_path.exists():
            fail(f"Missing or unsafe runtime adapter {adapter_name}: {relative}")

    runtime_contracts = {
        "AGENTS.md": ROOT / "AGENTS.md",
        "CLAUDE.md": ROOT / "CLAUDE.md",
        ".agents/agents.md": AGENTS_DIR / "agents.md",
    }
    common_markers = (
        "myirteam-core/resolve_investigation_intent",
        "infection-investigation",
        "local-forensic",
    )
    safety_marker_groups = (
        ("scratch", "臨時", "ad-hoc"),
        ("修復", "repair"),
        ("報告檔", "report file"),
    )
    for label, path in runtime_contracts.items():
        text = path.read_text(encoding="utf-8")
        for marker in common_markers:
            if marker not in text:
                fail(f"{label} is missing shared route marker: {marker}")
        for alternatives in safety_marker_groups:
            if not any(marker in text for marker in alternatives):
                fail(f"{label} is missing shared safety invariant: {alternatives}")
    if "collect_triage_package" not in runtime_contracts["CLAUDE.md"].read_text(
        encoding="utf-8"
    ):
        fail("CLAUDE.md must prohibit default live collection.")
    for label in ("AGENTS.md", "CLAUDE.md"):
        text = runtime_contracts[label].read_text(encoding="utf-8")
        for marker in ("SHA-256 pin", "sidecar"):
            if marker not in text:
                fail(f"{label} is missing fail-closed integrity marker: {marker}")

    skill_files = sorted(SKILLS_DIR.glob("*.md"))
    workflow_files = sorted(WORKFLOWS_DIR.glob("*.md"))
    if not skill_files or not workflow_files:
        fail("The declared AGY adapter must contain skills and workflows.")
    skill_names = {frontmatter_name(path) for path in skill_files}
    if "" in skill_names:
        fail("Every AGY skill must define a name.")
    workflow_text = "\n".join(path.read_text(encoding="utf-8") for path in workflow_files)
    for path in workflow_files:
        frontmatter_name(path)
    invoked_skills = set(re.findall(r"執行 `([a-z0-9-]+)`", workflow_text))
    missing_skills = invoked_skills - skill_names
    if missing_skills:
        fail(f"AGY workflows reference missing skills: {sorted(missing_skills)}")

    deep_workflow_text = (WORKFLOWS_DIR / "deep-analysis.md").read_text(encoding="utf-8")
    deep_skill_text = (SKILLS_DIR / "deep-artifact-analysis.md").read_text(encoding="utf-8")
    for marker in (
        "/deep-analysis <folder-or-zip-or-report>",
        "MISMATCH",
        "立即停止",
        "資料夾、triage ZIP 或既有 IR_Collect JSON report",
        "inventory_evidence_path",
        "get_artifact_forensic_info",
        "不要求或執行 IR_Collect.exe",
    ):
        if marker not in deep_workflow_text:
            fail(f"AGY deep-analysis workflow is missing invariant: {marker}")
    for marker in (
        "資料夾、triage ZIP 或既有 IR_Collect JSON report",
        "可信 SHA-256 pin",
        "MISMATCH",
        "立即停止",
        "inventory_evidence_path",
        "get_artifact_forensic_info",
        "不要求或執行 IR_Collect.exe",
    ):
        if marker not in deep_skill_text:
            fail(f"AGY deep-artifact-analysis skill is missing invariant: {marker}")

    agents_text = (AGENTS_DIR / "agents.md").read_text(encoding="utf-8")
    listed_skills = set(
        re.findall(r"^- `([a-z0-9-]+)`$", agents_text, flags=re.MULTILINE)
    )
    missing_agent_skills = listed_skills - skill_names
    if missing_agent_skills:
        fail(f".agents/agents.md references missing skills: {sorted(missing_agent_skills)}")

    agy_config = json.loads((AGENTS_DIR / "mcp_config.json").read_text(encoding="utf-8"))
    generic_config = json.loads(GENERIC_CONFIG_PATH.read_text(encoding="utf-8"))
    generic_servers = generic_config.get("mcpServers", {})
    agy_servers = agy_config.get("mcpServers", {})
    if set(agy_servers) != set(generic_servers):
        fail("AGY and generic MCP configs must declare the same servers.")
    for server_id, generic_server in generic_servers.items():
        agy_server = agy_servers[server_id]
        if agy_server.get("args") != ["portable_mcp.py", server_id]:
            fail(f"Unexpected AGY launcher arguments for {server_id}.")
        generic_args = generic_server.get("args", [])
        if len(generic_args) != 2 or generic_args[1] != server_id:
            fail(f"Unexpected generic launcher arguments for {server_id}.")
        expected_pins = {
            key: value
            for key, value in generic_server.get("env", {}).items()
            if key.endswith("_EXPECTED_SHA256")
        }
        actual_pins = {
            key: value
            for key, value in agy_server.get("env", {}).items()
            if key.endswith("_EXPECTED_SHA256")
        }
        if actual_pins != expected_pins:
            fail(f"AGY SHA-256 pins differ from the generic config for {server_id}.")

    stale_path = WORKFLOWS_DIR / "infection-investigation.org(DO_NOT_READ)"
    if stale_path.exists():
        fail(f"Stale AGY workflow remains: {stale_path}")

    print("Optional runtime adapter validation passed.")
    print(f"AGY skills: {sorted(skill_names)}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as exc:
        print(f"Adapter validation failed: {exc}", file=sys.stderr)
        raise SystemExit(1)

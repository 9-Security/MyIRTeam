"""Behavioural tests for the Claude Code investigation-mode guard hook."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
GUARD = ROOT / ".claude" / "hooks" / "investigation_guard.py"
SETTINGS = ROOT / ".claude" / "settings.json"
SESSION = "session-test-01"


def run_hook(project: Path, event: str, payload: dict | str) -> tuple[int, dict | str]:
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    environment = dict(os.environ)
    environment["CLAUDE_PROJECT_DIR"] = str(project)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, "-B", str(GUARD), event],
        input=raw,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=environment,
        timeout=30,
        check=False,
    )
    output = result.stdout.strip()
    try:
        return result.returncode, json.loads(output) if output else {}
    except ValueError:
        return result.returncode, output


def pre(project: Path, tool: str, tool_input: dict | None = None, session: str = SESSION):
    return run_hook(
        project,
        "pre-tool-use",
        {
            "session_id": session,
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": tool_input or {},
            "cwd": str(project),
        },
    )


def decision(output: dict | str) -> str | None:
    if not isinstance(output, dict):
        return None
    return output.get("hookSpecificOutput", {}).get("permissionDecision")


def activate(project: Path, session: str = SESSION) -> dict | str:
    response = [
        {
            "type": "text",
            "text": json.dumps({"resolution": {"workflow_id": "infection-investigation"}}),
        }
    ]
    code, output = run_hook(
        project,
        "post-tool-use",
        {
            "session_id": session,
            "hook_event_name": "PostToolUse",
            "tool_name": "mcp__myirteam-core__resolve_investigation_intent",
            "tool_input": {"user_request": "幫我分析電腦有沒有異常"},
            "tool_response": response,
        },
    )
    assert code == 0
    return output


def test_settings_wiring() -> None:
    settings = json.loads(SETTINGS.read_text(encoding="utf-8"))
    hooks = settings["hooks"]
    pre_matcher = hooks["PreToolUse"][0]["matcher"]
    for tool in ("Bash", "PowerShell", "Write", "Edit", "Agent", "Read", "mcp__"):
        assert tool in pre_matcher, tool
    assert "pre-tool-use" in hooks["PreToolUse"][0]["hooks"][0]["command"]
    assert hooks["PostToolUse"][0]["matcher"] == "mcp__myirteam-core__resolve_investigation_intent"
    assert "post-tool-use" in hooks["PostToolUse"][0]["hooks"][0]["command"]
    assert "user-prompt-submit" in hooks["UserPromptSubmit"][0]["hooks"][0]["command"]
    assert "mcp__ir-collect__collect_triage_package" in settings["permissions"]["ask"]


def test_inactive_session_is_unrestricted(project: Path) -> None:
    for tool in ("Bash", "Write", "Edit", "Agent"):
        code, output = pre(project, tool, {"command": "echo maintenance"})
        assert code == 0 and decision(output) is None, (tool, output)


def test_active_investigation(project: Path) -> None:
    output = activate(project)
    assert "ACTIVE" in output["hookSpecificOutput"]["additionalContext"]
    assert "infection-investigation" in output["hookSpecificOutput"]["additionalContext"]

    for tool in ("Bash", "PowerShell", "Write", "Edit", "MultiEdit", "NotebookEdit", "Agent", "Task"):
        code, result = pre(project, tool)
        assert code == 0 and decision(result) == "deny", (tool, result)

    code, result = pre(project, "mcp__ir-collect__collect_triage_package")
    assert decision(result) == "deny", result

    for tool in (
        "mcp__myirteam-core__get_workflow",
        "mcp__local-forensic__collect_autoruns",
        "mcp__ir-collect__analyze_triage_zip",
        "mcp__artifact-forensic__inspect_binary_file",
        "TodoWrite",
    ):
        code, result = pre(project, tool)
        assert code == 0 and decision(result) is None, (tool, result)

    for tool in ("WebFetch", "WebSearch", "mcp__Gmail__send_message"):
        code, result = pre(project, tool)
        assert decision(result) == "ask", (tool, result)

    # Project documentation stays readable; evidence and outside paths do not.
    code, result = pre(project, "Read", {"file_path": str(project / "workflows" / "x.json")})
    assert decision(result) is None, result
    code, result = pre(project, "Read", {"file_path": "workflows/x.json"})
    assert decision(result) is None, result
    code, result = pre(project, "Read", {"file_path": str(project / "evidence" / "a.evtx")})
    assert decision(result) == "deny", result
    code, result = pre(project, "Read", {"file_path": "evidence/../evidence/a.evtx"})
    assert decision(result) == "deny", result
    code, result = pre(project, "Grep", {"path": str(project / "cases" / "ledger")})
    assert decision(result) == "deny", result
    outside = project.parent / "outside.txt"
    code, result = pre(project, "Read", {"file_path": str(outside)})
    assert decision(result) == "deny", result
    code, result = pre(project, "Glob", {"pattern": "**/*.md"})
    assert decision(result) is None, result

    # Another chat (session) is not affected.
    code, result = pre(project, "Bash", session="maintenance-session")
    assert decision(result) is None, result


def test_end_marker(project: Path) -> None:
    activate(project)
    code, output = run_hook(
        project,
        "user-prompt-submit",
        {"session_id": SESSION, "hook_event_name": "UserPromptSubmit", "prompt": "done #END-investigation"},
    )
    assert code == 0 and "ended" in str(output)
    code, result = pre(project, "Bash")
    assert decision(result) is None, result

    # Ordinary prompts do not change the mode.
    activate(project)
    code, output = run_hook(
        project,
        "user-prompt-submit",
        {"session_id": SESSION, "hook_event_name": "UserPromptSubmit", "prompt": "繼續分析"},
    )
    assert code == 0 and output == {}
    code, result = pre(project, "Bash")
    assert decision(result) == "deny", result


def test_fail_closed(project: Path) -> None:
    code, _ = run_hook(project, "pre-tool-use", "{not json")
    assert code == 2, "an unparsable PreToolUse payload must block the call"
    code, _ = run_hook(project, "user-prompt-submit", "{not json")
    assert code == 0, "a broken hook must not block the user's prompt"

    state_dir = project / ".claude" / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "investigation-corrupt.json").write_text("{broken", encoding="utf-8")
    code, result = pre(project, "Bash", session="corrupt")
    assert decision(result) == "deny", "an unreadable state file must keep the guard on"


def main() -> None:
    test_settings_wiring()
    cases = [
        test_inactive_session_is_unrestricted,
        test_active_investigation,
        test_end_marker,
        test_fail_closed,
    ]
    for case in cases:
        with tempfile.TemporaryDirectory() as temp_dir:
            project = Path(temp_dir).resolve() / "MyIRTeam"
            (project / "workflows").mkdir(parents=True)
            case(project)
    print(f"Claude investigation guard tests passed ({len(cases) + 1} cases).")


if __name__ == "__main__":
    main()

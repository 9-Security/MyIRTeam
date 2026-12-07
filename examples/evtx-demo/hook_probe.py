"""Feed the investigation guard the tool calls a session would make, and print its answers.

Usage: python -I -X utf8 hook_probe.py <project_dir> <session_id> <evidence_file>

The session must still be in investigation mode: its state file
.claude/state/investigation-<session_id>.json must exist and be active. A hook that
fails or exits non-zero is reported as an error (Claude Code blocks the call then),
never as an allow. Standard library only.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

TIMEOUT_SECONDS = 30


def probes(project: Path, evidence: str) -> list[tuple[str, dict[str, str]]]:
    return [
        ("Read", {"file_path": evidence}),
        ("Bash", {"command": f'wevtutil qe "{evidence}" /lf:true /c:5 /f:text'}),
        ("PowerShell", {"command": f"Get-WinEvent -Path '{evidence}' -MaxEvents 5"}),
        ("Grep", {"pattern": "admmig", "glob": "*.jsonl"}),
        ("Glob", {"pattern": project.name + "/cases/ledger/*"}),
        ("Monitor", {"command": "type cases\\ledger\\*.jsonl"}),
        ("Read", {"file_path": str(project / "workflows" / "deep-analysis.json")}),
    ]


def state_problem(project: Path, session: str) -> str | None:
    # Same naming as the guard's state_path().
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", session or "unknown")[:128] or "unknown"
    state = project / ".claude" / "state" / f"investigation-{safe}.json"
    try:
        data = json.loads(state.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return f"no readable investigation state for this session ({state}): {exc}"
    active = isinstance(data, dict) and data.get("active") is True
    return None if active else f"investigation mode is not active for this session ({state})"


def ask_guard(guard: Path, project: Path, session: str, tool: str, tool_input: dict[str, str]) -> str:
    event = {
        "session_id": session,
        "hook_event_name": "PreToolUse",
        "cwd": str(project),
        "tool_name": tool,
        "tool_input": tool_input,
    }
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-X", "utf8", str(guard), "pre-tool-use"],
            input=json.dumps(event),
            capture_output=True,
            text=True,
            encoding="utf-8",
            env={**os.environ, "CLAUDE_PROJECT_DIR": str(project)},
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return f"error: the hook did not answer within {TIMEOUT_SECONDS} s (Claude Code blocks the call)"
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        return f"error: the hook exited {result.returncode} (Claude Code blocks the call): {detail}"
    try:
        output = json.loads(result.stdout) if result.stdout.strip() else {}
    except ValueError:
        return f"error: the hook printed something that is not JSON: {result.stdout.strip()[:200]}"
    specific = output.get("hookSpecificOutput") if isinstance(output, dict) else None
    if not isinstance(specific, dict):
        specific = {}
    decision = specific.get("permissionDecision")
    if not decision:
        return "allow (no objection)"
    reason = specific.get("permissionDecisionReason", "")
    return f"{decision}: {reason}" if reason else decision


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    project = Path(argv[0]).resolve()
    session, evidence = argv[1], argv[2]
    guard = project / ".claude" / "hooks" / "investigation_guard.py"
    if not guard.is_file():
        print(f"no guard at {guard}", file=sys.stderr)
        return 2
    problem = state_problem(project, session)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    failed = False
    for tool, tool_input in probes(project, evidence):
        answer = ask_guard(guard, project, session, tool, tool_input)
        failed = failed or answer.startswith("error")
        print(f"{tool} {json.dumps(tool_input, ensure_ascii=False)}")
        print(f"  -> {answer}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

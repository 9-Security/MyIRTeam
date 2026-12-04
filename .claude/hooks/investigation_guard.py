"""MyIRTeam investigation-mode guard for Claude Code hooks.

The prose rules in CLAUDE.md / AGENTS.md say that, during an investigation, the
agent must not use Shell, write files, spawn subagents, read evidence outside
MCP, or trigger the gated live collection. This hook turns those rules into a
deterministic client-side control.

Lifecycle (per Claude Code session_id):

- PostToolUse on myirteam-core resolve_investigation_intent -> mode ACTIVE.
- UserPromptSubmit containing "#end-investigation"           -> mode ENDED.
- A new chat has a new session_id, so it starts outside investigation mode;
  maintenance work (editing code, running tests) is unaffected.

While ACTIVE, PreToolUse decisions are:

- deny:  Bash, PowerShell, Write, Edit, MultiEdit, NotebookEdit, Agent, Task,
         mcp__ir-collect__collect_triage_package
- deny:  Read / Grep / Glob outside the project or inside evidence, case,
         collection, report, or work directories (evidence goes through MCP).
         Path fields and the static prefix of Glob/Grep patterns are checked;
         directory names are compared case-insensitively (NTFS semantics).
- allow: Write of a NEW ``reports/*.html`` file, so the user-approved HTML
         report step of every workflow can complete. The opt-in itself is still
         the agent's duty under CLAUDE.md; the hook only limits where it lands.
- ask:   WebFetch, WebSearch, and MCP tools or MCP resources of non-MyIRTeam
         servers (possible disclosure of case data to third parties).
- allow: MyIRTeam MCP tools and everything else.

Residual risk: a recursive pattern evaluated from the project root (for
example Glob "**/*.evtx") can still list file names below protected
directories. Grep honours .gitignore, which already excludes those
directories; file contents stay behind the Read check.

Usage (configured in .claude/settings.json):
    python .claude/hooks/investigation_guard.py pre-tool-use|post-tool-use|user-prompt-submit

Fail behaviour: if a PreToolUse payload cannot be parsed the hook exits 2,
which blocks that tool call. Other events fail open so a broken hook never
blocks the user's prompt.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
from typing import Any


MYIRTEAM_SERVERS = ("myirteam-core", "local-forensic", "ir-collect", "artifact-forensic")
RESOLVER_TOOL = "mcp__myirteam-core__resolve_investigation_intent"
GATED_TOOLS = ("mcp__ir-collect__collect_triage_package",)
END_MARKER = "#end-investigation"
DENIED_TOOLS = {
    "Bash": "Shell access bypasses the MCP evidence boundary.",
    "PowerShell": "Shell access bypasses the MCP evidence boundary.",
    "Write": "Investigations must not create or modify files (dialog report only).",
    "Edit": "Investigations must not modify project, adapter, workflow, or tool files.",
    "MultiEdit": "Investigations must not modify project, adapter, workflow, or tool files.",
    "NotebookEdit": "Investigations must not modify files.",
    "Agent": "Subagents are not allowed during a forensic investigation.",
    "Task": "Subagents are not allowed during a forensic investigation.",
}
ASK_TOOLS = {
    "WebFetch": "External lookups can disclose case indicators to third parties.",
    "WebSearch": "External lookups can disclose case indicators to third parties.",
}
PATH_TOOLS = {"Read": "file_path", "Grep": "path", "Glob": "path"}
PATTERN_FIELDS = {"Glob": "pattern", "Grep": "glob"}
RESOURCE_TOOLS = ("ListMcpResourcesTool", "ReadMcpResourceTool")
REPORT_DIR = "reports"
REPORT_SUFFIX = ".html"
GLOB_META = set("*?[{")
PROTECTED_DIRS = frozenset(
    name.casefold()
    for name in (
        "evidence",
        "cases",
        "collections",
        "reports",
        "work",
        "artifact-work",
        "ir-collect-work",
        "External Tools",
    )
)
SESSION_RE = re.compile(r"[^A-Za-z0-9_.-]")


def project_root() -> Path:
    configured = os.environ.get("CLAUDE_PROJECT_DIR", "").strip()
    if configured:
        return Path(configured).resolve()
    return Path(__file__).resolve().parent.parent.parent


def state_path(session_id: str) -> Path:
    safe = SESSION_RE.sub("_", session_id or "unknown")[:128] or "unknown"
    return project_root() / ".claude" / "state" / f"investigation-{safe}.json"


def read_state(session_id: str) -> dict[str, Any] | None:
    path = state_path(session_id)
    if not path.exists():
        return None
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        # An unreadable state file must not silently lift the guard.
        return {"active": True, "session_id": session_id, "state_unreadable": True}
    if not isinstance(state, dict):
        return {"active": True, "session_id": session_id, "state_unreadable": True}
    return state if state.get("active") is True else None


def write_state(session_id: str, state: dict[str, Any]) -> None:
    path = state_path(session_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def emit(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False))
    sys.stdout.flush()


def decide(event: str, decision: str, reason: str) -> None:
    emit(
        {
            "hookSpecificOutput": {
                "hookEventName": event,
                "permissionDecision": decision,
                "permissionDecisionReason": f"MyIRTeam investigation mode: {reason}",
            }
        }
    )


def _resolved_workflow(tool_response: Any) -> str | None:
    """Best-effort extraction of the routed workflow from the resolver response."""
    candidates: list[Any] = [tool_response]
    if isinstance(tool_response, list):
        candidates = [
            item.get("text") if isinstance(item, dict) else item for item in tool_response
        ]
    for candidate in candidates:
        if isinstance(candidate, str):
            try:
                candidate = json.loads(candidate)
            except ValueError:
                continue
        if isinstance(candidate, dict):
            resolution = candidate.get("resolution")
            if isinstance(resolution, dict) and resolution.get("workflow_id"):
                return str(resolution["workflow_id"])
    return None


def _resolve(raw_path: str, base: Path) -> Path | None:
    candidate = Path(os.path.expandvars(os.path.expanduser(raw_path)))
    if not candidate.is_absolute():
        candidate = base / candidate
    try:
        return candidate.resolve()
    except OSError:
        return None


def _static_prefix(pattern: str) -> str:
    """Return the leading path segments of a glob that contain no wildcard."""
    segments = re.split(r"[\\/]", pattern)
    kept: list[str] = []
    for index, segment in enumerate(segments):
        if any(char in GLOB_META for char in segment):
            break
        if index == 0 and segment == "" and len(segments) > 1:
            kept.append("/")  # absolute POSIX-style pattern
            continue
        kept.append(segment)
    if not kept:
        return ""
    if kept[0] == "/":
        return "/" + "/".join(part for part in kept[1:] if part)
    return "/".join(part for part in kept if part)


def _is_protected_path(raw_path: str, cwd: str) -> str | None:
    """Return a denial reason when a Read/Grep/Glob path may reach evidence."""
    root = project_root()
    base = Path(cwd) if cwd else root
    resolved = _resolve(raw_path, base)
    if resolved is None:
        return "the path could not be resolved safely."
    if not resolved.is_relative_to(root):
        return (
            "reading outside the project is blocked; access evidence only through "
            "local-forensic, ir-collect, or artifact-forensic MCP tools."
        )
    relative = resolved.relative_to(root)
    if relative.parts and relative.parts[0].casefold() in PROTECTED_DIRS:
        return (
            f"'{relative.parts[0]}/' holds evidence, case data, or tools; use the "
            "MyIRTeam MCP servers instead of direct file access."
        )
    return None


def on_pre_tool_use(payload: dict[str, Any]) -> int:
    session_id = str(payload.get("session_id") or "")
    if read_state(session_id) is None:
        return 0
    tool = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}

    if tool in GATED_TOOLS:
        decide(
            "PreToolUse",
            "deny",
            "live collection is never part of a default investigation. End the "
            f"investigation with '{END_MARKER}' and run collection as a separate, "
            "explicitly approved task.",
        )
        return 0
    if tool == "Write" and _is_new_html_report(tool_input, str(payload.get("cwd") or "")):
        return 0
    if tool in DENIED_TOOLS:
        decide("PreToolUse", "deny", DENIED_TOOLS[tool])
        return 0
    if tool in ASK_TOOLS:
        decide("PreToolUse", "ask", ASK_TOOLS[tool])
        return 0
    if tool in PATH_TOOLS:
        cwd = str(payload.get("cwd") or "")
        raw_path = tool_input.get(PATH_TOOLS[tool])
        search_base = cwd
        if isinstance(raw_path, str) and raw_path.strip():
            reason = _is_protected_path(raw_path.strip(), cwd)
            if reason:
                decide("PreToolUse", "deny", reason)
                return 0
            resolved_base = _resolve(raw_path.strip(), Path(cwd) if cwd else project_root())
            search_base = str(resolved_base) if resolved_base else cwd
        pattern = tool_input.get(PATTERN_FIELDS.get(tool, ""))
        if isinstance(pattern, str) and pattern.strip():
            prefix = _static_prefix(pattern.strip())
            if prefix:
                reason = _is_protected_path(prefix, search_base)
                if reason:
                    decide("PreToolUse", "deny", reason)
        return 0
    if tool in RESOURCE_TOOLS:
        server = str(tool_input.get("server") or "")
        if server not in MYIRTEAM_SERVERS:
            decide(
                "PreToolUse",
                "ask",
                f"MCP resources of '{server or 'all servers'}' are outside the MyIRTeam "
                "evidence boundary and could expose case data.",
            )
        return 0
    if tool.startswith("mcp__"):
        server = tool.split("__", 2)[1] if tool.count("__") >= 2 else ""
        if server not in MYIRTEAM_SERVERS:
            decide(
                "PreToolUse",
                "ask",
                f"MCP server '{server}' is outside the MyIRTeam evidence boundary and "
                "could receive case data.",
            )
    return 0


def _is_new_html_report(tool_input: dict[str, Any], cwd: str) -> bool:
    """True for a Write that creates a new reports/*.html file in the project."""
    raw_path = tool_input.get("file_path")
    if not isinstance(raw_path, str) or not raw_path.strip():
        return False
    root = project_root()
    resolved = _resolve(raw_path.strip(), Path(cwd) if cwd else root)
    if resolved is None or not resolved.is_relative_to(root):
        return False
    relative = resolved.relative_to(root)
    return (
        len(relative.parts) == 2
        and relative.parts[0].casefold() == REPORT_DIR
        and resolved.suffix.casefold() == REPORT_SUFFIX
        and not resolved.exists()
    )


def on_post_tool_use(payload: dict[str, Any]) -> int:
    if str(payload.get("tool_name") or "") != RESOLVER_TOOL:
        return 0
    session_id = str(payload.get("session_id") or "")
    workflow_id = _resolved_workflow(payload.get("tool_response"))
    if not workflow_id:
        # Fallback / unresolved requests are not investigations yet; the mode
        # starts when a later resolver call routes to a workflow.
        return 0
    write_state(
        session_id,
        {
            "active": True,
            "session_id": session_id,
            "activated_at_utc": utc_now(),
            "workflow_id": workflow_id,
        },
    )
    emit(
        {
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "additionalContext": (
                    "MyIRTeam investigation mode is now ACTIVE for this session"
                    + f" (workflow: {workflow_id})"
                    + ". Shell, file writes (except a new reports/*.html after user opt-in), "
                    "subagents, direct evidence reads, and live collection are blocked by "
                    "hook. The user can end the mode with "
                    f"'{END_MARKER}'."
                ),
            }
        }
    )
    return 0


def on_user_prompt_submit(payload: dict[str, Any]) -> int:
    prompt = str(payload.get("prompt") or "")
    if END_MARKER not in prompt.lower():
        return 0
    session_id = str(payload.get("session_id") or "")
    state = read_state(session_id)
    if state is None:
        return 0
    state.update({"active": False, "ended_at_utc": utc_now()})
    write_state(session_id, state)
    sys.stdout.write(
        "MyIRTeam investigation mode has ended for this session. Any maintenance or "
        "tool repair is separate work; a new investigation must start from "
        "resolve_investigation_intent again.\n"
    )
    return 0


HANDLERS = {
    "pre-tool-use": on_pre_tool_use,
    "post-tool-use": on_post_tool_use,
    "user-prompt-submit": on_user_prompt_submit,
}


def main(argv: list[str]) -> int:
    event = argv[0] if argv else ""
    handler = HANDLERS.get(event)
    if handler is None:
        print(f"investigation_guard: unknown event {event!r}", file=sys.stderr)
        return 2 if event == "pre-tool-use" else 0
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        if not isinstance(payload, dict):
            raise ValueError("hook payload is not a JSON object")
    except ValueError as exc:
        print(f"investigation_guard: invalid hook payload: {exc}", file=sys.stderr)
        return 2 if event == "pre-tool-use" else 0
    try:
        return handler(payload)
    except OSError as exc:
        print(f"investigation_guard: {exc}", file=sys.stderr)
        return 2 if event == "pre-tool-use" else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

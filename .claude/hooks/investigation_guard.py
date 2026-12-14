"""MyIRTeam investigation-mode guard for Claude Code hooks.

The prose rules in CLAUDE.md / AGENTS.md say that, during an investigation, the
agent must not use Shell, write files, spawn subagents, read evidence outside
MCP, or trigger the gated live collection. This hook turns those rules into a
deterministic client-side control.

Lifecycle (per Claude Code session_id):

- PostToolUse on myirteam-core resolve_investigation_intent -> mode ACTIVE.
- UserPromptSubmit whose whole message is "#end-investigation", optionally
  after a short label of at most 16 letters, digits and spaces (for example
  "結束調查 #end-investigation" or "done #end-investigation") -> mode ENDED.
  Anything longer, multi-line, quoted, or with punctuation before the marker
  does not end the mode, so a question or pasted evidence that contains the
  marker cannot lift the guard. A message copied from evidence that is exactly
  such a command still would; that residual case needs the analyst.
- If the state file cannot be written (for example .claude/state/ is
  read-only), PostToolUse reports that the guard is NOT active.
- A new chat has a new session_id, so it starts outside investigation mode;
  maintenance work (editing code, running tests) is unaffected.

While ACTIVE, PreToolUse decisions are:

- deny:  Bash, PowerShell, Write, Edit, MultiEdit, NotebookEdit, Agent, Task,
         mcp__ir-collect__collect_triage_package
- deny:  Read / Grep / Glob outside the project or inside evidence, case,
         collection, report, or work directories (evidence goes through MCP).
         Path fields and the static prefix of Glob/Grep patterns are checked;
         directory names are compared case-insensitively (NTFS semantics).
         With no path the tool searches from cwd, which is checked the same way.
         Grep from the project root is denied: ripgrep honours .gitignore only
         inside a git repository, and a portable copy may have no .git.
- deny:  a Grep ``glob`` or Glob pattern whose wildcard part starts at the
         project root. Both run ripgrep, whose ``--glob`` matches a slash-less
         pattern at any depth and overrides .gitignore, so such a pattern could
         reach the protected directories.
- deny:  UNC and device paths, before any resolution (resolving one opens it).
- deny:  paths and patterns with environment-variable syntax (``%VAR%``,
         ``$VAR``). The client opens such a path literally; expanding it here
         would check a different path from the one that is read.
- ask:   Write of a NEW ``reports/*.html`` file, so the HTML report step of
         every workflow can complete after the user approves that write in
         Claude Code's own prompt (a prompt-injected agent cannot opt in on the
         user's behalf). Only in the permission modes where Claude Code shows a
         hook's "ask" to the user (default, acceptEdits, auto); in any other
         mode, or with no mode reported, the write is denied. A PermissionRequest
         hook or a mod that auto-approves prompts defeats this check.
- ask:   WebFetch, WebSearch, and MCP tools or MCP resources of non-MyIRTeam
         servers (possible disclosure of case data to third parties).
- allow: MyIRTeam MCP tools and the bookkeeping tools in ALLOWED_TOOLS.
- deny:  every other tool. The PreToolUse matcher is "*", so a tool added to
         Claude Code later (for example one that runs commands or opens files)
         is blocked until it is reviewed and listed here.

Usage (configured in .claude/settings.json):
    python .claude/hooks/investigation_guard.py pre-tool-use|post-tool-use|user-prompt-submit

Fail behaviour: if a PreToolUse payload cannot be parsed, or the PreToolUse
handler raises an exception, the hook exits 2, which blocks that tool call. Other
events fail open so a broken hook never blocks the user's prompt.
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
# The whole prompt: the marker, optionally after a short label of letters,
# digits and spaces ("結束調查 #end-investigation"). Case-insensitive.
END_MARKER_RE = re.compile(
    rf"(?:[^\W_](?:[^\W_]|[ \t]){{0,15}}[ \t])?{re.escape(END_MARKER)}",
    re.IGNORECASE,
)
# Whitespace and invisible characters that typing or pasting can add around it.
END_MARKER_STRIP = " \t\r\n\ufeff\u200b"
# Permission modes in which Claude Code shows a PreToolUse "ask" to the user.
PROMPTING_MODES = frozenset({"default", "acceptEdits", "auto"})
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
ALLOWED_TOOLS = frozenset(
    {
        "AskUserQuestion",
        "EnterPlanMode",
        "ExitPlanMode",
        "TaskCreate",
        "TaskGet",
        "TaskList",
        "TaskUpdate",
        "TodoWrite",
        "ToolSearch",
    }
)
PATH_TOOLS = {"Read": "file_path", "Grep": "path", "Glob": "path"}
VARIABLE_SYNTAX = re.compile(r"%[^%\\/]+%|\$")
PATTERN_FIELDS = {"Glob": "pattern", "Grep": "glob"}
RESOURCE_TOOLS = ("ListMcpResourcesTool", "ReadMcpResourceTool")
REPORT_DIR = "reports"
REPORT_SUFFIX = ".html"
GLOB_META = set("*?[]{}!")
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
# Folders that the MCP configuration names for evidence, work files, and the ledger.
ROOT_VARIABLE = re.compile(r"_(?:EVIDENCE_ROOTS|WORK_DIR|LEDGER_ROOT)$")
CONFIG_PATTERNS = ("mcp-config*.generated.json", ".mcp.json")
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
    # ASCII escapes keep the JSON intact whatever the console code page; a
    # localized OS error message must not make the hook itself fail.
    sys.stdout.write(json.dumps(payload, ensure_ascii=True))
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
    # No expandvars: Claude Code opens "%VAR%" literally, so expanding it here
    # would check a different path. Paths with that syntax are denied instead.
    candidate = Path(os.path.expanduser(raw_path))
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


def _configured_roots(root: Path) -> list[Path]:
    """Evidence and work folders of the environment and the generated MCP configurations."""
    environments: list[Any] = [dict(os.environ)]
    for pattern in CONFIG_PATTERNS:
        for path in root.glob(pattern):
            try:
                servers = json.loads(path.read_text(encoding="utf-8-sig"))["mcpServers"]
                environments.extend(server.get("env") for server in servers.values())
            except (OSError, ValueError, KeyError, AttributeError, TypeError):
                continue  # the MCP client cannot load such a file either
    found: list[Path] = []
    for environment in environments:
        for name, value in environment.items() if isinstance(environment, dict) else ():
            if not ROOT_VARIABLE.search(str(name)) or not isinstance(value, str):
                continue
            for entry in filter(None, (part.strip() for part in value.split(os.pathsep))):
                entry = os.path.expandvars(os.path.expanduser(entry))  # as the evidence servers do
                folder = None if _is_network_path(entry) else _resolve(entry, root)
                if folder is not None and folder != root:
                    found.append(folder)
    return found


def _is_protected_path(raw_path: str, cwd: str) -> str | None:
    """Return a denial reason when a Read/Grep/Glob path may reach evidence."""
    if VARIABLE_SYNTAX.search(raw_path):
        return (
            "paths with environment-variable syntax (%VAR% or $VAR) are refused during "
            "an investigation; give a literal path."
        )
    if _is_network_path(raw_path):
        return "network (UNC) and device paths are refused during an investigation."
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
    for folder in _configured_roots(root):
        # A folder above it counts too, because Grep and Glob search downwards.
        if resolved.is_relative_to(folder) or (resolved != root and folder.is_relative_to(resolved)):
            return (
                "the MCP configuration uses this folder for evidence or work files; use the "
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
        mode = str(payload.get("permission_mode") or "")
        if mode not in PROMPTING_MODES:
            decide(
                "PreToolUse",
                "deny",
                "an HTML report needs the user's approval, and permission mode "
                f"'{mode or 'unknown'}' may not show that prompt. Switch to the default "
                "(Manual) mode and ask for the report again.",
            )
            return 0
        decide(
            "PreToolUse",
            "ask",
            "this creates a new HTML report. Approve only if you asked for an HTML "
            "report in this chat; evidence text can try to make the agent write one.",
        )
        return 0
    if tool in DENIED_TOOLS:
        decide("PreToolUse", "deny", DENIED_TOOLS[tool])
        return 0
    if tool in ASK_TOOLS:
        decide("PreToolUse", "ask", ASK_TOOLS[tool])
        return 0
    if tool in PATH_TOOLS:
        reason = _path_tool_reason(tool, tool_input, str(payload.get("cwd") or ""))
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
    if tool in ALLOWED_TOOLS:
        return 0
    decide(
        "PreToolUse",
        "deny",
        f"'{tool or 'unnamed tool'}' is not on the investigation allowlist. End the "
        f"investigation with '{END_MARKER}' to use it.",
    )
    return 0


def _path_tool_reason(tool: str, tool_input: dict[str, Any], cwd: str) -> str | None:
    """Deny reason for a Read/Grep/Glob call, or None to allow it."""
    raw_path = tool_input.get(PATH_TOOLS[tool])
    if not isinstance(raw_path, str) or not raw_path.strip():
        raw_path = "."  # the tool searches from cwd
    reason = _is_protected_path(raw_path.strip(), cwd)
    if reason:
        return reason
    search_base = _resolve(raw_path.strip(), Path(cwd) if cwd else project_root())
    if search_base is None:
        return "the path could not be resolved safely."
    if tool == "Grep" and search_base == project_root():
        # ripgrep honours .gitignore only inside a git repository; a portable copy
        # without .git would search evidence/ and cases/ from the project root.
        return (
            "Grep from the project root can search evidence, case, and report "
            "directories; pass a path such as workflows/ or docs/."
        )
    pattern = tool_input.get(PATTERN_FIELDS.get(tool, ""))
    if not isinstance(pattern, str) or not pattern.strip():
        return None
    return _pattern_reason(tool, pattern.strip(), search_base)


def _pattern_reason(tool: str, pattern: str, search_base: Path) -> str | None:
    """Deny reason for a Glob pattern or Grep glob evaluated from search_base."""
    if VARIABLE_SYNTAX.search(pattern):
        return (
            "patterns with environment-variable syntax (%VAR% or $VAR) are refused "
            "during an investigation."
        )
    segments = [part for part in re.split(r"[\\/]", pattern) if part]
    folder_names = {
        folder.name.casefold() for folder in (search_base, *search_base.parents) if folder.name
    }
    if segments and segments[0].casefold() in folder_names:
        # Claude Code's Glob drops leading segments that repeat the search folder's
        # own name ("MyIRTeam/evidence/*" from the project root searches
        # "evidence/*"), so the hook would check a different scope.
        return (
            "a pattern that starts with the name of the search folder or one of its "
            "parents is refused during an investigation."
        )
    prefix = _static_prefix(pattern)
    scope: Path | None = search_base
    if prefix:
        reason = _is_protected_path(prefix, str(search_base))
        if reason:
            return reason
        scope = _resolve(prefix, search_base)
    if scope is None:
        return "the pattern could not be resolved safely."
    kept = len([part for part in re.split(r"[\\/]", prefix) if part]) if prefix else 0
    if ".." in re.split(r"[\\/]", pattern)[kept:]:
        # "workflows/*/../../evidence/*": a ".." after a wildcard is not resolved
        # here, so it could climb back into a protected directory.
        return "a '..' after a wildcard is refused during an investigation."
    if not re.search(r"[\\/]", pattern):
        # ripgrep matches a pattern without a separator against the file name at
        # any depth (gitignore rules), even a literal one such as "x.jsonl".
        scope = search_base
    if scope != project_root():
        return None
    return (
        "a pattern whose wildcard part starts at the project root can match files in "
        "evidence, case, report, and work directories (a Grep glob overrides "
        ".gitignore). Start the pattern with a directory outside them, or pass that "
        "directory as path."
    )


def _is_network_path(value: str) -> bool:
    """UNC and device paths. Resolving one opens it, which can contact a remote
    server and send NTLM credentials, so they are refused before resolution."""
    text = value.strip()
    return len(text) >= 2 and text[0] in "\\/" and text[1] in "\\/"


def _is_new_html_report(tool_input: dict[str, Any], cwd: str) -> bool:
    """True for a Write that creates a new reports/*.html file in the project."""
    raw_path = tool_input.get("file_path")
    if not isinstance(raw_path, str) or not raw_path.strip():
        return False
    if _is_network_path(raw_path):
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
    try:
        write_state(
            session_id,
            {
                "active": True,
                "session_id": session_id,
                "activated_at_utc": utc_now(),
                "workflow_id": workflow_id,
            },
        )
    except OSError as exc:
        # Without the state file every later PreToolUse call sees an inactive
        # session, so the guard would be off. Say so loudly instead of failing
        # silently (for example when .claude/state/ was made read-only).
        warning = (
            "MyIRTeam investigation mode could NOT be recorded "
            f"({type(exc).__name__}: {exc}). The investigation guard is NOT active. "
            "Stop this investigation and make .claude/state/ writable for this account."
        )
        emit({"decision": "block", "reason": warning, "systemMessage": warning})
        return 0
    emit(
        {
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "additionalContext": (
                    "MyIRTeam investigation mode is now ACTIVE for this session"
                    + f" (workflow: {workflow_id})"
                    + ". Shell, file writes (a new reports/*.html needs the user's approval), "
                    "subagents, direct evidence reads, and live collection are blocked by "
                    "hook. The user can end the mode with a message that is just "
                    f"'{END_MARKER}', optionally after a short label such as 'done'."
                ),
            }
        }
    )
    return 0


def on_user_prompt_submit(payload: dict[str, Any]) -> int:
    prompt = str(payload.get("prompt") or "")
    if not END_MARKER_RE.fullmatch(prompt.strip(END_MARKER_STRIP)):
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
    except Exception as exc:  # noqa: BLE001 - e.g. RecursionError on deep nesting
        print(f"investigation_guard: invalid hook payload: {type(exc).__name__}", file=sys.stderr)
        return 2 if event == "pre-tool-use" else 0
    try:
        return handler(payload)
    except Exception as exc:  # noqa: BLE001 - any failure must block a tool call
        print(f"investigation_guard: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2 if event == "pre-tool-use" else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

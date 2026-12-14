"""Behavioural tests for the Claude Code investigation-mode guard hook."""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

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


def pre(
    project: Path,
    tool: str,
    tool_input: dict | None = None,
    session: str = SESSION,
    mode: str | None = "default",
):
    payload = {
        "session_id": session,
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input or {},
        "cwd": str(project),
    }
    if mode is not None:
        payload["permission_mode"] = mode
    return run_hook(project, "pre-tool-use", payload)


def decision(output: dict | str) -> str | None:
    if not isinstance(output, dict):
        return None
    return output.get("hookSpecificOutput", {}).get("permissionDecision")


def activate(
    project: Path,
    session: str = SESSION,
    workflow_id: str | None = "infection-investigation",
) -> dict | str:
    response = [
        {
            "type": "text",
            "text": json.dumps({"resolution": {"workflow_id": workflow_id}}),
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


GUARD_ARG = "${CLAUDE_PROJECT_DIR}/.claude/hooks/investigation_guard.py"
# -I keeps the working directory and PYTHON* variables out; -X utf8 reads the hook JSON
# as UTF-8 whatever the Windows code page.
PYTHON_FLAGS = ["-I", "-X", "utf8"]
# Runs the guard only when it exists: python exits 2 on a missing script, which would
# otherwise block every prompt. -I keeps the working directory off sys.path.
GUARD_IF_PRESENT = (
    "import os, runpy, sys; script = sys.argv[1]; sys.argv = sys.argv[1:]; "
    "os.path.isfile(script) and runpy.run_path(script, run_name='__main__')"
)


def hook_argv(entry: dict, project: Path) -> list[str]:
    """The argument vector Claude Code spawns for an exec-form hook (no shell)."""
    assert entry["command"] == "python" and isinstance(entry.get("args"), list), entry
    args = [str(arg).replace("${CLAUDE_PROJECT_DIR}", str(project)) for arg in entry["args"]]
    return [sys.executable, *args]


def run_argv(argv: list[str], project: Path, payload: dict, cwd: Path | None = None) -> subprocess.CompletedProcess:
    environment = dict(os.environ)
    environment["CLAUDE_PROJECT_DIR"] = str(project)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        argv,
        # Real UTF-8 bytes, as Claude Code sends them, not escaped ASCII.
        input=json.dumps(payload, ensure_ascii=False),
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=environment,
        cwd=str(cwd or project),
        timeout=30,
        check=False,
    )


def test_settings_wiring() -> None:
    settings = json.loads(SETTINGS.read_text(encoding="utf-8"))
    hooks = settings["hooks"]
    # Every tool reaches the guard, which denies tools it does not know, so a tool
    # added to Claude Code later cannot slip past an explicit list.
    assert hooks["PreToolUse"][0]["matcher"] == "*"
    assert hooks["PostToolUse"][0]["matcher"] == "mcp__myirteam-core__resolve_investigation_intent"
    pre_hook = hooks["PreToolUse"][0]["hooks"][0]
    post_hook = hooks["PostToolUse"][0]["hooks"][0]
    prompt_hook = hooks["UserPromptSubmit"][0]["hooks"][0]
    # Exec form: no shell, so the hooks behave the same in Git Bash, sh, and PowerShell.
    # Not testable here (manual check): that the client honours args and onFailure, and
    # that `python` on PATH is the interpreter.
    for entry in (pre_hook, post_hook, prompt_hook):
        assert entry["command"] == "python" and "shell" not in entry, entry
    assert pre_hook["args"] == [*PYTHON_FLAGS, GUARD_ARG, "pre-tool-use"]
    assert pre_hook["onFailure"] == "block"
    assert post_hook["args"] == [*PYTHON_FLAGS, "-c", GUARD_IF_PRESENT, GUARD_ARG, "post-tool-use"]
    assert prompt_hook["args"] == [*PYTHON_FLAGS, "-c", GUARD_IF_PRESENT, GUARD_ARG, "user-prompt-submit"]
    # Only PreToolUse may block; a guard that cannot start must never block prompts.
    assert "onFailure" not in post_hook and "onFailure" not in prompt_hook

    with tempfile.TemporaryDirectory() as temp_dir:
        # A path with spaces and non-ASCII text, as on many analyst machines.
        project = Path(temp_dir).resolve() / "案件 01 (copy)"
        project.mkdir()
        assert run_argv(hook_argv(prompt_hook, project), project, {"prompt": "hello"}).returncode == 0
        assert run_argv(hook_argv(post_hook, project), project, {"tool_name": "x"}).returncode == 0
        assert run_argv(hook_argv(pre_hook, project), project, {"tool_name": "Bash"}).returncode == 2

        hooks_dir = project / ".claude" / "hooks"
        hooks_dir.mkdir(parents=True)
        (hooks_dir / GUARD.name).write_bytes(GUARD.read_bytes())
        # A module planted in the working directory must not replace the guard's imports.
        (project / "json.py").write_text("raise SystemExit(3)\n", encoding="utf-8")
        prompt = run_argv(
            hook_argv(prompt_hook, project),
            project,
            {"session_id": SESSION, "hook_event_name": "UserPromptSubmit", "prompt": "hello"},
        )
        assert prompt.returncode == 0, prompt.stderr
        unknown = run_argv([*hook_argv(prompt_hook, project)[:-1], "no-such-event"], project, {})
        assert unknown.returncode == 0 and "unknown event" in unknown.stderr, unknown.stderr

        # The real activation path: the PostToolUse argument vector switches the mode on,
        # and the PreToolUse argument vector then denies Bash.
        activated = run_argv(
            hook_argv(post_hook, project),
            project,
            {
                "session_id": SESSION,
                "hook_event_name": "PostToolUse",
                "tool_name": "mcp__myirteam-core__resolve_investigation_intent",
                "tool_input": {"user_request": "幫我分析電腦有沒有異常"},
                "tool_response": [
                    {"type": "text", "text": json.dumps({"resolution": {"workflow_id": "infection-investigation"}})}
                ],
            },
        )
        assert activated.returncode == 0, activated.stderr
        assert list((project / ".claude" / "state").glob("investigation-*.json")), "mode was not switched on"
        denied = run_argv(
            hook_argv(pre_hook, project),
            project,
            {
                "session_id": SESSION,
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "echo maintenance"},
                "cwd": str(project),
            },
        )
        output = json.loads(denied.stdout) if denied.stdout.strip() else {}
        # A deny is a clean decision (exit 0 with JSON), not a crash that happens to block.
        assert denied.returncode == 0 and decision(output) == "deny", (denied.returncode, denied.stdout)

        # A Chinese end marker prompt decodes as UTF-8 and ends the mode.
        ended = run_argv(
            hook_argv(prompt_hook, project),
            project,
            {"session_id": SESSION, "hook_event_name": "UserPromptSubmit", "prompt": "結束調查 #end-investigation"},
        )
        assert ended.returncode == 0, ended.stderr
        allowed = run_argv(
            hook_argv(pre_hook, project),
            project,
            {
                "session_id": SESSION,
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "echo maintenance"},
                "cwd": str(project),
            },
        )
        allowed_output = json.loads(allowed.stdout) if allowed.stdout.strip() else {}
        assert allowed.returncode == 0 and decision(allowed_output) != "deny", (allowed.returncode, allowed.stdout)

    assert "mcp__ir-collect__collect_triage_package" in settings["permissions"]["ask"]
    # The guard, its configuration, its state, and the ledger are never editable
    # through Claude Code file tools, in or outside investigation mode.
    deny = settings["permissions"]["deny"]
    # Claude Code matches file tools only against Edit(path) rules: one covers
    # Edit, Write, MultiEdit, and NotebookEdit, while a Write(path) rule is
    # accepted but never matches. "/" anchors at the project, "./" at the cwd.
    for target in (
        "cases/ledger/**",
        ".claude/hooks/**",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".claude/state/**",
    ):
        for anchor in ("/", "./"):
            assert f"Edit({anchor}{target})" in deny, (anchor, target)
    inert = [rule for rule in deny if rule.split("(", 1)[0] in ("Write", "MultiEdit", "NotebookEdit")]
    assert not inert, f"path rules for these tools never match; use Edit(path): {inert}"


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
    # A recursive pattern from the project root can list names under evidence/.
    code, result = pre(project, "Glob", {"pattern": "**/*.md"})
    assert decision(result) == "deny", result

    # NTFS is case-insensitive: case changes must not bypass protected dirs.
    for variant in ("Evidence/a.evtx", "EVIDENCE/a.evtx", "external tools/x.exe", "Cases/ledger/x.jsonl"):
        code, result = pre(project, "Read", {"file_path": variant})
        assert decision(result) == "deny", (variant, result)

    # Glob/Grep pattern fields are checked, not only the path field.
    for tool, tool_input in (
        ("Glob", {"pattern": "evidence/**/*.evtx"}),
        ("Glob", {"pattern": "Evidence\\host1\\*.pf"}),
        ("Glob", {"pattern": str(project.parent / "elsewhere") + "/**/*"}),
        ("Glob", {"pattern": "../**/*.evtx"}),
        ("Grep", {"pattern": "mimikatz", "glob": "cases/**/*.jsonl"}),
        ("Grep", {"pattern": "x", "path": str(project), "glob": "evidence/*"}),
    ):
        code, result = pre(project, tool, tool_input)
        assert decision(result) == "deny", (tool, tool_input, result)
    for tool, tool_input in (
        ("Glob", {"pattern": "workflows/*.json"}),
        ("Glob", {"pattern": "workflows/**/*.json"}),
        ("Grep", {"pattern": "state", "path": "workflows"}),
        ("Grep", {"pattern": "state", "path": "workflows", "glob": "*.json"}),
        ("Glob", {"pattern": "*.json", "path": str(project / "workflows")}),
    ):
        code, result = pre(project, tool, tool_input)
        assert decision(result) is None, (tool, tool_input, result)

    # ripgrep's --glob overrides .gitignore: a glob whose wildcard part starts at
    # the project root would search evidence/ and cases/ (GHSA-363q-244p-66m2).
    for tool_input in (
        {"pattern": "x", "glob": "*"},
        {"pattern": "x", "glob": "**"},
        {"pattern": "x", "glob": "*.csv"},
        {"pattern": "x", "glob": "{evidence,evidence/**}"},
        {"pattern": "x", "glob": "./**"},
        {"pattern": "x", "glob": "!*.md"},
        {"pattern": "x", "path": str(project), "glob": "*"},
        {"pattern": "x", "path": "workflows/..", "glob": "*.jsonl"},
    ):
        code, result = pre(project, "Grep", tool_input)
        assert decision(result) == "deny", (tool_input, result)
    # Claude Code's Glob is `rg --files --glob`: a slash-less pattern matches at any
    # depth, and a leading "!" selects every other file.
    for tool_input in (
        {"pattern": "*.md"},
        {"pattern": "*.evtx"},
        {"pattern": "x.jsonl"},
        {"pattern": "!*.md"},
        {"pattern": "*/*.evtx"},
        {"pattern": "{evidence,docs}/*"},
        {"pattern": "[e]vidence/*"},
        {"pattern": "./**"},
        {"pattern": "workflows/*/../../evidence/*"},
        {"pattern": "workflows/*/../../../*"},
        # Claude Code drops leading segments that repeat the search folder's name.
        {"pattern": project.name + "/evidence/*"},
        {"pattern": project.name.upper() + "/cases/ledger/*"},
        {"pattern": project.parent.name + "/" + project.name + "/**"},
    ):
        code, result = pre(project, "Glob", tool_input)
        assert decision(result) == "deny", (tool_input, result)

    # ripgrep honours .gitignore only inside a git repository, and a portable copy
    # may have no .git: Grep from the project root is denied with or without a glob.
    for tool_input in (
        {"pattern": "state"},
        {"pattern": "state", "path": str(project)},
        {"pattern": "state", "glob": "workflows/*.json"},
        {"pattern": "state", "path": "workflows", "glob": "../*"},
    ):
        code, result = pre(project, "Grep", tool_input)
        assert decision(result) == "deny", (tool_input, result)

    # The client opens "%VAR%" literally; the guard must not check an expanded
    # path instead (GHSA-363q-244p-66m2).
    for tool, tool_input in (
        ("Read", {"file_path": "a%HOMEPATH%\\..\\evidence\\f.csv"}),
        ("Read", {"file_path": "a%USERPROFILE%/../evidence/f.csv"}),
        ("Read", {"file_path": "$HOME/../evidence/f.csv"}),
        ("Read", {"file_path": "${HOME}/x"}),
        ("Grep", {"pattern": "x", "path": "a%HOMEPATH%\\..\\cases"}),
        ("Glob", {"pattern": "a%HOMEPATH%/../evidence/*"}),
    ):
        code, result = pre(project, tool, tool_input)
        assert decision(result) == "deny", (tool, tool_input, result)

    # The hook refuses network paths before resolving them (resolving opens them).
    for tool, tool_input in (
        ("Read", {"file_path": "\\\\192.0.2.1\\share\\x.txt"}),
        ("Read", {"file_path": "//192.0.2.1/share/x.txt"}),
        ("Glob", {"pattern": "*", "path": "\\\\192.0.2.1\\share"}),
        ("Write", {"file_path": "\\\\192.0.2.1\\share\\reports\\x.html"}),
    ):
        started = time.monotonic()
        code, result = pre(project, tool, tool_input)
        assert decision(result) == "deny", (tool, tool_input, result)
        assert time.monotonic() - started < 10, f"hook touched the network for {tool_input}"

    # With no path the tool searches from cwd, which is checked too.
    code, result = run_hook(
        project,
        "pre-tool-use",
        {
            "session_id": SESSION,
            "hook_event_name": "PreToolUse",
            "tool_name": "Grep",
            "tool_input": {"pattern": "x"},
            "cwd": str(project.parent),
        },
    )
    assert decision(result) == "deny", result

    # Deny by default: tools that run commands or open files outside the list
    # are blocked, while bookkeeping tools keep working.
    for tool in ("Monitor", "LSP", "Skill", "SendUserFile", "FutureShellTool", ""):
        code, result = pre(project, tool, {"command": "type evidence\\a.csv"})
        assert code == 0 and decision(result) == "deny", (tool, result)
    for tool in ("ToolSearch", "AskUserQuestion", "TaskUpdate"):
        code, result = pre(project, tool)
        assert code == 0 and decision(result) is None, (tool, result)

    # A new HTML report needs the user's approval in Claude Code's own prompt;
    # nothing else may be written.
    for mode in ("default", "acceptEdits", "auto"):
        code, result = pre(project, "Write", {"file_path": "reports/case-42.html"}, mode=mode)
        assert decision(result) == "ask", (mode, result)
    # Modes that may not show the prompt, or no mode at all, get a denial.
    for mode in ("bypassPermissions", "dontAsk", "plan", "", None):
        code, result = pre(project, "Write", {"file_path": "reports/case-42.html"}, mode=mode)
        assert decision(result) == "deny", (mode, result)
    (project / "reports").mkdir()
    (project / "reports" / "old.html").write_text("x", encoding="utf-8")
    for tool_input in (
        {"file_path": "reports/old.html"},  # overwrite
        {"file_path": "reports/case-42.md"},  # not HTML
        {"file_path": "reports/sub/case.html"},  # nested
        {"file_path": "workflows/case.html"},  # wrong directory
        {"file_path": str(project.parent / "reports" / "x.html")},  # outside project
    ):
        code, result = pre(project, "Write", tool_input)
        assert decision(result) == "deny", (tool_input, result)
    code, result = pre(project, "Edit", {"file_path": "reports/case-42.html"})
    assert decision(result) == "deny", result

    # MCP resources of other servers need approval; MyIRTeam resources do not.
    for tool_input in ({"server": "Google_Drive", "uri": "gdrive://x"}, {}):
        code, result = pre(project, "ReadMcpResourceTool", tool_input)
        assert decision(result) == "ask", (tool_input, result)
    code, result = pre(project, "ListMcpResourcesTool", {"server": "myirteam-core"})
    assert decision(result) is None, result

    # Another chat (session) is not affected.
    code, result = pre(project, "Bash", session="maintenance-session")
    assert decision(result) is None, result


def test_configured_roots_are_protected(project: Path) -> None:
    config = {"mcpServers": {"ir-collect": {"env": {
        "IRCOLLECT_EVIDENCE_ROOTS": os.pathsep.join([str(project / "data" / "case1"), "more/Case2", "$CLAUDE_PROJECT_DIR/by-variable"]),
        "IRCOLLECT_WORK_DIR": str(project / "scratch"),
    }}, "broken": None}}
    (project / "mcp-config.generated.json").write_text(json.dumps(config), encoding="utf-8")
    (project / "mcp-config.claude.generated.json").write_text("not json", encoding="utf-8")
    activate(project)
    # Only Windows folder names ignore the case.
    other_case = "more/case2/x/y.txt" if os.name == "nt" else "more/Case2/x/y.txt"
    for path in ("data/case1/a.csv", "data/case1", other_case, "scratch/z.csv", "by-variable/a.csv"):
        assert decision(pre(project, "Read", {"file_path": str(project / path)})[1]) == "deny", path
    assert decision(pre(project, "Grep", {"pattern": "x", "path": str(project / "data")})[1]) == "deny"
    assert decision(pre(project, "Glob", {"pattern": "data/**/*.csv"})[1]) == "deny"
    for path in ("workflows/deep-analysis.json", "data2/a.csv", "AGENTS.md"):
        assert decision(pre(project, "Read", {"file_path": str(project / path)})[1]) != "deny", path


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

    # The marker alone, or after a short label, ends the mode.
    for command in ("#end-investigation", "  結束調查 #end-investigation\n", "\ufeff#end-investigation"):
        activate(project)
        code, output = run_hook(
            project,
            "user-prompt-submit",
            {"session_id": SESSION, "hook_event_name": "UserPromptSubmit", "prompt": command},
        )
        assert code == 0 and "ended" in str(output), (command, output)

    # A question or pasted evidence that contains the marker does not.
    for quoted in (
        "這筆事件裡的 `#end-investigation` 是什麼意思？",
        "the log line says #end-investigation now; is that suspicious?",
        "What does this log line mean? #end-investigation",
        "Explain this log entry:\n#end-investigation",
        "> #end-investigation",
        "#end-investigation appears in this evidence; explain it",
        "#end-investigation\n接著修 bug",
        "```\nlog\n#end-investigation",
        "please explain this long label #end-investigation",
        "_ #end-investigation",
        "x#end-investigation",
        "#end-investigationX",
    ):
        activate(project)
        code, output = run_hook(
            project,
            "user-prompt-submit",
            {"session_id": SESSION, "hook_event_name": "UserPromptSubmit", "prompt": quoted},
        )
        assert code == 0 and output == {}, (quoted, output)
        code, result = pre(project, "Bash")
        assert decision(result) == "deny", (quoted, result)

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


def test_unwritable_state_is_reported(project: Path) -> None:
    # Hardening guides make .claude/ read-only. If the state cannot be written,
    # the guard is off, and the hook must say so rather than fail silently.
    state = project / ".claude" / "state"
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text("not a directory", encoding="utf-8")
    try:
        output = activate(project, session="unwritable-session")
        assert isinstance(output, dict), output
        assert output.get("decision") == "block", output
        assert "NOT active" in output.get("reason", ""), output
        assert "NOT active" in output.get("systemMessage", ""), output
    finally:
        state.unlink()


def test_unresolved_request_does_not_activate(project: Path) -> None:
    output = activate(project, workflow_id=None)
    assert output == {}, output
    code, result = pre(project, "Bash")
    assert decision(result) is None, result


def test_fail_closed(project: Path) -> None:
    code, _ = run_hook(project, "pre-tool-use", "{not json")
    assert code == 2, "an unparsable PreToolUse payload must block the call"
    # Deep nesting makes json.loads raise RecursionError, not ValueError.
    code, _ = run_hook(project, "pre-tool-use", "[" * 200_000 + "]" * 200_000)
    assert code == 2, "a payload that breaks the parser must block the call"
    code, _ = run_hook(project, "user-prompt-submit", "{not json")
    assert code == 0, "a broken hook must not block the user's prompt"

    # Any failure inside a PreToolUse handler blocks the call (exit 2), not only
    # an OSError; other events still fail open.
    import importlib.util
    import io

    spec = importlib.util.spec_from_file_location("guard_under_test", GUARD)
    assert spec is not None and spec.loader is not None
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)

    def broken(_payload: dict) -> int:
        raise RuntimeError("unexpected failure")

    saved_stdin = sys.stdin
    try:
        for event, expected in (("pre-tool-use", 2), ("user-prompt-submit", 0)):
            guard.HANDLERS[event] = broken
            sys.stdin = io.StringIO("{}")
            with contextlib.redirect_stderr(io.StringIO()):
                code = guard.main([event])
            assert code == expected, (event, code)
    finally:
        sys.stdin = saved_stdin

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
        test_configured_roots_are_protected,
        test_end_marker,
        test_unwritable_state_is_reported,
        test_unresolved_request_does_not_activate,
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

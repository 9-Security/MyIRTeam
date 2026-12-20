# Local Forensic MCP Server

English | [繁體中文](README.zh-TW.md)

> This English version is authoritative. Update both versions together
> (`tests/test_translations.py` checks that they agree).

A standalone stdio MCP server that does not depend on any AI runtime. AGY,
Claude, Codex, Cursor, or a custom agent can register it directly; it does not
read `.agents/` and does not rely on slash commands. For the shared workflows see
[`../AI_AGENT_GUIDE.md`](../AI_AGENT_GUIDE.md).

## Runtime

- Windows 10/11 or Windows Server
- Python 3.11+
- PowerShell 5.1+ or PowerShell 7+
- `python -m pip install --require-hashes --only-binary=:all: -r requirements.lock.txt` (from the project root)

## Register with any MCP client

Prefer running `python portable_setup.py` in the project root and using the
generated client configuration. The relative-path example below suits clients
whose working directory is the project root; for the full example see
[`../mcp-config.example.json`](../mcp-config.example.json).

```json
{
  "mcpServers": {
    "local-forensic": {
      "command": "python",
      "args": ["-B", "-E", "portable_mcp.py", "local-forensic"],
      "env": { "PYTHONUTF8": "1", "PYTHONUNBUFFERED": "1" }
    }
  }
}
```

## Code layout

| Location | Contents |
|---|---|
| `autoruns_mcp.py` | The MCP tool layer, Evidence Envelope responses, and every function that locates or runs an external program (`run_sysinternals_tool`, `run_powershell_json`, `find_powershell`, `collect_event_log_internal`) |
| `local_forensic/powershell_scripts.py` | The fixed PowerShell script each tool runs (raw strings; input arrives only through `FORENSIC_*` environment variables, never by string interpolation) |
| `local_forensic/validation.py` | Tool argument validation and PowerShell result normalization |
| `local_forensic/limits.py` | Input limits, Autoruns categories / views, allowed event channels |
| `local_forensic/paging.py` | Size limit of responses and the in-memory snapshots behind `read_live_snapshot` |
| `local_forensic/common.py` | Host identity, time, output decoding, hashing |

`autoruns_mcp.py` re-exports the submodule names; at runtime only the `run_*`
functions should be replaced. Put new functions that run external programs in
`autoruns_mcp.py`, and new PowerShell scripts in `powershell_scripts.py`.

## Autoruns / process tools

- `get_forensic_context`
- `collect_autoruns` (`view="full"` raw output; `view="summary"` summary plus snapshot)
- `read_autoruns_snapshot` (pages the same snapshot without collecting again)
- `read_live_snapshot` (reads the rows that a large response of another live tool left out, without collecting again)
- `check_file_signatures`
- `check_file_signatures_batch`
- `list_running_processes`
- `build_process_tree_snapshot`
- `list_network_connections`
- `list_loaded_dlls`
- `list_open_handles`

## Windows IR tools

- `collect_event_log_events`
- `collect_ir_event_bundle`
- `list_services`
- `list_scheduled_tasks`
- `list_wmi_subscriptions`
- `collect_defender_context`
- `list_local_users_and_admins`
- `collect_network_context`
- `get_file_metadata`
- `get_external_tool_inventory`

The MCP server only performs read-only, argument-bounded, deterministic
collection and packaging; it does not classify risk, determine causes, or write
reports. Callers must keep tool errors and insufficient privileges as evidence
limitations; they must never be read as the activity not having happened.

Run the MCP client as administrator for a complete live investigation. Without
elevation Windows leaves out rows without an error, for example part of the
scheduled tasks, the DNS cache, and the open handles of other accounts'
processes; the affected results carry the limitation `NOT_ELEVATED`. The
`Security` event log cannot be read at all then, and its query is reported as
failed.

`list_open_handles` takes a PID or a part of an open object's name, such as a file path; a
process name does not select a process. Without elevation a name search can take minutes,
because Handle waits for every pipe that a process is reading from. A PID is fast.

All tools default to `response_format="evidence_v1"`, which returns the MyIRTeam
Evidence Envelope; an unknown format is refused before the tool runs, with
`UNSUPPORTED_RESPONSE_FORMAT` and the allowed values. `response_format="legacy"`
is off by default and serves only as temporary compatibility for old clients
when the operator sets `MYIRTEAM_LEGACY_RESPONSE_FORMAT=on`.

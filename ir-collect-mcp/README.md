# ir-collect MCP server

A standalone, **AI-agent-agnostic** MCP server that wraps IR_Collect's *offline* analysis
engine and exposes it as read-only MCP tools any client can use (Claude Code, Codex,
Cursor, MyIRTeam/AGY, ...). Full design: [`DESIGN.md`](DESIGN.md).

No AGY files or role system are required. Generic workflow and machine-readable
capability discovery are available in [`../AI_AGENT_GUIDE.md`](../AI_AGENT_GUIDE.md)
and [`../agent-manifest.json`](../agent-manifest.json).

**Read-only analysis tools:** `get_ircollect_info`, `analyze_artifact_folder`,
`analyze_triage_zip`, `ingest_analysis_report`, `correlate_hosts`, `expand_investigation_graph`.
**Gated live-collection tool (opt-in, off by default):** `collect_triage_package`.

Every tool uses `response_format="evidence_v1"` by default for the shared MyIRTeam
Evidence Envelope. Existing integrations may explicitly request
`response_format="legacy"` as a compatibility mode. The
envelope carries a snapshot ID, transport status, errors, limitations, and the
original IR_Collect provenance without turning Guided Hunt leads into verdicts.
Every engine-backed operation re-hashes `IR_Collect.exe` immediately before use and
rejects execution when the trusted pin is absent or does not match.

## Requirements

- Python 3.10+ and the `mcp` package (`pip install -r requirements.txt`).
- Engine-backed folder／ZIP analysis requires a separately installed
  `External Tools/IR_Collect/IR_Collect.exe` (Windows / .NET Framework 4.5+), or
  an explicitly configured replacement with a SHA-256 pin. Pure
  `ingest_analysis_report` works without the executable. The executable is not
  included in the public source repository.

## Configuration (environment variables)

| Variable | Purpose | Example |
|---|---|---|
| `IRCOLLECT_EXE` | Optional replacement path; relative paths use project root | `External Tools/IR_Collect/IR_Collect.exe` |
| `IRCOLLECT_EVIDENCE_ROOTS` | Allowlisted roots; relative paths use project root (`os.pathsep`-separated) | `evidence;cases` |
| `IRCOLLECT_WORK_DIR` | Scratch dir for copies + out.json | `%TEMP%\ir-collect-mcp` |
| `IRCOLLECT_EXPECTED_SHA256` | Required integrity pin for an overridden exe; the default path has a built-in pin | `5c00...` |
| `IRCOLLECT_ANALYZE_TIMEOUT` | Subprocess timeout for analysis (seconds) | `300` |
| `IRCOLLECT_ALLOW_COLLECTION` | Opt-in gate for the live-collection tool (off unless truthy) | `1` |
| `IRCOLLECT_COLLECT_DIR` | Output dir for collected ZIPs; relative paths use project root | `collections` |
| `IRCOLLECT_COLLECT_TIMEOUT` | Subprocess timeout for collection (seconds) | `1800` |
| `IRCOLLECT_MAX_ZIP_BYTES` | Maximum source ZIP size accepted by offline analysis | `8589934592` |
| `IRCOLLECT_MAX_ZIP_MEMBER_BYTES` | Maximum declared and streamed size of one ZIP member | `4294967296` |
| `IRCOLLECT_MAX_ZIP_TOTAL_BYTES` | Maximum total declared and streamed extraction size | `17179869184` |

Analysis tools **refuse every path** until `IRCOLLECT_EVIDENCE_ROOTS` is set — a safe default.

### Live collection (`collect_triage_package`) — gated, high-impact

Running `IR_Collect.exe -c` is a **live-response** action: it reads live artifacts and
writes a triage ZIP **on the host** (not zero-footprint), takes minutes, and needs
elevation for full coverage ($MFT / registry hives / SRUM). It is **double-gated** and
**never part of any default flow**:

1. **Deployment gate** — disabled unless `IRCOLLECT_ALLOW_COLLECTION=1` (absent in the
   shipped MyIRTeam config, so it is OFF there by default).
2. **Invocation gate** — the caller must pass `acknowledge_live_response=true`.

Both must hold or the tool returns a clear error and does nothing. To test the real path,
run it consciously from an elevated shell via `tests/e2e_collect_manual.py` (see its header).
Prefer analyzing an already-collected folder with `analyze_artifact_folder` instead.

## Register (any MCP client)

```json
{
  "mcpServers": {
    "ir-collect": {
      "command": "python",
      "args": ["portable_mcp.py", "ir-collect"],
      "env": {
        "PYTHONUTF8": "1",
        "PYTHONUNBUFFERED": "1",
        "IRCOLLECT_EVIDENCE_ROOTS": "evidence"
      }
    }
  }
}
```

Analysis tools **refuse every path** until `IRCOLLECT_EVIDENCE_ROOTS` is set — a safe default.

## Consumers

The server API is **AI-agnostic** and every tool docstring carries its capability and
safety contract. For consistent MyIRTeam intent routing and orchestration, clients also
load [`../BOOTSTRAP.md`](../BOOTSTRAP.md) or call
`myirteam-core/get_bootstrap_instructions`, then use the machine-readable workflow:

- **Claude Code / Claude Desktop** — use the relative block above when the client starts from the project root, or import the output of `portable_setup.py`.
  Then: `get_ircollect_info()` → `analyze_artifact_folder("evidence\\host1")`.
- **Codex / Cursor** — register the same server in the client's MCP settings; all declared
  tools appear automatically (six read-only analysis tools plus one gated collection tool).
- **MyIRTeam / AGY** — `portable_setup.py --client agy` generates the current-path
  registration; `.agents/mcp_config.json` is the adapter example. After separately
  obtaining an authorized build, place `IR_Collect.exe` at `External Tools/IR_Collect/`.
  The `/deep-analysis <folder-or-zip-or-report>` alias drives the same runtime-neutral
  workflow; report ingestion does not require or execute `IR_Collect.exe`.
  Set `IRCOLLECT_EVIDENCE_ROOTS` to the evidence location before use.

All six analysis tools are read-only vs a live host and return provenance (`tool_version`,
`evidence_digest`). `analyze_triage_zip` preflights path safety, case-collisions,
symlinks, encryption, member count, size, and compression ratio, then streams only
validated members to its private work directory and records source ZIP SHA-256 before
and after. Guided Hunt matches retain engine facts but are explicitly marked
`UNCONFIRMED` and as requiring correlation; they remain **leads, not verdicts**.

## Tests

```powershell
python ir-collect-mcp/tests/test_ircollect_helpers.py     # helper unit tests (no exe)
python ir-collect-mcp/tests/e2e_sample_case.py            # installed tool E2E; SKIP when absent
```

When the separately installed executable is available, the end-to-end test drives the pinned `IR_Collect.exe` over an anonymous
synthetic folder and ZIP. When the optional richer fixture exists at
`ir-collect-mcp/tests/fixtures/sample-case/`, it additionally asserts Guided Hunt,
cross-host correlation, and graph drift guards. Override it with `IRCOLLECT_SAMPLE_CASE`;
override the executable with `IRCOLLECT_EXE` only when intentionally testing a
separately pinned build.

## Notes

- The six analysis tools are read-only versus a live host and never collect. The separate
  `collect_triage_package` tool is host-changing, double-gated, off by default, and absent
  from automatic workflows. Guided Hunt matches are **leads, not verdicts**.
- IR_Collect.exe is a WinForms *winexe* — its stdout is unreliable headless, so the server
  always reads the out.json file, never stdout.
- `-analyze` writes derived CSVs into the folder, so `analyze_artifact_folder` copies the
  folder first (`work_on_copy=True`) with symlink/junction rejection and never mutates
  the original evidence.
- A nonzero `fact_count` with empty source/entity count maps is reported as
  `coverage_reporting=UNAVAILABLE`, not as evidence that the artifacts were absent.

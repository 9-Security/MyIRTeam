# `ir-collect` MCP Server — Implementation Design (v1)

English | [繁體中文](DESIGN.zh-TW.md)

> This English version is authoritative. Update both versions together
> (`tests/test_translations.py` checks that they agree).

**Status**: M1–M3 are implemented and verified end to end (see `server.py` and `tests/`).
**Audience**: anyone, person or AI, who will consume this server, and its implementers.
**Date baseline**: 2026-07-20.

> **Design record.** This document records the v1 design. Changes since then: every tool returns the shared Evidence Envelope (`response_format="evidence_v1"`) by default; `analyze_triage_zip` and the gated `collect_triage_package` were added; IR_Collect is registered in `External Tools/external_tools_manifest.json`; and the engine runs only with a matching SHA-256 pin: a mismatch is refused, and so is a missing pin (a custom `IRCOLLECT_EXE` without `IRCOLLECT_EXPECTED_SHA256`), replacing the refuse-or-warn option in §6; the check runs inside `run_ircollect`, which holds the executable locked against writers on Windows while it runs. For the current tool surface and configuration, [`README.md`](README.md) is authoritative.

---

## 1. Goals and scope

Wrap **IR_Collect's offline analysis engine** (`-analyze` / `-correlate` / `-graph` / `-version`) in a
**standalone, AI-agnostic** MCP server named `ir-collect`, so that **any** MCP client
(Claude Code, Codex, Cursor, Claude Desktop, and MyIRTeam/AGY) can:

1. **Use the tools** — call MCP to run IR_Collect analysis on "an already-collected artifact folder" and get
   validated facts + Guided Hunt ATT&CK leads + cross-host correlation + an investigation graph.
2. **Treat the LOG as a source** — ingest an existing IR_Collect JSON output
   (`summary_v3` / `correlation_v1` / `graph_v1`) as one of the evidence streams.

### Explicit non-goals (v1)

- **Live collection is off by default and opt-in only** (`collect_triage_package` wraps `9SEC_EvidW.exe -c`). Collection is high-impact,
  needs admin, and changes the host (not a zero footprint), so it sits behind **three gates** (deployment switch, call confirmation, MCP elicitation human approval) and never enters an automatic flow; the default path is still analyzing
  an already-collected folder (see the "Collection (gated)" milestone).
- **No verdicts.** Guided Hunt hits are "leads, not verdicts", passed through as they are; classification and conclusions belong to the calling AI.
- **No automatic download / update** of 9SEC_EvidW.exe or any tool.
- **No changes** to IR_Collect's source; the only integration surface is its CLI + stable JSON schemas.
- **No dependency on AGY.** This server does not read `AGENTS.md` and does not rely on the `.agents` role system; AGY is only one of many consumers.

---

## 2. Why "an MCP wrapper" and not "the AI calls the exe directly"

Two independent reasons lead to the same conclusion:

1. **MyIRTeam's shared evidence boundary** (`BOOTSTRAP.md` and `AI_AGENT_GUIDE.md`) forbids any caller
   from bypassing MCP with Bash/PowerShell/Python. For any AI agent to use IR_Collect compliantly,
   the only path is to make it an MCP tool.
2. **The AI-agnostic requirement.** If every AI shelled out to the exe on its own, each would have to handle: unreliable winexe stdout,
   derived CSV writes, path allowlists, output limits, schema validation, and integrity checks. **Consolidating these into one server**
   gives every client consistent, safe, structured results.

**Integration surface = IR_Collect's stable JSON schemas** (v0.24.1 formalized `docs/schemas/*.schema.json`;
v0.24.2 adds `tool_version` and `evidence_digest`). The two repositories stay decoupled: the server knows only the CLI + JSON contract
and never touches the C# source.

### How IR_Collect maps onto MyIRTeam's collection discipline (a natural fit)

| MyIRTeam discipline | IR_Collect today |
|---|---|
| Schema Version | `export_schema` = `summary_v3` / `correlation_v1` / `graph_v1` |
| Integrity (SHA-256) | Every output carries `evidence_digest` + a per-file `evidence[]` SHA-256 manifest |
| Tool identity | Every output carries `tool_name` / `tool_version` (`-version` reports it) |
| Output limits | Analysis output is already bounded (fact_samples ≤100, graph node/edge caps, and so on) |
| Detection ≠ determination | Guided Hunt describes itself as "explainable leads derived from facts, not verdicts" |

---

## 3. Architecture and topology

```text
  Any MCP client (Claude Code / Codex / Cursor / AGY)
        │  MCP (stdio, JSON-RPC)
        ▼
  ir-collect MCP server  (Python, MCP SDK v2)   ← what this document produces
        │  subprocess (reusing the existing run/decode mechanism of autoruns_mcp.py)
        ▼
  9SEC_EvidW.exe  -analyze/-correlate/-graph  <work_dir>\out.json
        │  (winexe: stdout is unreliable → the server always reads the out.json file)
        ▼
  out.json (summary_v3 / correlation_v1 / graph_v1)
        │  validation + truncation to limits + provenance attached
        ▼
  Structured MCP response → the calling AI reasons over it
```

- **Standalone server** (topology decision: a new `ir-collect` server, not merged into `local-forensic`). Reason: the C#/.NET engine
  and the Python Sysinternals wrapper have different responsibilities; standalone, they can be versioned and tested separately and split into their own repositories.
  To any AI it is still just "one more set of MCP tools"; the evidence boundary does not change.
- **How MyIRTeam consumes it**: add it as a second server in `mcp_config.json` (see §7), so AGY has both
  the `local-forensic` and `ir-collect` tool sets. **The server itself does not know AGY exists.**

---

## 4. Tool surface (v1)

Following the `autoruns_mcp.py` conventions: structured `dict[str, Any]` returns with `schema_version` / `collected_at_utc`;
failures return a dict with an `error` field (no exceptions thrown). Every tool is **read-only towards the live host** (it reads only artifact folders / JSON).

### 4.1 `get_ircollect_info()`

A preflight tool modeled on `get_external_tool_inventory` / `get_forensic_context`.

```python
@mcp.tool()
def get_ircollect_info() -> dict[str, Any]:
    """Report the wrapped 9SEC_EvidW.exe: path, version, SHA-256, integrity vs
    manifest, and the output schemas this server understands. Call first to
    confirm the engine is present and trusted before analysis."""
```

**Returns**
```jsonc
{
  "schema_version": "1.0",
  "collected_at_utc": "2026-07-20T...Z",
  "exe": { "path": "...\\9SEC_EvidW.exe", "exists": true, "size_bytes": 891904,
           "sha256": "5c00...", "file_version": "0.32.0.0" },
  "reported": { "tool_name": "9SEC Evidence Workbench", "tool_version": "0.32.0" },  // from -version when readable, otherwise file_version
  "supported_schemas": ["summary_v3", "correlation_v1", "graph_v1"],
  "integrity": { "expected_sha256": "5c00...", "match": true },        // compared with the manifest
  "evidence_roots": ["<project-root>\\evidence"],                       // relative settings resolve from the project root
  "notes": []
}
```

### 4.2 `analyze_artifact_folder(folder_path, work_on_copy=True)`  ← flagship tool

```python
@mcp.tool()
def analyze_artifact_folder(folder_path: str, work_on_copy: bool = True) -> dict[str, Any]:
    """Run IR_Collect offline analysis on an already-collected artifact folder
    (an unzipped IR_Collect case or a UAC collection) and return validated facts
    plus ATT&CK-mapped Guided Hunt leads, with input_layout classified from file
    names. Never touches a live host. Guided Hunt matches are investigative LEADS,
    not verdicts."""
```

**CLI mapping**: `9SEC_EvidW.exe -analyze <work_folder> <work_dir>\summary.json` → read `summary.json`.

**Returns (a trimmed `summary_v3`)**
```jsonc
{
  "schema_version": "1.0",
  "collected_at_utc": "...",
  "provenance": { "tool_name": "9SEC Evidence Workbench", "tool_version": "0.32.0",
                  "export_schema": "summary_v3", "evidence_digest": "...",
                  "analyzed_copy": true, "source_folder": "...", "exit_code": 0 },
  "host": "WKSTN-07",
  "fact_count": 12,
  "fact_source_counts": { "BAM": 2, "Amcache": 3, "Autorun": 2, "NetworkResource": 2, "EventLog:Security": 2, "...": 0 },
  "entity_type_counts": { "Path": 6, "Hash": 2, "User": 4, "...": 0 },
  "guided_hunt": {
    "rule_matches": [
      { "id": "GH-EXEC-SUSPATH-001", "severity": "High", "attack_technique_id": "T1204",
        "attack_technique_name": "User Execution", "title": "...", "summary": "...",
        "evidence": ["2025-03-14T09:12:33 | BAM/Executed | path=C:\\Users\\jdoe\\AppData\\Local\\Temp\\invoice_update.exe", "..."] },
      { "id": "GH-LOGCLEAR-001", "severity": "High", "attack_technique_id": "T1070.001", "...": "..." }
    ],
    "hypothesis_templates": [ { "id": "GH-HYP-EXEC-SUSPATH", "question": "...", "why": "..." } ]
  },
  "parser_notes": ["..."],
  "load_warnings": ["..."],
  "evidence_manifest_count": 8,
  "disclaimer": "Guided Hunt rule matches are explainable leads derived from facts, not verdicts."
}
```

**Limits**: every `rule_matches` entry is kept, but each `evidence` has ≤ N lines (IR_Collect already caps it at 5–8); `fact_samples` is dropped
(too large; a separate tool if needed); `fact_source_counts` / `entity_type_counts` keep only non-zero entries; if the whole response exceeds the byte limit
it is truncated and marked `"truncated": true`.

### 4.3 `ingest_analysis_report(report_path)`  ← "the LOG as a source"

```python
@mcp.tool()
def ingest_analysis_report(report_path: str) -> dict[str, Any]:
    """Ingest an existing IR_Collect JSON output (summary_v3 / correlation_v1 /
    graph_v1) produced elsewhere, as one evidence source. Detects the schema,
    validates required fields, caps size, and returns it normalized. Does not run
    the engine — pure read of an existing report."""
```

- Read the file → dispatch on `export_schema` → validate the required fields (against the required lists in `docs/schemas/*.schema.json`)
  → apply the same limits as 4.2/4.4/4.5 → return. An unrecognized schema returns `error`.

### 4.4 `correlate_hosts(folder_paths, work_on_copy=True)`

```python
@mcp.tool()
def correlate_hosts(folder_paths: list[str], work_on_copy: bool = True) -> dict[str, Any]:
    """Cross-host shared-entity + temporal correlation over >=2 artifact folders."""
```

**CLI**: `9SEC_EvidW.exe -correlate <work_dir>\corr.json <folderA> <folderB> [...]` → read `corr.json`.
**Note**: the `-correlate` CLI takes no entity-types argument and always uses the default set Path/Hash/User/IP/AppId, so this tool **does not expose** `entity_types` (the actual CLI wins over early drafts). **Returns** a trimmed `correlation_v1` (the top N of `shared_entities` /
`temporal_correlations`, with the hosts of each item; with provenance).

### 4.5 `expand_investigation_graph(seed_type, seed_value, max_depth, folder_paths, work_on_copy=True)`

```python
@mcp.tool()
def expand_investigation_graph(seed_type: str, seed_value: str, max_depth: int,
                               folder_paths: list[str], work_on_copy: bool = True) -> dict[str, Any]:
    """Multi-hop investigation graph expanded from a seed entity across folders."""
```

**CLI**: `9SEC_EvidW.exe -graph <seed_type> <seed_value> <max_depth> <work_dir>\graph.json <folderA> [...]`.
`max_depth` is validated to 1–4. **Returns** a trimmed `graph_v1` (nodes/edges capped; with depth and hosts; provenance).

---

## 5. Two IR_Collect behaviours that must be handled (key implementation details)

### 5.1 winexe → **stdout is unreliable; always read the out file**

9SEC_EvidW.exe is a WinForms/.NET Framework winexe (GUI subsystem). Run headless, its console output is delayed / flushed late,
**but the given out.json is always written**. So every tool **must** pass an explicit out path and read that file, and **never** parse stdout.
stdout is used only to judge the exit code / capture error messages.

### 5.2 `-analyze` **writes derived CSVs** inside the folder (it is not purely read-only)

So that foreign triage output can also produce facts, `LoadCaseFromFolder` writes inside the folder:
- `amcache_files.csv` / `shimcache_entries.csv` / `srum_*.csv` derived from raw hives (if they do not exist);
- `*_filtered.csv` rebuilt from `.evtx`.

This affects forensic integrity. Design countermeasure: **`work_on_copy` defaults to `True`** — the server first uses `shutil.copytree` to copy the input into
a temporary folder under `IRCOLLECT_WORK_DIR` and analyzes the **copy**, leaving the original evidence folder untouched. `provenance.analyzed_copy` reports this honestly.
Escape hatch: `work_on_copy=False` (when copying a large `$MFT` is costly), but the response carries a warning that derived CSVs may have been written into the original folder. It also skips the link checks of the safe copy, so the server refuses it unless the operator sets `IRCOLLECT_ALLOW_IN_PLACE=1`; a model cannot choose it alone.

### 5.3 Privileges

- Analyzing **a folder that already contains CSVs** (including this project's `docs/sample-case/`): **no admin needed**.
- Deriving from **raw hives** (SOFTWARE / SYSTEM / NTUSER.DAT / UsrClass.dat / SAM / Amcache.hve): since engine v0.32.0 a built-in
  read-only hive reader does this **without elevation**, replaying `.LOG1`/`.LOG2` in memory. `reg load` on a copy (elevation) is only a
  fallback when that reader fails. A dirty SRUDB.dat is recovered with `esentutl` on a private copy. When a source cannot be read,
  IR_Collect degrades gracefully and flags it in `load_warnings` — the server passes it through as is and does not treat it as an error
  (tool failure ≠ no evidence).

---

## 6. Security and boundaries

- **Path allowlist**: `folder_path` / `report_path` / `folder_paths[]` must be under the roots configured in `IRCOLLECT_EVIDENCE_ROOTS`
  (prefix comparison after `Path.resolve()`, blocking `..` traversal). Otherwise `error` is returned. This keeps the tool from becoming an arbitrary file reader.
- **No network**, **no automatic downloads**.
- **Writes only** to `IRCOLLECT_WORK_DIR` (out.json + the optional copy). Temporary files are cleaned up after analysis (they can be kept for audit).
- **subprocess timeout**: analyze can take tens of seconds on a large `$MFT`/SRUM → a longer, configurable default timeout; a timeout returns a structured error.
- **Output limits**: every tool applies byte / item limits and marks `truncated` when exceeded.
- **Integrity**: before running, `sha256_file` is compared with the manifest's `expected_sha256`; on a mismatch `integrity.match=false`, configurable to
  refuse to run or only warn.
- **Untrusted input**: artifact folders may come from the victim host. The server executes nothing in them and only hands them to IR_Collect to parse
  (IR_Collect itself is hardened against malformed input, for example Prefetch limits / bounds checks).

---

## 7. Configuration and deployment

### 7.1 Placing 9SEC_EvidW.exe (following the External Tools discipline)

Put it at a fixed path as a build artifact and record its SHA-256 (in neither repository). Recommended: add an entry to
`external_tools_manifest.json`:
```jsonc
{
  "name": "IR_Collect",
  "stable_relative_path": "External Tools/IR_Collect/9SEC_EvidW.exe",
  "version": "0.32.0",
  "sha256": "<actual value>",
  "source": "9-Security/IR_Collect GitHub Releases (self-signed)"
}
```

### 7.2 Environment variables

| Variable | Purpose | Example |
|---|---|---|
| `IRCOLLECT_EXE` | Path to 9SEC_EvidW.exe | `External Tools/IR_Collect/9SEC_EvidW.exe` |
| `IRCOLLECT_EVIDENCE_ROOTS` | Roots allowed for analysis (`os.pathsep`-separated; relative to the project root) | `evidence;cases` |
| `IRCOLLECT_WORK_DIR` | Temporary copies / out.json | `%TEMP%\ir-collect-mcp` |
| `IRCOLLECT_EXPECTED_SHA256` | Expected integrity value (or read from the manifest) | `5c00...` |

### 7.3 mcp_config.json — any client (standalone)

```json
{
  "mcpServers": {
    "ir-collect": {
      "command": "python",
      "args": ["-B", "-E", "portable_mcp.py", "ir-collect"],
      "env": { "PYTHONUTF8": "1", "PYTHONUNBUFFERED": "1",
               "IRCOLLECT_EVIDENCE_ROOTS": "evidence" }
    }
  }
}
```

### 7.4 Side by side in MyIRTeam (AGY has both tool sets)

Add `ir-collect` to MyIRTeam's `.agents/mcp_config.json` (alongside `local-forensic`). AGY's
evidence boundary ("only MCP tools may be used") covers the new server automatically, with no change to the boundary semantics in `AGENTS.md`.

---

## 8. AI-agnostic consumption

**Core principle: the tool docstring is the contract.** A generic client does not read AGENTS.md, so every tool's description must carry its own
semantics (read-only, leads-not-verdicts, schema meaning, argument limits). Responses give both a human-readable summary and machine fields.

- **Claude Code / Cursor / Codex / Claude Desktop**: register `ir-collect` in their own MCP configuration, then
  `get_ircollect_info()` → `analyze_artifact_folder("evidence\\host1")`.
- **MyIRTeam / AGY**: once the server is added, *optionally* add a thin skill `deep-artifact-analysis.md` that teaches AGY
  when to call it (when there is a triage folder / deep artifacts) and how to fold Guided Hunt leads into @shar correlation and the senior investigator's counter-evidence review
  (**never as verdicts**). This skill belongs to MyIRTeam, not to the server — the server stays fully usable by other AIs.

---

## 9. Test strategy

- **Deterministic end-to-end fixture**: use IR_Collect's `docs/sample-case/` directly (synthetic, zero real evidence).
  - `analyze_artifact_folder(sample-case/WKSTN-07)` must return 4 rules
    (`GH-EXEC-SUSPATH-001` / `GH-AUTORUN-001` / `GH-SMB-001` / `GH-LOGCLEAR-001`);
  - `FILE-SRV01` must return 2 (`GH-EXEC-SUSPATH-001` / `GH-LOGCLEAR-001`);
  - `correlate_hosts([WKSTN-07, FILE-SRV01])` must show the shared Hash `a94a8fe5...`.
  - This is a reproducible integration test across AIs that needs no real host (IR_Collect uses the same fixture as a drift guard, so both sides stay aligned).
- **Helper unit tests** (no exe, modeled on `tests/test_mcp_helpers.py`): path allowlist, `..` traversal, truncation to limits,
  schema detection / validation, integrity comparison.
- **Static validation** (modeled on `tests/static_validate.py`): Python syntax, tool signatures, docstrings present.
- **Platform**: the exe is Windows/.NET Framework → integration tests run on Windows; helper / static tests are cross-platform (CI).

---

## 10. Milestones

| Milestone | Content | Status |
|---|---|---|
| **M1 skeleton + flagship** | `server.py` (FastMCP), `get_ircollect_info`, `analyze_artifact_folder`, path allowlist, `work_on_copy`, reading the out file, sample-case integration test | ✅ Done |
| **M2 remaining tools** | `ingest_analysis_report`, `correlate_hosts`, `expand_investigation_graph` + their limits / validation | ✅ Done |
| **M3 ecosystem integration** | External Tools manifest registration + SHA-256, 9SEC_EvidW.exe at a fixed path, MyIRTeam `mcp_config.json` with `ir-collect` side by side, `deep-artifact-analysis` skill + `/deep-analysis` workflow / entry point, AGENTS.md boundary alignment, Claude/Codex/Cursor usage notes | ✅ Done |
| **Collection (gated)** | `collect_triage_package` (`-c`) — three gates (`IRCOLLECT_ALLOW_COLLECTION=1` deployment switch + `acknowledge_live_response=true` call confirmation + MCP elicitation human approval, fail closed), off by default, never in an automatic flow, outputs a ZIP + SHA-256; real collection is triggered by hand with `tests/e2e_collect_manual.py` | ✅ Done |

---

## 11. Open questions and risks

1. **Where the server code lives** (recommended: its own folder `ir-collect-mcp/`, which can later become a separate repository; decoupled from both MyIRTeam and IR_Collect).
2. **Distributing 9SEC_EvidW.exe**: a build artifact at a fixed path + SHA-256 (the External Tools process). **Version / schema alignment**:
   the server records the schema versions it understands; if the exe emits a newer schema version → warn rather than crash.
3. **Windows-only exe (host requirement)**: the v1 engine executable runs on Windows only, although the offline
   evidence it analyzes can come from Windows hosts or Linux/macOS UAC collections (not macOS unified logs,
   disk images, or memory analysis). Mitigation for non-Windows analysis hosts: a future self-contained .NET
   build of IR_Collect, or on non-Windows the server offers only `ingest_analysis_report` (pure JSON reading,
   no exe needed).
4. **The cost of `work_on_copy` for large folders** ($MFT can reach GBs): the `work_on_copy=False` escape hatch, with a warning.

---

## 12. One-page summary

> Add a **standalone, AI-agnostic** `ir-collect` MCP server that exposes IR_Collect's validated offline analysis engine
> (facts + Guided Hunt ATT&CK leads + cross-host correlation + investigation graph) as a few read-only MCP tools to **any** MCP client.
> The integration surface is IR_Collect's stable JSON schemas (just formalized in that session), and the two repositories are decoupled. Key implementation details: always read the out
> file (winexe stdout is unreliable), analyze a copy by default (so derived CSVs never contaminate evidence), path allowlist, output limits, SHA-256 integrity,
> and Guided Hunt passed through as "leads, not verdicts". Deterministic tests use IR_Collect's `docs/sample-case/` directly. MyIRTeam/AGY is one
> of many consumers, not a dependency.

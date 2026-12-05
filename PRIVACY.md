# Evidence privacy, air-gapped use, and local models

English | [繁體中文](PRIVACY.zh-TW.md)

> This English version is authoritative. Update both versions together
> (`tests/test_translations.py` checks that they agree).

This document describes where forensic evidence stays on the analysis host, what
bounded tool output may enter an AI client's context and reach a language model,
what MyIRTeam does not de-identify, how the servers avoid outbound network use at
runtime, and how to deploy without Internet access or with a local model.

## 1. Where evidence goes

```text
[Evidence files on the analysis host]
        |
        |  read locally (allowlisted roots, work directories)
        v
[MyIRTeam MCP servers: local-forensic, ir-collect, artifact-forensic, myirteam-core]
        |
        |  Evidence Envelope v1 JSON (bounded tool results)
        v
[AI client conversation context: system prompt, user messages, tool results]
        |
        |  provider API (unless the client uses a local model)
        v
[Language model]

On the host alongside evidence files:
  cases/ledger/          chain-of-custody ledger (persists)
  per-call work dirs     parser output and ZIP copies; removed when the tool returns
  Autoruns summaries     in-memory only (`SNAPSHOT_CACHE_SIZE` = 8); not written to disk
```

Evidence files remain on the analysis host. MCP servers read them through
allowlists. Intermediate parser output and ZIP extraction copies exist only for
the duration of a tool call and are deleted afterwards; the ledger under
`cases/ledger/` is what persists by default. The AI client forwards tool results
to its model provider unless you point the client at a local model on the host or
lab network.

**Exception:** `ir-collect` defaults to `work_on_copy=True`. With
`work_on_copy=False`, IR_Collect may write derived CSVs into the source artifact
folder; the tool response warns when that mode is used (`ir-collect-mcp/server.py`).

## 2. What reaches the model, per server

Tables list representative value kinds in **Evidence Envelope v1** tool results.
Bounds come from server code and shared limit modules; defaults are shown where
tools expose parameters.

### myirteam-core

| Tool or group | Value kinds in results | Bounds and notes |
|---|---|---|
| `get_project_capabilities`, `get_bootstrap_instructions`, `get_evidence_schema`, `get_report_template` | Project contract text, manifest metadata, schema and template documents | Reads project files server-side; returns JSON or embedded text, not live host evidence |
| `resolve_investigation_intent` | Route and workflow IDs, policy flags, required and missing input names, execution contract | Uses `user_request` only for keyword routing inside the server; success JSON does not repeat the request text; the MCP client still retains tool-call arguments in context |
| `get_workflow` | Workflow state machine: tool names, phases, gates | One machine-readable workflow from `workflows/` |
| `export_iocs` | Analyst-supplied indicators (hashes, domains, IPv4/IPv6, URLs, file paths, registry paths, emails) | No host reads; values come only from the caller's `iocs` argument |

### local-forensic

| Tool or group | Value kinds in results | Bounds and notes |
|---|---|---|
| `get_forensic_context` | Host identifier, tool versions, configured paths | Environment metadata only |
| `collect_autoruns` (`view="full"`) | Raw Autorunsc TSV: paths, command lines, registry locations, publishers | Full Sysinternals text returned; prefer `view="summary"` and `read_autoruns_snapshot` paging (`CLAUDE.md`) |
| `collect_autoruns` (`view="summary"`), `read_autoruns_snapshot` | Autorun rows: paths, command lines, registry values, image paths | Snapshot parse limit `MAX_SNAPSHOT_ROWS` = 50,000 rows; paging `limit` 1–500 (`MAX_PAGE_LIMIT`) |
| `check_file_signatures`, `check_file_signatures_batch` | Sigcheck text: paths, hashes, publisher strings, signature status | Batch at most `MAX_BATCH_FILES` = 32 paths |
| `list_running_processes` | Process names, PIDs, image paths, command lines, user names | `process_identifiers` optional filter of at most `MAX_IDENTIFIER_COUNT` = 64 names; with no filter, all running processes (no row cap) |
| `list_network_connections` | IP addresses, ports, process names, connection state | Raw Tcpvcon CSV (`-a`, `-c`, `-n`; no VirusTotal switches) |
| `list_loaded_dlls` | Module paths for one process | One `process_identifier` per call |
| `collect_event_log_events`, `collect_ir_event_bundle` | Event fields: accounts, IPs, command lines, registry-style strings in messages | At most `MAX_EVENT_COUNT` = 1,000 events per query; at most `MAX_EVENT_IDS` = 64 IDs |
| `build_process_tree_snapshot` | Parent/child PIDs, paths, command lines | Same process query as `list_running_processes`; optional filter of at most 64 identifiers, otherwise all running processes |
| `list_services` | Service names, binary paths, accounts, start types | At most 500 rows (`Select-Object -First 500`) |
| `list_scheduled_tasks` | Task names, actions, authors, command lines | At most `MAX_TASK_COUNT` = 500 tasks |
| `list_wmi_subscriptions` | WMI filter, consumer, and binding names | Fixed PowerShell JSON |
| `collect_defender_context` | Detection names, paths, users, threat names | `max_detections` default 100, at most 500 per call |
| `list_local_users_and_admins` | Local account and group names | Fixed PowerShell JSON |
| `collect_network_context` | Adapter addresses, routes, DNS cache hostnames, neighbor entries with MAC addresses, proxy settings | `max_entries` default 200, at most 1,000, applied separately to DNS cache, routes, and neighbors |
| `get_file_metadata` | Path, size, timestamps, MD5/SHA-256 | Single allowlisted file |
| `list_open_handles` | Handle table text: paths, process names | `target` at most `MAX_HANDLE_TARGET_LENGTH` = 520 characters |
| `get_external_tool_inventory` | Bundled tool paths, SHA-256 pins from manifest | Reads `External Tools/external_tools_manifest.json` only |

### ir-collect

| Tool or group | Value kinds in results | Bounds and notes |
|---|---|---|
| `get_ircollect_info` | Engine path, SHA-256, version, evidence roots | Contract metadata only |
| `analyze_artifact_folder`, `analyze_triage_zip` | IR_Collect facts, Guided Hunt leads: paths, hashes, accounts, IPs, command lines | Shaped `summary_v3`: at most `MAX_EVIDENCE_PER_RULE` = 8 evidence items per rule, `MAX_NOTES` = 50 notes; ZIP defaults `DEFAULT_MAX_ZIP_BYTES` = 8 GiB, `DEFAULT_MAX_ZIP_MEMBER_BYTES` = 4 GiB, `DEFAULT_MAX_ZIP_TOTAL_BYTES` = 16 GiB, `MAX_ZIP_MEMBERS` = 20,000; `input_layout` markers capped at `MAX_REPORTED_MARKERS` = 20 |
| `ingest_analysis_report` | Normalized engine JSON (`summary_v3`, `correlation_v1`, `graph_v1`) | Full report read server-side; shaping applies the same caps as analysis |
| `correlate_hosts` | Shared entities: paths, hashes, users, IPs, AppIds | At most `MAX_SHARED_ENTITIES` = 100, `MAX_TEMPORAL` = 100 |
| `expand_investigation_graph` | Graph nodes and edges with hosts and depths | `max_depth` 1–`MAX_GRAPH_DEPTH` (4); at most `MAX_NODES` = 300, `MAX_EDGES` = 600 |
| `collect_triage_package` (gated) | Live collection status, output ZIP path, hashes | Host-changing; disabled unless explicitly gated |

### artifact-forensic

| Tool or group | Value kinds in results | Bounds and notes |
|---|---|---|
| `get_artifact_forensic_info` | Analyzer versions, integrity status, configured limits and roots | Contract metadata |
| `inventory_evidence_path` | File paths, sizes, optional SHA-256 | Default `max_files` = 1,000; hard cap `MAX_INVENTORY_FILES` = 5,000; hash budget `MAX_INVENTORY_HASH_BYTES` = 512 MiB |
| `inventory_archive_members` | ZIP member paths, sizes, optional SHA-256 | Default `max_members` = 1,000; `MAX_ARCHIVE_MEMBERS` = 10,000 |
| `inspect_binary_file`, `inspect_archive_member_binary` | Hashes, entropy, format, PE headers, ASCII/UTF-16 strings | Default `max_strings` = 100; cap `MAX_FILE_STRINGS` = 500; file cap `DEFAULT_MAX_FILE_BYTES` = 256 MiB |
| `verify_sha256_manifest` | Manifest paths and SHA-256 lines | Default `max_entries` = 500; cap `MAX_HASH_MANIFEST_ENTRIES` = 1,000 |
| `parse_windows_artifact_with_eztools`, `parse_archive_member_with_eztools` | Registry values, event fields, paths, timestamps, prefetch strings | Default `max_records` = 500; cap `MAX_RECORDS_LIMIT` = 1,000; `MAX_TEXT_FIELD` = 2,000 characters per field |
| `analyze_evtx_with_hayabusa`, `analyze_evtx_archive_member_with_hayabusa` | Event timestamps, rule titles, levels, MITRE tags, usernames, IPs in events | `json-timeline` only; default `max_records` = 500; cap `MAX_RECORDS_LIMIT` = 1,000 |
| `analyze_file_with_capa`, `analyze_archive_member_with_capa` | Capability rule names and namespaces | Default `max_capabilities` = 200; cap `MAX_CAPABILITIES_LIMIT` = 500 |
| `scan_file_with_yara`, `scan_archive_member_with_yara` | Rule names, matched strings, offsets | Default `max_matches` = 200; cap `MAX_YARA_MATCHES_LIMIT` = 1,000; at most `MAX_RULE_FILES` = 64 rule files |

## 3. What MyIRTeam does not send

MyIRTeam does not return whole evidence **files** from disk as attachments. Most
offline tools build intermediate parser CSV or JSONL under a per-call work directory;
**artifact-forensic** deletes that directory when the call finishes, and
**ir-collect** deletes its work copy after analysis. The ledger under
`cases/ledger/` persists; Autoruns summary snapshots live only in the server
process memory (`SNAPSHOT_CACHE_SIZE` = 8).

With `work_on_copy=False`, IR_Collect may leave derived CSVs in the source
artifact folder (see section 1).

Several tools still return **complete textual output** for their scope in the
Evidence Envelope rather than a shaped JSON cap:

- `collect_autoruns` with `view="full"` returns the full Autorunsc TSV;
- `check_file_signatures`, `check_file_signatures_batch`, `list_network_connections`,
  and `list_open_handles` return raw Sysinternals text;
- `list_running_processes` and `build_process_tree_snapshot` return every running
  process when no filter is given (`process_identifiers` is optional, at most
  `MAX_IDENTIFIER_COUNT` = 64 names; there is no row cap on the process list).

For Autoruns, prefer `view="summary"` and page with `read_autoruns_snapshot`, as
`CLAUDE.md` recommends.

MyIRTeam does not redact, pseudonymize, or strip identifiers before returning tool
results.

**Caveat:** the AI client may still read files with its own tools. In Claude Code,
investigation-mode hooks under `.claude/hooks/` (see `CLAUDE.md`) deny Read, Grep,
and Glob under `evidence/`, `cases/`, `collections/`, `reports/`, work
directories, and `External Tools/` during an investigation. Other runtimes need
equivalent permission or sandbox controls (see `DEPLOYMENT_CHECKLIST.md` row 0.2).

## 4. No de-identification

Choose one deployment model:

1. **Cloud model with acceptable terms:** use a provider whose contract, DPA,
   retention policy, and training use allow processing customer evidence such as
   paths, accounts, command lines, and indicators returned by the tools.
2. **Local model:** run an OpenAI-compatible model server on the analysis host or
   the lab network (see section 7).
3. **Fully air-gapped:** no outbound model API; copy dependencies and tools onto
   the host first (see section 6).

## 5. Network behaviour

Facts enforced in code and tests:

- **`bootstrap_tools.py` is the only project component that downloads anything**, and
  only when you pass `--install` with `--accept-licenses` (without `--from-dir`). It
  fetches release archives named in `External Tools/external_tools_manifest.json`
  from `github.com` and GitHub's release-asset hosts, and EZ Tools ZIPs from
  `download.ericzimmermanstools.com` (redirects on that host only). MCP servers
  never download tools.   `bootstrap_tools.py --verify --signatures` may contact
  online certificate revocation services while checking Authenticode signatures.
  MyIRTeam does not rely on that revocation status for EZ Tools install allowlisting;
  manifest `signer_thumbprints`, `revoked_thumbprints`, and optional
  `--trust-thumbprint` are the controls. The external tools' own network behaviour,
  such as Sigcheck's revocation check, is described below.
- **`tests/test_no_network.py` is a static check** (it does not observe live traffic).
  It asserts MCP runtime Python under `core-mcp/`, `mcp-server/`, `ir-collect-mcp/`,
  `artifact-forensic-mcp/`, `myirteam_common/`, and
  `packages/mcp-evidence-ledger/src/` imports no network-client libraries; that
  `local-forensic` PowerShell scripts contain no outbound network cmdlet patterns;
  and that literal argument lists for Sysinternals tools and artifact-forensic
  external tools stay offline (no VirusTotal switches, `--sync`, or `update-rules`
  in string constants).
- **Autorunsc** runs without `-v`, `-vt`, `-vr`, or `-vs`, so it does not query
  VirusTotal (`mcp-server/autoruns_mcp.py`).
- **Sigcheck** runs without `-v`, `-vt`, `-vr`, `-vs`, or `-r`. Without `-r`,
  Sigcheck checks certificate revocation online by default (`mcp-server/autoruns_mcp.py`).
- **Hayabusa** runs `json-timeline` only; `update-rules` does not appear in the artifact-forensic server code.
- **EZ Tools** run without `--sync` in the artifact-forensic server code.
- **YARA-X** runs `scan`; **capa** analyzes locally.
- **IR_Collect** (`9SEC_EvidW.exe`) is invoked only through CLI modes from `ir-collect-mcp`. The IR_Collect GUI optional AI-request and VirusTotal features are not used.
- **Operating-system revocation:** Windows may perform additional online Authenticode
  revocation checks beyond Sigcheck. On an air-gapped host, revocation status may be
  unavailable; read signature output with that limitation.

## 6. Air-gapped deployment

On a connected staging machine:

1. For each requirements file listed in `DEPLOYMENT_CHECKLIST.md` section 2, download wheels for the analysis host's Python version and platform. When the staging machine differs from the analysis host, add `--platform`, `--python-version`, and `--only-binary=:all:` to each `pip download` (example for `win_amd64` and Python 3.11):

```powershell
pip download -r core-mcp\requirements.txt -d wheels
pip download -r mcp-server\requirements.txt -d wheels
pip download -r ir-collect-mcp\requirements.txt -d wheels
pip download -r artifact-forensic-mcp\requirements.txt -d wheels
pip download -r core-mcp\requirements.txt -d wheels --platform win_amd64 --python-version 3.11 --only-binary=:all:
```

2. Obtain external tools from their official sources and verify SHA-256 against
   `External Tools/external_tools_manifest.json`. For Hayabusa, capa, YARA-X, and
   IR_Collect you may instead run
   `python bootstrap_tools.py --install --accept-licenses` on the staging
   machine, or download the same ZIPs and use
   `python bootstrap_tools.py --install --from-dir <folder> --accept-licenses` on either
   host. Use the manifest URL's ZIP file name in that folder (for example
   `EvtxECmd.zip`).

Copy the project tree, wheels directory, and verified tools to the air-gapped
analysis host. On that host:

```powershell
pip install --no-index --find-links wheels -r core-mcp\requirements.txt
pip install --no-index --find-links wheels -r mcp-server\requirements.txt
pip install --no-index --find-links wheels -r ir-collect-mcp\requirements.txt
pip install --no-index --find-links wheels -r artifact-forensic-mcp\requirements.txt
```

No Internet access is required at MCP runtime. Keep ledger anchors outside the
host as described in `DEPLOYMENT_CHECKLIST.md` section 9.

## 7. Local models

An MCP client that can use an OpenAI-compatible HTTP API, and that sends the MCP
tool definitions in a form the local server passes on to the model, can run
MyIRTeam against a local server such as llama.cpp `llama-server` (tested below),
Ollama, or LM Studio (not yet tested).

Requirements:

- **Tool calling** must be reliable for multi-step workflows. For llama.cpp,
  start the server with `--jinja` so tool calls parse correctly.
- **Context per request** must fit the bootstrap text, the selected workflow, and
  growing tool results. Plan for at least **32k tokens** per slot, and 64k is
  recommended; when using `llama-server`, total context `-c` is split across `-np`
  parallel slots. Token counts differ between model tokenizers: the same opening
  request measured 7,741 tokens with one model and 13,438 with another.

Smaller or weaker models may skip workflow steps or misread gates even when MCP
servers enforce limits and workflow checks; reasoning quality remains the model's
responsibility.

**Client compatibility.** In one tested setup, Codex CLI 0.174.0 against llama.cpp
`llama-server` build 12669 over the Responses API, Codex sent the MCP tools grouped
as namespace tools and the model received only Codex's built-in tools, so the
MyIRTeam MCP tools could not be called. The model tried to run shell commands
instead, which the read-only sandbox blocked. Codex CLI 0.174.0 no longer accepts
`wire_api = "chat"`. Choose a client and server combination in which the model
receives the MCP tool definitions (for example, plain function tools over Chat
Completions), check that the MyIRTeam tools appear in the model's tool list before
an investigation, and keep the client sandboxed so that a model that ignores the
workflow cannot reach evidence through a shell.

### Validation status

Tested on 2026-12-05 with MyIRTeam 1.6.0 and the synthetic demo case
(`examples/demo-case`, its standard prompt), on a Windows 11 laptop with Intel Iris
Xe integrated graphics and 64 GB RAM, using llama.cpp `llama-server` build 12669
started with `--jinja`. The client was a minimal MCP client, not part of this
repository: it exposed only the 48 MyIRTeam MCP tools (no shell), used
`BOOTSTRAP.md` as the system prompt, and called the model through Chat Completions
with at most 4,096 output tokens per turn. In the first Gemma run the client also
cut each tool result at 16,000 characters, which shortened the `get_workflow`
result; the other three runs passed tool results whole.

| Model | Hardware | Context | Result | Speed |
|---|---|---|---|---|
| Gemma 4 26B-A4B (QAT Q4_0) | Integrated GPU (Vulkan) | 32k, one slot | Two runs, completed in 11 and 13 minutes with 8 and 9 model turns; the prompt reached 25,690 tokens, so it does not fit 16k | Prompt reading 32–98 tokens/s, generation 5.8–9.3 tokens/s |
| Inkling 2 Mini (IQ4_NL) | CPU, 4 threads | 32k | Stopped after 50 minutes and 4 model turns: the request reached 36,192 tokens and exceeded the 32,768-token context | Prompt reading 8.9–12 tokens/s, generation 2.3–3.3 tokens/s |
| Inkling 2 Mini (IQ4_NL) | CPU, 4 threads | 64k | Completed in 100 minutes, 5 model turns; the final prompt was 36,231 tokens; the report stopped at the client's 4,096-token output limit | Prompt reading 8.5–12.1 tokens/s, generation 1.9–3.4 tokens/s |

Prompt-reading speeds count only turns that read new text; a turn whose prompt
came mostly from the server's cache is left out.

Compared with the expected outcome in `examples/demo-case/README.md`:

- **Gemma (two runs)** followed the routing contract (`resolve_investigation_intent`,
  `get_workflow`, `get_ircollect_info`, then `ingest_analysis_report`). Both runs
  ingested only three of the four reports and did not fetch the report template,
  and one run repeated `expand_investigation_graph` with the same arguments. Both
  reports described the correct cross-host chain. One run labelled all six
  indicators `CONFIRMED`, including the download source (expected `LIKELY`), and
  stated phishing as fact (expected `UNCONFIRMED`); the other used no assessment
  states, only informal wording. Both omitted the Teams counter-evidence (expected
  `CONTRADICTED`) and the limitations.
- **Inkling (two runs)** fetched the report template and ingested all four reports
  in both runs. The 64k run followed the template's sections, gave each finding an
  assessment state and evidence IDs, and named Teams as a legitimate application in
  its counter-evidence section, but the output limit cut the report off in its
  fifth section. It was more conservative than expected: execution, persistence,
  and lateral movement were `LIKELY` where the expected outcome says `CONFIRMED`.

Both models could drive the MCP tools and the opening steps of the workflow on
this hardware, but neither produced a report that meets the report contract
unaided. Treat local-model runs as unvalidated for accuracy and have an analyst
review every conclusion; accuracy validation on public datasets is planned
separately. On this class of hardware the speed suits unattended runs, not
interactive use.

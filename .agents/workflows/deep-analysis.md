---
description: Offline deep analysis of a collected artifact folder with ir-collect, with cross-host correlation and an investigation graph, then @shar causal correlation, strict review, and report.
---

# /deep-analysis <folder>

English | [繁體中文](../../docs/zh-TW/agents/workflows/deep-analysis.md)

Start this flow when the user provides a collected artifact folder, triage ZIP, or Linux/macOS UAC collection (`input_kind="unix_collection"`, folder or `.tar`/`.tar.gz`/`.tgz`/ZIP, or an extracted IR_Collect case, or a package from another collector such as KAPE or Velociraptor) and asks for offline deep analysis. The engine builds facts only from IR_Collect output and UAC collections (not macOS unified logs, disk images, or memory analysis); other Windows packages are routed to `artifact-forensic` for their raw artifacts. This flow is read-only and never touches a live host.

When no folder or archive path is provided, do not substitute live host collection; ask the user for the collection path. Never offer `/infection-investigation` for a Linux, macOS, or other Unix request (it applies only to a live Windows host).

## Immutable constraints

- The same AGY main agent switches roles in order; do not create subagents.
- The analysis stage calls only the `ir-collect` MCP directly, plus, for a ZIP, `artifact-forensic/get_artifact_forensic_info`, `inventory_evidence_path`, `verify_sha256_manifest`, `inventory_archive_members`, `parse_archive_member_with_eztools`, and the necessary ZIP-member Hayabusa / binary inspection / capa / YARA tools, and, for a folder the engine cannot parse, `parse_windows_artifact_with_eztools`, `analyze_evtx_with_hayabusa`, `inspect_binary_file`, `analyze_file_with_capa`, and `scan_file_with_yara`; do not work around them with a shell, ad-hoc scripts, `local-forensic`, or the IR_Collect CLI.
- During the investigation do not modify agents, skills, workflows, MCP servers, or configuration.
- Do not wait for `@shar` or for user approval of the core flow.
- A Guided Hunt hit is a lead, not a verdict; MCP does not do risk classification or the final assessment.
- Never interpret missing evidence, or a degradation because elevation was needed, as the activity not having happened.
- This flow only does offline analysis and does not call `collect_triage_package`; live collection is an opt-in, default-disabled, high-impact action that is not part of any automatic flow.

## State machine

```text
START
  ↓ deep-artifact-analysis
DEEP_ANALYSIS_COMPLETE | DEEP_ANALYSIS_DEGRADED
  ↓ shar-causal-analysis
CORRELATION_COMPLETE
  ↓ strict-study
ASSESSMENT_COMPLETE
  ↓ forensic-report
DIALOG_REPORT_COMPLETE
  ↓ user opt-in
HTML_REPORT_COMPLETE
```

## Steps

### 1. Offline deep analysis

Switch to the evidence collector and run `deep-artifact-analysis`.

- First call `get_ircollect_info`. The engine counts as verified only when it exists, a trusted SHA-256 pin is set, and the pin matches; a missing pin, a mismatch, or a missing engine is marked as an evidence limitation. At `engine-unavailable-decision` the engine must not run. Ingest existing IR_Collect JSON reports with `ingest_analysis_report` only when the `ir-collect` server is loaded; otherwise record them as unanalyzed. Ingested reports keep their own engine facts, Guided Hunt leads, and correlation. A UAC collection, or any input whose layout is `uac` (including a `unix_collection` input), is never sent to `artifact-forensic`, which has only Windows parsers; with no engine it is recorded as a coverage limitation, never as evidence that activity did not occur. When the engine is unavailable there is no `input_layout`: treat a folder or archive with `uac.log` at its top level, or one the user calls a UAC, Linux, or macOS collection, as a UAC collection (never sent to the Windows raw-folder route, recorded as a coverage limitation). Because `artifact-forensic` reads only ZIP archives, a non-UAC TAR, TAR.GZ, or TGZ archive without engine facts is recorded as a coverage limitation and not sent to the raw route. Non-UAC folders and ZIPs analyzed from raw artifacts with `artifact-forensic` get no engine facts or Guided Hunt (every triage archive still passes the sidecar check first); new cross-host correlation and graph expansion are unavailable.
- For a triage archive (ZIP, TAR, TAR.GZ, or TGZ, including a `unix_collection` input), first record the artifact-forensic server and analyzer versions, integrity, evidence roots, limits, and unavailable analyzers with `get_artifact_forensic_info`.
- Then inventory the archive's parent directory with `inventory_evidence_path` (`recursive=false`, `include_sha256=false`) and look only for the adjacent `<archive>.sha256`, comparing the name case-insensitively. When the inventory is truncated, incomplete, or cannot settle whether exactly one sidecar exists, stop; do not look with a shell. Repeat this and the next step for every supplied triage archive before analyzing any of them.
- When the sidecar exists, verify the archive with `verify_sha256_manifest`. Continue only on one clean `MATCH` for the archive itself; on `MISMATCH`, `MISSING`, `INVALID`, `SKIPPED`, invalid lines, or truncation, stop and do not analyze the archive.
- (Verified engine only.) Call `analyze_artifact_folder` for each host folder (by default it analyzes a copy, so the evidence folder is not changed).
- (Verified engine only.) Use `analyze_triage_zip` for a triage archive (`.zip`, `.tar`, `.tar.gz`, or `.tgz`, after passing the sidecar check); for a non-UAC ZIP, if the bounded response leaves a material raw-artifact coverage gap, first record the coverage of each type with `inventory_archive_members`, then parse or enrich only the exact members that would change the reading. A Registry or Amcache companion is limited to the same-directory hive `.LOG1/.LOG2`. Never send a UAC collection or a TAR archive to the ZIP-only `artifact-forensic` archive tools.
- Route the inputs one at a time on the `input_layout` each result carries, including an error result; finish every input before correlation. A UAC collection, or any input whose `input_layout.kind` is `uac` (including a `unix_collection` input), is never sent to `artifact-forensic`, which has only Windows parsers: with no engine, or when the engine returned no facts (`fact_count` 0 or an engine or extraction failure), record it as a coverage limitation, never as evidence that activity did not occur. When `input_layout.kind` is `uac` and the engine returned facts, keep the engine result (facts, cross-host correlation, the attack-path graph, and Guided Hunt apply as for an IR_Collect case), report the `uac` block (OS, host name, and collection time from `collection_claims` as unverified claims from `uac.log`, plus `parse_coverage`), and list `not_parsed_by_engine` as a coverage limitation, never as evidence that activity did not occur (in `mixed` layouts, the UAC part follows this branch). When correlating UAC results, use the Unix fact sources (`UacAuth`, `UacJournalEvent`, account, shell history, persistence, process, and network). In auth rows, `Origin` is `verified`, `unverified`, or empty (text `auth.log`/`syslog` rows); read `Origin` from its column, never from `Details`. Any row whose `Origin` is not `verified`, and any row flagged `user_suspicious` or `remote_ambiguous`, is a lead only: any local user can forge such rows with `logger`, and a remote client can forge a user name. Even `verified` rows are facts to corroborate, not verdicts. When the engine is unavailable there is no `input_layout`: a folder or archive with `uac.log` at its top level, or one the user calls a UAC, Linux, or macOS collection, is treated as a UAC collection, is never sent to the Windows raw-folder route, and is recorded as a coverage limitation. For non-UAC inputs, when the engine is unavailable, route every non-UAC folder and ZIP straight to raw-artifact analysis (no `input_layout`). When `input_layout.kind` is `windows_tree` (Windows files under their original paths, such as a KAPE, Velociraptor, or CyLR collection or a manual copy) and the engine returned facts, keep the engine result: facts, cross-host correlation, and Guided Hunt apply as for an IR_Collect case. The engine reads selected event logs, Prefetch, `$MFT`, and SRUM of one Windows installation only. Report each load warning (unread logs, skipped events, other installations) as a coverage limitation, never as evidence that activity did not occur. The engine result never replaces the raw route for this input: the engine runs no Sigma rules, and no Guided Hunt lead does not mean that nothing happened. Always continue with `artifact-forensic`: first run Hayabusa on the Security and System logs and on each PowerShell, Windows Defender, TaskScheduler, and TerminalServices log that is present, also when the engine read them and also when EZ Tools cannot parse them; then parse what the engine does not read, such as the SYSTEM, SOFTWARE, and user hives, Amcache, scheduled tasks, unread logs that matter, and other installations. For a non-UAC input whose `kind` is `unrecognized` or `undetermined`, or where the engine returned no facts (`fact_count` 0) or the engine or ZIP extraction failed, the engine cannot parse this package (for example loose files without their original paths): say that engine facts, Guided Hunt, cross-host correlation, and graph expansion do not cover it, never read the empty result as absence, and analyze the raw artifacts instead. For `mixed`, keep the engine result (with any UAC part following the UAC branch above) and do this for its `unmarked_subtrees`. For a non-UAC ZIP, use `inventory_archive_members` and the ZIP-member tools; because `artifact-forensic` reads only ZIP archives, a non-UAC TAR, TAR.GZ, or TGZ archive without engine facts is recorded as a coverage limitation, never as evidence that activity did not occur, and is not sent to the raw route; for a non-UAC folder, call `get_artifact_forensic_info`, inventory it with `inventory_evidence_path` (`recursive=true`), and analyze one file at a time with `parse_windows_artifact_with_eztools`, `analyze_evtx_with_hayabusa`, or the binary tools. Cover the artifact types that matter, at most 12 items per input, and report the rest as a gap. Narrow a large result with `contains_any` and `fields` first; up to 5 follow-up calls per item may change `contains_any` or page with `record_offset`, do not count as a new item, and any rows still left (`next_record_offset` not null) are a gap. A response trimmed to fit the client's result size also continues from `next_record_offset`. For Security and other logon logs, run Hayabusa with `min_level="low"` (failed-logon bursts are low-level rules) and read `rule_title_counts`, which covers every matching row, before paging records; when `rule_title_count_complete` is false it lists the busiest titles plus high and critical ones, and `severe_rule_titles_complete` says whether any high or critical title was left out.
- (Verified engine only.) With two or more hosts, call `correlate_hosts`; with a seed worth following, call `expand_investigation_graph`.
- When the `ir-collect` server is loaded, use `ingest_analysis_report` for an existing IR_Collect JSON report.
- Produce a facts summary, Guided Hunt leads, correlations / graph, and `analysis_provenance`.

### 2. @shar causal analysis

Switch to `@shar` and run `shar-causal-analysis`.

- Reuse the existing ir-collect evidence, folding Guided Hunt leads and shared entities into the causal correlation chain.
- Mark the correlation state of every node; never take a lead directly as a verdict.

### 3. Strict review and final assessment

Switch to the senior forensic investigator and run `strict-study`.

- Explain together the evidence that supports and does not support a malicious assessment, contradictions, tool and elevation limitations, per-item risk, and the overall conclusion with its confidence level.

### 4. Report output

Switch to the report writer and run `forensic-report`. Finish the dialog report first, then ask whether to create HTML.

## Failure and degradation strategy

| Situation | Handling |
|---|---|
| ir-collect not registered | Report that the client/server is not loaded and treat the engine as unavailable: never send a UAC collection to `artifact-forensic` (record it as a coverage limitation); analyze non-UAC folders and ZIPs from their raw artifacts with `artifact-forensic` only; do not change configuration yourself during the investigation |
| 9SEC_EvidW.exe missing, pin not set, or SHA-256 mismatch | Mark the engine as unavailable / integrity failed and never run it; keep any UAC collection as a coverage limitation (never send it to `artifact-forensic`), continue with raw-artifact analysis for non-UAC inputs, and report the missing engine coverage; do not claim a restart can fix it |
| Archive parent inventory incomplete | Stop; do not look for the sidecar with a shell. The operator can move the archive and its sidecar into a folder of their own and start a new investigation |
| Archive sidecar mismatch or incomplete verification | Stop and do not analyze that archive; keep the verification result and its limits |
| Folder or archive outside the evidence roots | Report the configuration limit; engine analysis needs `IRCOLLECT_EVIDENCE_ROOTS`, raw-artifact analysis of a folder needs `ARTIFACT_EVIDENCE_ROOTS`, and a triage archive's parent directory must be under `ARTIFACT_EVIDENCE_ROOTS` |
| Package from another collector (no IR_Collect or UAC layout, or no engine facts) | Analyze its raw artifacts with `artifact-forensic`; report that engine facts, Guided Hunt, cross-host correlation, and graph expansion do not cover it |
| Raw hive degraded because elevation was needed | Mark it as an evidence gap; do not infer that the evidence type is absent |
| Engine timeout | Keep the error and mark the analysis as incomplete |

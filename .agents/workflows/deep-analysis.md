---
description: Offline deep analysis of a collected artifact folder with ir-collect, with cross-host correlation and an investigation graph, then @shar causal correlation, strict review, and report.
---

# /deep-analysis <folder>

English | [繁體中文](../../docs/zh-TW/agents/workflows/deep-analysis.md)

Start this flow when the user provides a collected artifact folder or triage ZIP (an extracted IR_Collect case, a UAC collection, or a package from another collector such as KAPE or Velociraptor) and asks for offline deep analysis. The engine builds facts only from IR_Collect output and UAC collections; other packages are routed to `artifact-forensic` for their raw artifacts. This flow is read-only and never touches a live host.

When no folder is provided, do not substitute live host collection; ask the user for the path, or use `/infection-investigation` instead.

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

- First call `get_ircollect_info`. The engine counts as verified only when it exists, a trusted SHA-256 pin is set, and the pin matches; a missing pin, a mismatch, or a missing engine is marked as an evidence limitation. At `engine-unavailable-decision` the engine must not run. Ingest existing IR_Collect JSON reports with `ingest_analysis_report` only when the `ir-collect` server is loaded; otherwise record them as unanalyzed. Ingested reports keep their own engine facts, Guided Hunt leads, and correlation. Folders and ZIPs analyzed from raw artifacts with `artifact-forensic` get no engine facts or Guided Hunt (a ZIP still passes the sidecar check first); new cross-host correlation and graph expansion are unavailable.
- For a ZIP, first record the artifact-forensic server and analyzer versions, integrity, evidence roots, limits, and unavailable analyzers with `get_artifact_forensic_info`.
- Then inventory the ZIP's parent directory with `inventory_evidence_path` (`recursive=false`, `include_sha256=false`) and look only for the adjacent `<zip>.sha256`, comparing the name case-insensitively. When the inventory is truncated, incomplete, or cannot settle whether exactly one sidecar exists, stop; do not look with a shell. Repeat this and the next step for every ZIP before analyzing any of them.
- When the sidecar exists, verify the ZIP with `verify_sha256_manifest`. Continue only on one clean `MATCH` for the ZIP itself; on `MISMATCH`, `MISSING`, `INVALID`, `SKIPPED`, invalid lines, or truncation, stop and do not analyze the ZIP.
- (Verified engine only.) Call `analyze_artifact_folder` for each host folder (by default it analyzes a copy, so the evidence folder is not changed).
- (Verified engine only.) Use `analyze_triage_zip` for a ZIP; if the bounded response leaves a material raw-artifact coverage gap, first record the coverage of each type with `inventory_archive_members`, then parse or enrich only the exact members that would change the reading. A Registry or Amcache companion is limited to the same-directory hive `.LOG1/.LOG2`.
- Route the inputs one at a time on the `input_layout` each result carries, including an error result; finish every input before correlation. When the engine is unavailable, route every folder and ZIP straight to raw-artifact analysis (no `input_layout`). When its `kind` is `unrecognized` or `undetermined`, the engine returned no facts (`fact_count` 0), or the engine or ZIP extraction failed, the engine cannot parse this package (for example a KAPE or Velociraptor collection): say that engine facts, Guided Hunt, cross-host correlation, and graph expansion do not cover it, never read the empty result as absence, and analyze the raw artifacts instead. For `mixed`, keep the engine result and do this for its `unmarked_subtrees`. For a ZIP, use `inventory_archive_members` and the ZIP-member tools; for a folder, call `get_artifact_forensic_info`, inventory it with `inventory_evidence_path` (`recursive=true`), and analyze one file at a time with `parse_windows_artifact_with_eztools`, `analyze_evtx_with_hayabusa`, or the binary tools. Cover the artifact types that matter, at most 12 items per input, and report the rest as a gap. Narrow a large result with `contains_any` and `fields` first; up to 5 follow-up calls per item may change `contains_any` or page with `record_offset`, do not count as a new item, and any rows still left (`next_record_offset` not null) are a gap. A response trimmed to fit the client's result size also continues from `next_record_offset`. For Security and other logon logs, run Hayabusa with `min_level="low"` (failed-logon bursts are low-level rules) and read `rule_title_counts`, which covers every matching row, before paging records; when `rule_title_count_complete` is false it lists the busiest titles plus high and critical ones, and `severe_rule_titles_complete` says whether any high or critical title was left out. A `uac` collection without facts is only recorded as a limitation, because these parsers are for Windows.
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
| ir-collect not registered | Report that the client/server is not loaded and treat the engine as unavailable: analyze folders and ZIPs from their raw artifacts with `artifact-forensic` only; do not change configuration yourself during the investigation |
| 9SEC_EvidW.exe missing, pin not set, or SHA-256 mismatch | Mark the engine as unavailable / integrity failed and never run it; continue with raw-artifact analysis and report the missing engine coverage; do not claim a restart can fix it |
| ZIP parent inventory incomplete | Stop; do not look for the sidecar with a shell. The operator can move the ZIP and its sidecar into a folder of their own and start a new investigation |
| ZIP sidecar mismatch or incomplete verification | Stop and do not analyze that ZIP; keep the verification result and its limits |
| Folder or ZIP outside the evidence roots | Report the configuration limit; engine analysis needs `IRCOLLECT_EVIDENCE_ROOTS`, raw-artifact analysis of a folder needs `ARTIFACT_EVIDENCE_ROOTS`, and a ZIP's parent directory must be under `ARTIFACT_EVIDENCE_ROOTS` |
| Package from another collector (no IR_Collect or UAC layout, or no engine facts) | Analyze its raw artifacts with `artifact-forensic`; report that engine facts, Guided Hunt, cross-host correlation, and graph expansion do not cover it |
| Raw hive degraded because elevation was needed | Mark it as an evidence gap; do not infer that the evidence type is absent |
| Engine timeout | Keep the error and mark the analysis as incomplete |

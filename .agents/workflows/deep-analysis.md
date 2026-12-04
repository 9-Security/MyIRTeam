---
description: Offline deep analysis of a collected artifact folder with ir-collect, with cross-host correlation and an investigation graph, then @shar causal correlation, strict review, and report.
---

# /deep-analysis <folder>

English | [繁體中文](../../docs/zh-TW/agents/workflows/deep-analysis.md)

Start this flow when the user provides a collected artifact folder (KAPE / triage output, an extracted IR_Collect case, or a collector CSV directory) and asks for offline deep analysis. This flow is read-only and never touches a live host.

When no folder is provided, do not substitute live host collection; ask the user for the path, or use `/infection-investigation` instead.

## Immutable constraints

- The same AGY main agent switches roles in order; do not create subagents.
- The analysis stage calls only the `ir-collect` MCP directly, plus, for a ZIP, `artifact-forensic/get_artifact_forensic_info`, `inventory_evidence_path`, `verify_sha256_manifest`, `inventory_archive_members`, `parse_archive_member_with_eztools`, and the necessary ZIP-member Hayabusa / binary inspection / capa / YARA tools; do not work around them with a shell, ad-hoc scripts, `local-forensic`, or the IR_Collect CLI.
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

- First call `get_ircollect_info`. The engine counts as verified only when it exists, a trusted SHA-256 pin is set, and the pin matches; a missing pin, a mismatch, or a missing engine is marked as an evidence limitation. In that case, if every input is an existing IR_Collect JSON report, you may still continue with `ingest_analysis_report` only; stop for folders, ZIPs, cross-host correlation, and graph expansion.
- For a ZIP, first record the artifact-forensic server and analyzer versions, integrity, evidence roots, limits, and unavailable analyzers with `get_artifact_forensic_info`.
- Then inventory the ZIP's parent directory with `inventory_evidence_path` (`recursive=false`, `include_sha256=false`) and look only for the adjacent `<zip>.sha256`, comparing the name case-insensitively. When the inventory is truncated, incomplete, or cannot settle whether exactly one sidecar exists, stop; do not look with a shell. Repeat this and the next step for every ZIP before analyzing any of them.
- When the sidecar exists, verify the ZIP with `verify_sha256_manifest`. Continue only on one clean `MATCH` for the ZIP itself; on `MISMATCH`, `MISSING`, `INVALID`, `SKIPPED`, invalid lines, or truncation, stop and do not analyze the ZIP.
- Call `analyze_artifact_folder` for each host folder (by default it analyzes a copy, so the evidence folder is not changed).
- Use `analyze_triage_zip` for a ZIP; if the bounded response leaves a material raw-artifact coverage gap, first record the coverage of each type with `inventory_archive_members`, then parse or enrich only the exact members that would change the reading. A registry companion is limited to the same-directory hive `.LOG1/.LOG2`.
- With two or more hosts, call `correlate_hosts`; with a seed worth following, call `expand_investigation_graph`; for an existing report, use `ingest_analysis_report`.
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
| ir-collect not registered | Stop and report that the client/server is not loaded; do not change configuration yourself during the investigation; start a new investigation after maintenance |
| 9SEC_EvidW.exe missing, pin not set, or SHA-256 mismatch | Mark the engine as unavailable / integrity failed; do not claim a restart can fix it |
| ZIP parent inventory incomplete | Stop; do not look for the sidecar with a shell. The operator can move the ZIP and its sidecar into a folder of their own and start a new investigation |
| ZIP sidecar mismatch or incomplete verification | Stop and do not analyze that ZIP; keep the verification result and its limits |
| Folder or ZIP outside the evidence roots | Report the configuration limit and ask the user to adjust `IRCOLLECT_EVIDENCE_ROOTS`; a ZIP's parent directory must also be under `ARTIFACT_EVIDENCE_ROOTS` |
| Raw hive degraded because elevation was needed | Mark it as an evidence gap; do not infer that the evidence type is absent |
| Engine timeout | Keep the error and mark the analysis as incomplete |

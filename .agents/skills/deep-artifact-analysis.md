---
name: deep-artifact-analysis
description: Offline deep analysis of a collected artifact folder with the ir-collect MCP, producing verified facts, ATT&CK Guided Hunt leads, cross-host correlation, and an investigation graph.
---

# Offline deep artifact analysis

English | [繁體中文](../../docs/zh-TW/agents/skills/deep-artifact-analysis.md)

This skill is for an "already collected artifact folder", triage ZIP, or Linux/macOS UAC collection (`input_kind="unix_collection"`, folder or `.tar`/`.tar.gz`/`.tgz`/ZIP, or an extracted IR_Collect case, or a package from another collector such as KAPE or Velociraptor), not for live host collection. The engine builds facts only from IR_Collect output and UAC collections (not macOS unified logs, disk images, or memory analysis); for other Windows packages, analyze the raw artifacts with `artifact-forensic`. It is read-only throughout and never touches a live host.

## Preconditions

- There must be an explicit folder or archive path. Engine analysis requires the path under the ir-collect evidence roots; raw-artifact analysis requires it under the artifact-forensic evidence roots (`ARTIFACT_EVIDENCE_ROOTS`). For a triage archive (ZIP, TAR, TAR.GZ, or TGZ, including a `unix_collection` input), its parent directory must also be under the artifact-forensic evidence roots so that the `<archive>.sha256` sidecar can be found and verified.
- Without a path, do not substitute live host collection; ask the user for the collection path (never offer a live Windows flow for a Linux, macOS, or other Unix request).

## Tool limits

Call the `ir-collect` MCP primarily:

- `get_ircollect_info`
- `analyze_artifact_folder`
- `analyze_triage_zip`
- `ingest_analysis_report`
- `correlate_hosts`
- `expand_investigation_graph`

For the ZIP sidecar, member inventory, necessary targeted raw-artifact enrichment, and the raw artifacts of a package the engine cannot parse, you may call the `artifact-forensic` MCP:

- `get_artifact_forensic_info`
- `inventory_evidence_path`
- `verify_sha256_manifest`
- `inventory_archive_members`
- `parse_archive_member_with_eztools`
- `analyze_evtx_archive_member_with_hayabusa`
- `inspect_archive_member_binary`
- `analyze_archive_member_with_capa`
- `scan_archive_member_with_yara`
- `parse_windows_artifact_with_eztools`
- `analyze_evtx_with_hayabusa`
- `inspect_binary_file`
- `analyze_file_with_capa`
- `scan_file_with_yara`

Do not use a shell or ad-hoc scripts, and do not work around `ir-collect` with `local-forensic` or the IR_Collect CLI.

## Calling strategy

1. First call `get_ircollect_info` to confirm the engine exists, a trusted SHA-256 pin is set and matches, and record `tool_version`. When the pin is not set, integrity does not match, the engine is missing, or the `ir-collect` server is not loaded, mark it as an evidence limitation and never run the engine. Ingest existing IR_Collect JSON reports (`summary_v3` / `correlation_v1` / `graph_v1`) with `ingest_analysis_report` only when the `ir-collect` server is loaded; otherwise record them as unanalyzed. Ingested reports keep their own engine facts, Guided Hunt leads, and correlation. A UAC collection, or any input whose layout is `uac` (including a `unix_collection` input), is never sent to `artifact-forensic`, which has only Windows parsers; with no engine it is recorded as a coverage limitation, never as evidence that activity did not occur. When the engine is unavailable there is no `input_layout`: treat a folder or archive with `uac.log` at its top level, or one the user calls a UAC, Linux, or macOS collection, as a UAC collection (never sent to the Windows raw-folder route, recorded as a coverage limitation). Because `artifact-forensic` reads only ZIP archives, a non-UAC TAR, TAR.GZ, or TGZ archive without engine facts is recorded as a coverage limitation and not sent to the raw route. Non-UAC folders and ZIPs go straight to raw-artifact analysis (step 7, after the archive sidecar steps) with no engine facts or Guided Hunt; new cross-host correlation and graph expansion are unavailable. Skip steps 5, 6, 8, and 9.
2. For a triage archive (ZIP, TAR, TAR.GZ, or TGZ, including a `unix_collection` input), call `get_artifact_forensic_info` before any other artifact-forensic tool, and record the server and analyzer versions, integrity, evidence roots, limits, and unavailable analyzers. A missing optional analyzer does not block the inventory and sidecar tools.
3. Inventory the archive's parent directory with `inventory_evidence_path` (`recursive=false`, `include_sha256=false`) and select only the adjacent `<archive>.sha256`, comparing the name case-insensitively. When the inventory is truncated, incomplete, or cannot settle whether exactly one sidecar exists, stop; do not look with a shell. With several archives, finish this step and the next for every supplied archive before analyzing any of them.
4. When the sidecar exists, verify the archive with `verify_sha256_manifest`. Continue only on one clean `MATCH` for the archive itself; on `MISMATCH`, `MISSING`, `INVALID`, `SKIPPED`, invalid lines, truncation, or an unconfirmed archive target, stop.
5. Call `analyze_artifact_folder` for each host folder (default `work_on_copy=true`); call `analyze_triage_zip` for a triage archive (`.zip`, `.tar`, `.tar.gz`, or `.tgz`, after passing steps 2–4). Keep `guided_hunt.rule_matches`, `fact_source_counts`, `uac`, and `provenance` (`tool_version` / `evidence_digest`).
6. For a non-UAC ZIP archive only, when the bounded ZIP response leaves a material raw-artifact coverage gap, use `inventory_archive_members` to get explicit coverage and find the exact member; parse structured artifacts with `parse_archive_member_with_eztools`, a Registry or Amcache companion is limited to the same-directory hive `.LOG1/.LOG2`, and EVTX / program-file enrichment uses the matching ZIP-member Hayabusa / binary inspection / capa / YARA tools. Never send a UAC collection or a TAR archive (`.tar`, `.tar.gz`, or `.tgz`) to these ZIP-only `artifact-forensic` archive tools, and never send a ZIP member to a standalone tool or extract it with a shell.
7. Route each input in turn on its `input_layout`, which error results also carry, and finish every input before step 8. A UAC collection, or any input whose `input_layout.kind` is `uac` (including a `unix_collection` input), is never sent to `artifact-forensic`, which has only Windows parsers: with no engine, or when the engine returned no facts (`fact_count` 0 or an engine or extraction failure), record it as a coverage limitation, never as evidence that activity did not occur. When `input_layout.kind` is `uac` and the engine returned facts, keep the engine result (facts, cross-host correlation, the attack-path graph, and Guided Hunt apply as for an IR_Collect case), report the `uac` block (OS, host name, and collection time from `collection_claims` as unverified claims from `uac.log`, plus `parse_coverage`), and list `not_parsed_by_engine` as a coverage limitation, never as evidence that activity did not occur. When correlating UAC results, use the Unix fact sources (`UacAuth`, `UacJournalEvent`, account, shell history, persistence, process, and network). In auth rows, `Origin` is `verified`, `unverified`, or empty (text `auth.log`/`syslog` rows); read `Origin` from its column, never from `Details`. Any row whose `Origin` is not `verified`, and any row flagged `user_suspicious` or `remote_ambiguous`, is a lead only: any local user can forge such rows with `logger`, and a remote client can forge a user name. Even `verified` rows are facts to corroborate, not verdicts. When the engine is unavailable there is no `input_layout`: a folder or archive with `uac.log` at its top level, or one the user calls a UAC, Linux, or macOS collection, is treated as a UAC collection, is never sent to the Windows raw-folder route, and is recorded as a coverage limitation. For non-UAC inputs, when the engine is unavailable, route every non-UAC folder and ZIP straight to raw-artifact analysis (no `input_layout`). When `input_layout.kind` is `windows_tree` (Windows files under their original paths, such as a KAPE, Velociraptor, or CyLR collection or a manual copy) and the engine returned facts, keep the engine result: facts, cross-host correlation, and Guided Hunt apply as for an IR_Collect case. The engine reads selected event logs, Prefetch, `$MFT`, and SRUM of one Windows installation only. Report each load warning (unread logs, skipped events, other installations) as a coverage limitation, never as evidence that activity did not occur. The engine result never replaces the raw route for this input: the engine runs no Sigma rules, and no Guided Hunt lead does not mean that nothing happened. Always continue with `artifact-forensic`: first run Hayabusa on the Security and System logs and on each PowerShell, Windows Defender, TaskScheduler, and TerminalServices log that is present, also when the engine read them and also when EZ Tools cannot parse them; then parse what the engine does not read, such as the SYSTEM, SOFTWARE, and user hives, Amcache, scheduled tasks, unread logs that matter, and other installations. For a non-UAC input whose `input_layout.kind` is `unrecognized` or `undetermined`, or where `fact_count` is 0 or the engine or ZIP extraction failed, the engine cannot parse the package: record that engine facts, Guided Hunt, cross-host correlation, and graph expansion do not cover it, and analyze the raw artifacts instead. For a non-UAC ZIP, use `inventory_archive_members` and the ZIP-member tools (`parse_archive_member_with_eztools`, `analyze_evtx_archive_member_with_hayabusa`, `inspect_archive_member_binary`, `analyze_archive_member_with_capa`, and `scan_archive_member_with_yara` as needed); because `artifact-forensic` reads only ZIP archives, a non-UAC TAR, TAR.GZ, or TGZ archive without engine facts is recorded as a coverage limitation, never as evidence that activity did not occur, and is not sent to the raw route; for a non-UAC folder, call `get_artifact_forensic_info`, inventory it with `inventory_evidence_path` (`recursive=true`), and analyze one exact file at a time with `parse_windows_artifact_with_eztools`, then `analyze_evtx_with_hayabusa` for EVTX when rule leads matter, or `inspect_binary_file` / `analyze_file_with_capa` / `scan_file_with_yara` for an executable lead. Cover the artifact types that matter, at most 12 items per input, never the same item twice, and list the rest as an evidence gap. Narrow a large result with `contains_any` and `fields` first; up to 5 follow-up calls per item may change `contains_any` or page with `record_offset`, do not count as a new item, and any rows still left (`next_record_offset` not null) are a gap. A response trimmed to fit the client's result size also continues from `next_record_offset`. For Security and other logon logs, run Hayabusa with `min_level="low"` (failed-logon bursts are low-level rules) and read `rule_title_counts`, which covers every matching row, before paging records; when `rule_title_count_complete` is false it lists the busiest titles plus high and critical ones, and `severe_rule_titles_complete` says whether any high or critical title was left out. Page a large ZIP member list with `member_offset`, `name_contains_any`, or `candidate_type`. For `mixed`, keep the engine result (with any UAC part following the UAC branch above) and analyze only its `unmarked_subtrees` this way.
8. With two or more hosts, call `correlate_hosts` to find entities shared across hosts (Hash / User / Path / IP / AppId).
9. When a seed entity worth following appears (for example a suspicious file hash), expand the multi-hop relationships with `expand_investigation_graph`.
10. When the `ir-collect` server is loaded and an existing IR_Collect JSON report is available, take it in with `ingest_analysis_report` instead of rerunning the engine.
11. Do not repeat an analysis already obtained in the current chat.

## Correlation notes

- **A Guided Hunt hit is an explainable lead derived from facts, not a verdict.** Hand it to `@shar` to fold into the causal correlation; the senior forensic investigator does the counter-evidence and final assessment in `strict-study`.
- `evidence_digest` and `tool_version` are provenance fields fit for court; keep them in the conclusion.
- A matching full path is a strong correlation; a matching file name with a different path is only a possible correlation (the same hash across paths is a strong correlation).
- A tool failure, or a degradation because a source needs elevation to parse (raw hive), is an evidence gap; never interpret it as not having happened.

## Output contract

- `deep_facts_summary` (per-host fact source counts and highlights)
- `guided_hunt_leads` (rule id / severity / ATT&CK / evidence lines, clearly marked as leads, not verdicts)
- `cross_host_correlation` (if applicable)
- `investigation_graph` (if applicable)
- `analysis_provenance` (`tool_name` / `tool_version` / `evidence_digest` / whether a copy was analyzed)
- `input_layout_routing` (each input's `input_layout.kind`, whether engine facts cover it, and the raw artifacts analyzed instead)
- `evidence_gaps`

Completion state: `DEEP_ANALYSIS_COMPLETE` or `DEEP_ANALYSIS_DEGRADED`. This stage does not output an overall host assessment; `strict-study` makes the assessment.

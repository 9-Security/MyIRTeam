---
description: A state machine that builds the Windows Autoruns persistence baseline, then runs targeted enrichment, @shar causal analysis, strict review, and report output in order.
---

# /infection-investigation

English | [繁體中文](../../docs/zh-TW/agents/workflows/infection-investigation.md)

Start this flow when the user asks "is my computer infected?", "check whether I've been compromised", "is this Windows machine suspicious?", or something similar.

## Default scope

When no target is given, investigate the Windows host running AGY directly; do not ask back first.

At the start, only say briefly (in the user's language):

```text
I will first check the local forensic tools and privileges, build a persistence baseline with Autoruns, add signature, process, network, and necessary DLL evidence for items that need review, have @shar correlate the causes, and finish with a strict review and a report.
```

## Immutable constraints

- This workflow applies only to this live Windows host. If the user's request is about a Linux, macOS, or other non-Windows host, do not execute this workflow or run live collection on this Windows host; ask for the collection path and call `myirteam-core/resolve_investigation_intent` again with `input_kind="unix_collection"`.
- The same AGY main agent switches roles in order; do not create subagents.
- Call only the `local-forensic` MCP directly.
- Do not use a shell, ad-hoc scripts, internal step output files, brain, scratch, or earlier reports.
- During the investigation do not modify agents, skills, workflows, MCP servers, or configuration.
- Do not wait for `@shar` or for user approval of the core flow.
- MCP does not do risk classification, causal analysis, or reporting.
- Never interpret missing evidence as the activity not having happened.

## State machine

```text
START
  ↓ forensic-preflight
PREFLIGHT_OK | PREFLIGHT_DEGRADED
  ↓ autoruns
BASELINE_COMPLETE | BASELINE_PARTIAL
  ↓ initial triage
TRIAGE_COMPLETE
  ↓ forensic-scan
ENRICHMENT_COMPLETE | ENRICHMENT_DEGRADED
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

### 1. Environment preflight

Switch to the evidence collector and run `forensic-preflight`.

- `PREFLIGHT_FAILED`: stop the investigation and state the concrete reason.
- `PREFLIGHT_DEGRADED`: continue, but carry the limitations into every later conclusion.

### 2. Autoruns baseline

The evidence collector runs `autoruns`.

- First get the summary with `collect_autoruns(category="*", view="summary")`: row count, per-Category counts, factual attribute flags, up to 200 flagged rows, the output SHA-256 (`output_text_sha256`, of autorunsc's XML byte streams in selector order; `collected_selectors` has one per selector), and `autoruns_snapshot_id`.
- When more rows are needed, page the **same snapshot** with `read_autoruns_snapshot(snapshot_id, ...)` (filtering by Category or `flagged_only` is possible); never re-collect just to page.
- When `flagged_rows_paging_required=true`, page with `flagged_only=true` and no category filter from `offset=0` (summary rows are not a prefix of the page order) until `next_offset` is null; if a page fails, mark the baseline incomplete; the baseline is not complete before every flagged row is read. Planted rows with many flags can push others out of the summary; each flag keeps a few reserved slots (`shown_for_flag`), which does not replace paging.
- When the summary reports `summary_available=false` (DEGRADED, no Autoruns XML output could be parsed), use `view="full"` instead; when the full output is truncated, re-collect in parts with the official Category selectors. When the summary reports `rows_truncated=true`, likewise re-collect the summary in parts by Category selector and mark the baseline as incomplete in the report. If `failed_selectors` is not empty, those selectors' categories are missing from the counts and pages: call `collect_autoruns` again with `category` set to those selector letters, and use `view="full"` for any that fail again, but report those categories' baseline as incomplete: tab-delimited text can hold forged rows (see SECURITY.md). `incomplete_selectors` names the selectors a row-limit truncation left unparsed.
- Flags only order the review; they are not an assessment, and an unflagged row is not ruled out.
- Do not read dump files outside MCP to fill gaps.
- Produce `review_items`, the baseline completeness state, and per-Category "rows individually reviewed / total rows".

Without any visible Autoruns evidence, do not go on to produce a host safety conclusion.

### 3. Initial triage

Switch to the senior forensic investigator.

Using only the launch location, the launch method, file existence, and the actual Autoruns fields, sort the items into:

- `REVIEW_REQUIRED`
- `LOW_PRIORITY`
- `INSUFFICIENT_DATA`

This stage must not output confirmed malice.

### 4. Targeted enrichment

Switch to the evidence collector and run `forensic-scan`.

- Handle only `review_items`.
- Prefer batched signature checks and targeted process queries.
- Query network connections for a PID / name only when the related process exists.
- Get DLLs only when they could change the assessment.
- When a review item involves a service, scheduled task, or WMI, run `persistence-crosscheck`.
- When it involves a Defender detection, an exclusion, an account, or the current network context, run `endpoint-context`.
- When a tool fails, do not substitute a shell; list it as an evidence gap.

### 5. @shar causal analysis

Switch to `@shar` and run `shar-causal-analysis`.

- Reuse existing evidence.
- Build the Autorun → File → Signature → Process → Network → DLL correlation chain.
- Mark the correlation state of every node.
- Allow at most one targeted enrichment loop that would change the assessment.
- Do not claim user approval, and do not stop to wait for confirmation.

### 6. Strict review and final assessment

Switch to the senior forensic investigator and run `strict-study`.

Always explain together:

- Evidence that supports a high-risk explanation
- Legitimate or low-risk explanations
- Contradicting evidence
- Baseline and tool limitations
- Per-item risk, the host-level conclusion, and the confidence level

### 7. Report output

Switch to the report writer and run `forensic-report`.

Finish the dialog report first, then ask whether to create HTML. That question only affects the extra file, not the investigation, the `@shar` analysis, or the final assessment.

## Failure and degradation strategy

| Situation | Handling |
|---|---|
| MCP tool not registered | Stop and report that the client/server is not loaded; do not change configuration yourself during the investigation; start a new investigation after maintenance |
| Bundled EXE missing | Stop and report the deployment gap; do not repair it yourself or build a replacement script during the investigation; start a new investigation after deployment |
| Access denied | Keep the error and mark the evidence as incomplete |
| Autoruns summary has no header | Use `view="full"`; when full is truncated, re-collect in parts by Category selector |
| Autoruns snapshot does not exist | The server restarted or the snapshot was evicted; get the summary again and never mix rows from different snapshots |
| Signature check failed | Do not treat the failure as unsigned |
| Process not observed | Mark `NOT_OBSERVED`; do not infer that it never ran |
| Network not observed | Mark that no connection is currently visible; do not infer historical activity |
| DLLs cannot be enumerated | Mark the privilege or process-state limitation; do not infer that there are no modules |
| Baseline partial | Do not declare no infection with HIGH confidence |

## Completion criteria

Completing the core flow requires:

- Preflight state
- Autoruns baseline and completeness
- Initial triage list
- Targeted enrichment or explicit tool limitations
- `@shar` causal correlation results
- Strict review, host-level conclusion, and confidence level
- Dialog report: snapshot ID, per-Category row counts, every flagged or individually reviewed item, and the number of rows not individually reviewed
- The question whether to create HTML

---
name: autoruns
description: Build the persistence baseline and the initial triage list from the Autoruns summary and pages of the same snapshot.
---

# Autoruns persistence baseline

English | [繁體中文](../../docs/zh-TW/agents/skills/autoruns.md)

## Goal

Build the one Autoruns baseline of this investigation and produce the list of items that need targeted enrichment later.

## Tool limits

- Use only `local-forensic/collect_autoruns` and `local-forensic/read_autoruns_snapshot`.
- Do not create parsing scripts or switch to a shell.
- MCP does not produce a risk classification; AGY does the classification.

## Collection order

1. First call `collect_autoruns(category="*", view="summary")` and record `autoruns_snapshot_id`, `row_count`, `counts_by_category`, and `output_text_sha256`.
2. Page the same snapshot with `read_autoruns_snapshot`: when `flagged_rows_paging_required=true`, page with `flagged_only=true` until `next_offset` is null (planted many-flag rows can push others out of the summary); read the unflagged rows page by page for the Categories initial triage needs (Logon, Scheduled Tasks, Services, WMI, and so on). Never re-collect just to page. `category` must be a full name from `counts_by_category` (case-insensitive); for example, `Logon` does not include `Winlogon`.
3. When the summary is available and paging is done, set `BASELINE_COMPLETE`, and record per Category the number of individually reviewed rows and the total. If `failed_selectors` is not empty, those selectors' categories are missing from the counts and pages: call `collect_autoruns` again with `category` set to those selector letters, and use `view="full"` for any that fail again, but report those categories' baseline as incomplete: tab-delimited text can hold forged rows (see SECURITY.md). `incomplete_selectors` names the selectors a row-limit truncation left unparsed.
4. When the summary reports `summary_available=false` (no Autoruns XML output could be parsed), use `view="full"` instead; if the full output is truncated or its completeness cannot be confirmed, re-collect in parts with the official Category selectors instead of reading the internal output file:
   - `b` Boot execute
   - `c` Codecs
   - `d` AppInit DLLs
   - `e` Explorer add-ons
   - `g` Sidebar gadgets
   - `h` Image hijacks
   - `i` Internet Explorer add-ons
   - `k` Known DLLs
   - `l` Logon startups
   - `m` WMI entries
   - `n` Winsock/network providers
   - `o` Office add-ins
   - `p` Printer monitor DLLs
   - `r` LSA security providers
   - `s` Services and non-disabled drivers
   - `t` Scheduled tasks
   - `w` Winlogon entries
5. Partial results must keep their Category; never present output from different points in time as one snapshot.

## Initial triage

Main criteria:

1. Launch location
2. Launch method
3. File existence

Supplementary criteria: Signer, Company, Description, Enabled, Profile, and the fields actually returned.

Initial labels:

- `REVIEW_REQUIRED`
- `LOW_PRIORITY`
- `INSUFFICIENT_DATA`

An initial label is not a malicious conclusion. The flags the server returns (for example `empty_company`, `script_host_launcher`) are only factual attributes used to order the review; an unflagged row is not ruled out.

## Output contract

Produce:

- `baseline_scope`: everything, or the Categories obtained
- `baseline_complete`: true/false
- `collection_time`: the time MCP returned or that the current chat can confirm
- `autoruns_snapshot_id` and `output_text_sha256`
- `row_count`: total rows in the snapshot
- `reviewed_row_count`: rows individually reviewed per Category
- `review_items`: entries that need enrichment, with Category, image path / launch string, and reason
- `low_priority_items`
- `insufficient_items`
- `limitations`

Completion state: `BASELINE_COMPLETE` or `BASELINE_PARTIAL`.

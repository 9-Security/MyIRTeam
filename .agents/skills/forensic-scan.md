---
name: forensic-scan
description: Run the minimum necessary targeted signature, process, network, and DLL enrichment for the Autoruns initial triage list.
---

# Targeted forensic enrichment

English | [繁體中文](../../docs/zh-TW/agents/skills/forensic-scan.md)

## Preconditions

`review_items` must already exist. Without a review list, do not run full enrichment without a purpose.

## Tool limits

Call only the `local-forensic` MCP directly:

- `check_file_signatures`
- `check_file_signatures_batch`
- `list_running_processes`
- `list_network_connections`
- `list_loaded_dlls`

Do not create ad-hoc scripts, use a shell, or read earlier reports.

## Minimal calling strategy

1. Check signatures for the physical file paths that can be extracted clearly; for several paths, prefer `check_file_signatures_batch`.
2. Pass the file names, full paths, or PIDs under review to `list_running_processes`, to avoid getting unrelated full process lists.
3. Only after confirming that a related process is running, call `list_network_connections` targeted by PID or process name.
4. Call `list_loaded_dlls` only when DLL information could change the assessment.
5. Do not re-collect evidence already obtained in the current chat; label results obtained at different times separately.

## Correlation notes

- A matching full path can be a strong correlation.
- A matching file name with an unknown path is only a possible correlation.
- A process not running now does not mean it never ran.
- No current network connection does not mean there never was one.
- Signed does not equal safe; unsigned does not equal malicious.
- A missing file only means it was not found at the given path now; it does not prove deletion or cleanup.

## Output contract

For each `review_item` produce:

- `signature_evidence`
- `process_evidence`
- `network_evidence`
- `module_evidence`
- `collection_times`
- `tool_errors`
- `evidence_gaps`

This stage does not output an overall host conclusion.

Completion state: `ENRICHMENT_COMPLETE` or `ENRICHMENT_DEGRADED`.

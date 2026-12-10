---
description: Targeted metadata, hash, signature, ADS, handle, process, network, and DLL investigation of a specified Windows file.
---

# /file-investigation <path>

English | [繁體中文](../../docs/zh-TW/agents/workflows/file-investigation.md)

## State machine

```text
START
  ↓ forensic-preflight
PREFLIGHT_OK | PREFLIGHT_DEGRADED
  ↓ file-triage
FILE_EVIDENCE_COMPLETE | FILE_EVIDENCE_PARTIAL
  ↓ @shar causal correlation
CORRELATION_COMPLETE
  ↓ strict-study
ASSESSMENT_COMPLETE
  ↓ forensic-report
DIALOG_REPORT_COMPLETE
```

## Rules

- This workflow applies only to this live Windows host. If the user's request is about a Linux, macOS, or other non-Windows host, do not execute this workflow or run live collection on this Windows host; ask for the collection path and call `myirteam-core/resolve_investigation_intent` again with `input_kind="unix_collection"`.
- `<path>` must be one explicit file.
- Do not execute, delete, quarantine, upload, or modify the file.
- Do not search the whole disk.
- A hash, ADS, missing signature, or open handle must never by itself equal malice.
- Query the network only when the corresponding process exists; query DLLs only when they would change the assessment.
- The core flow does not wait for user approval.

## Steps

1. Run `forensic-preflight`.
2. Run `file-triage`.
3. Switch to `@shar` and correlate File → Signature → Handle → Process → Network → DLL.
4. Run `strict-study`.
5. Run `forensic-report`.

## Completion criteria

- Path, existence, metadata, hash, signature, ADS
- Handle / process / network / DLL correlation or an explicit gap
- Legitimate explanations, conclusion, and confidence level

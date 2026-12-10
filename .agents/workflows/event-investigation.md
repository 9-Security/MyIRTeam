---
description: Investigate logon, PowerShell, service, scheduled task, RDP, Defender, and WMI events with the Windows Event Log, endpoint context, and @shar causal correlation.
---

# /event-investigation

English | [繁體中文](../../docs/zh-TW/agents/workflows/event-investigation.md)

Use this for suspicious logons, PowerShell, service installation, scheduled tasks, account changes, RDP, Defender, or Event Log clearing.

## State machine

```text
START
  ↓ forensic-preflight
PREFLIGHT_OK | PREFLIGHT_DEGRADED
  ↓ event-triage
EVENT_BASELINE_COMPLETE | EVENT_BASELINE_PARTIAL
  ↓ persistence-crosscheck (when there are persistence leads)
  ↓ endpoint-context (when endpoint context is needed)
  ↓ @shar causal correlation
CORRELATION_COMPLETE
  ↓ strict-study
ASSESSMENT_COMPLETE
  ↓ forensic-report
DIALOG_REPORT_COMPLETE
```

## Immutable constraints

- This workflow applies only to this live Windows host. If the user's request is about a Linux, macOS, or other non-Windows host, do not execute this workflow or run live collection on this Windows host; ask for the collection path and call `myirteam-core/resolve_investigation_intent` again with `input_kind="unix_collection"`.
- Use only `local-forensic` MCP evidence from the current chat.
- Do not create subagents, do not use a shell, and do not read earlier reports or AGY internal files.
- Never declare a compromise from an Event ID hit alone.
- The core flow does not wait for user approval.

## Steps

1. Run `forensic-preflight`.
2. Run `event-triage`, by default over the last 24 hours; a time range given by the user takes precedence.
3. If the events point to a service, task, or WMI, run `persistence-crosscheck`.
4. If Defender, accounts, or network context is involved, run `endpoint-context`.
5. Switch to `@shar` and rebuild the causal relationships of the event, account, process, persistence, file, and network evidence in UTC.
6. Run `strict-study`.
7. Run `forensic-report`.

## Completion criteria

- Explicit time range and channel status
- Event timeline
- Evidence correlation and counter-evidence
- Conclusion, confidence level, and limitations

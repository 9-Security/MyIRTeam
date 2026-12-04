---
name: event-triage
description: Use the bounded Windows Event Log MCP tools to collect logon, process, PowerShell, service, scheduled task, RDP, Defender, and WMI events and build an event timeline.
---

# Windows event triage

English | [繁體中文](../../docs/zh-TW/agents/skills/event-triage.md)

## Goal

Collect high-value Windows Event Log records for an explicit time range and build a traceable event timeline with its evidence gaps.

## Tools

- `local-forensic/collect_ir_event_bundle`
- `local-forensic/collect_event_log_events`

## Rules

1. When no time range is given, use the last 24 hours.
2. Never collect the whole history of every channel by default.
3. A missing channel, Access Denied, or a tool failure is an evidence limitation, not the absence of events.
4. Keep `RecordId`, the UTC time, Provider, Event ID, MachineName, and Message for every event.
5. An Event ID hit is only behavioral evidence, not a final malicious assessment.
6. Cross-check events with account, process, file, network, or persistence evidence.
7. The timeline must separate confirmed, reasonable inference, not yet confirmed, and contradicted evidence.

## High-value events

- Logon: 4624, 4625, 4672
- Process: 4688
- Service: 4697, 7045
- Scheduled task: 4698, 4702
- Account / group: 4720, 4722, 4728, 4732, 4756
- Log clearing: 1102, 104
- PowerShell: 4103, 4104
- Defender: 1116, 1117, 5007
- RDP: 1149, 21, 24, 25
- WMI: 5857–5861

## Output

- Investigation time range
- Successful / failed channels
- Event timeline
- High-priority events
- Legitimate explanations
- Evidence gaps
- Follow-up MCP collection

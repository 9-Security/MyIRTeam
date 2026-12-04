---
name: endpoint-context
description: Collect Defender, local users / Administrators, and the current network environment as endpoint context evidence for an event investigation.
---

# Endpoint security context

English | [繁體中文](../../docs/zh-TW/agents/skills/endpoint-context.md)

## Tools

- `local-forensic/collect_defender_context`
- `local-forensic/list_local_users_and_admins`
- `local-forensic/collect_network_context`

## Principles

- A Defender exclusion is not malicious by itself; cross-check it with processes, files, and the event timeline.
- An unavailable Defender cmdlet does not mean the endpoint has no antivirus.
- Cross-check Administrators membership with account creation / group change events.
- DNS cache, ARP, routes, and proxy settings are current state, not historical activity.
- Do not modify Defender, account, group, or network settings.

## Output

- Defender state, exclusions, and recent detections
- Local users and administrators
- Current network context
- Correlation with the main event
- Limitations and next steps

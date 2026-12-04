---
name: persistence-crosscheck
description: Cross-check Autoruns persistence items with services, scheduled tasks, and permanent WMI subscriptions.
---

# Persistence cross-check

English | [繁體中文](../../docs/zh-TW/agents/skills/persistence-crosscheck.md)

## Tools

- `local-forensic/list_services`
- `local-forensic/list_scheduled_tasks`
- `local-forensic/list_wmi_subscriptions`

## Rules

1. Prefer targeted queries by the names or paths Autoruns already identified.
2. Never treat the existence of a service, task, or WMI subscription as malicious by itself.
3. Compare at least the name, path / command, account, StartMode / trigger, and current state.
4. When a task action, service PathName, or WMI consumer disagrees with Autoruns, mark it `CONTRADICTED`.
5. A failed query or insufficient privileges is an evidence limitation.
6. Do not modify, disable, or delete any persistence configuration.

## Output

- Matching Autoruns items
- Structured configuration evidence
- Correlation state
- Reasons for suspicion
- Legitimate possibilities
- Evidence gaps

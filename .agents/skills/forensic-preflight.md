---
name: forensic-preflight
description: Before formal collection, confirm the current Windows host, privileges, time zone, and whether the bundled forensic tools are available.
---

# Forensic environment preflight

English | [繁體中文](../../docs/zh-TW/agents/skills/forensic-preflight.md)

## Goal

Before collecting Autoruns, establish this investigation's host and tool baseline, so that a missing tool, insufficient privileges, or the wrong target is not mistaken for missing evidence.

## Tools

Call only:

`local-forensic/get_forensic_context`

## Must confirm

- The `schema_version` MCP returns
- `collected_at_utc`
- Hostname, OS, build, architecture
- Current user, domain, administrator state
- Time zone
- Whether `autorunsc64.exe`, `sigcheck64.exe`, `tcpvcon64.exe`, and `handle64.exe` exist and match their SHA-256 pins (`pin_verified`)
- Whether the tools' SHA-256, size, and version fields were obtained

## Failure handling

- MCP tool not found: stop the affected flow and report that the client/server is not loaded; do not modify configuration or tools yourself during the investigation. Reloading is separate maintenance work; start a new investigation after it.
- Bundled EXE missing: stop relying on that tool and report the deployment gap; do not download, repair, or create a replacement script yourself during the investigation. Start a new investigation after the tool is deployed.
- Not an administrator: you can continue collecting the visible evidence, but mark that process paths, command lines, DLLs, or system-level Autoruns may be incomplete.
- Hostname or OS is not the expected target: stop and explain the target mismatch.

## Output contract

Output a short preflight summary and set:

- `PREFLIGHT_OK`: the required MCP and Autorunsc are available.
- `PREFLIGHT_DEGRADED`: you can continue, but there are privilege or non-core tool limitations.
- `PREFLIGHT_FAILED`: the Autoruns baseline cannot be obtained; stop the investigation.

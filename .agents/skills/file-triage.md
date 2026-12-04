---
name: file-triage
description: Targeted metadata, hash, ADS, signature, handle, process, and network investigation of an explicit file path.
---

# Suspicious file triage

English | [繁體中文](../../docs/zh-TW/agents/skills/file-triage.md)

## Tool order

1. `local-forensic/get_file_metadata`
2. `local-forensic/check_file_signatures`
3. `local-forensic/list_open_handles`
4. `local-forensic/list_running_processes`
5. `local-forensic/list_network_connections`, only when the corresponding process exists
6. `local-forensic/list_loaded_dlls`, only when module evidence is needed

## Rules

- Handle only an explicit file path pointed out by the user or by existing MCP evidence.
- Never scan the whole disk by default.
- A hash is only an identifier; without external intelligence evidence, do not declare it malicious.
- ADS, a missing signature, an unfamiliar publisher, or an open handle cannot prove malice by itself.
- Cross-check file timestamps with the Event Log, Prefetch, Amcache, or MFT.
- Do not delete, quarantine, execute, or upload the file.

## Output

- Path and existence
- Metadata, hash, version, signature, and publisher
- Alternate Data Streams
- Open handles
- Process / network / DLL correlation
- Risk signals, legitimate explanations, and evidence gaps

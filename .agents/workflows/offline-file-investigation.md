---
description: Static investigation of an allowlisted offline file covering structure, PE, entropy, strings, capa, and optional YARA, without ever executing the sample.
---

# /offline-file-investigation <path>

English | [繁體中文](../../docs/zh-TW/agents/workflows/offline-file-investigation.md)

This AGY alias maps to the agent-neutral `offline-file-investigation` workflow.

1. Verify the analyzers and their SHA-256.
2. Inventory the file metadata / hashes.
3. Parse the format, entropy, PE sections, overlay, and bounded strings with `inspect_binary_file`.
4. Add static capability enrichment with capa; scan with YARA only when reviewed YARA rules are available and would affect the reading.
5. The main AI agent does causality, counter-evidence, limitations, and the report.

Do not execute, modify, upload, quarantine, or delete the file; no single hash, timestamp, entropy, string, capa, or YARA hit is a malicious verdict.

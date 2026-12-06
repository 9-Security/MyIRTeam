---
description: Read-only offline parsing and targeted enrichment of an allowlisted EVTX, Prefetch, Amcache, Registry, or NTFS artifact.
---

# /offline-artifact-investigation <path> <type>

English | [繁體中文](../../docs/zh-TW/agents/workflows/offline-artifact-investigation.md)

This AGY alias maps to the agent-neutral `offline-artifact-investigation` workflow. `type` must be
`evtx`, `prefetch`, `amcache`, `registry`, or `ntfs`.

1. Verify the tools and their SHA-256 with `get_artifact_forensic_info`.
2. For a standalone artifact, record the source metadata and SHA-256 with `inventory_evidence_path`; for a ZIP member, confirm an exact, unique, parseable member with `inventory_archive_members` and record the coverage of each artifact.
3. Parse a standalone artifact with `parse_windows_artifact_with_eztools` and a ZIP member with `parse_archive_member_with_eztools` into bounded CSV. A Registry or Amcache companion is limited to the same-directory `.LOG1/.LOG2` with the same hive name.
4. Only when it would change the reading, add Hayabusa for EVTX, or binary inspection / capa / YARA for program files; standalone artifacts and ZIP members must each use their own tools.
5. The main AI agent completes causality, counter-evidence, limitations, and the report; a tool hit is not a malicious verdict.

Do not execute or modify the artifact, do not pass an arbitrary RECmd batch, and do not extract a ZIP with a shell or work around MCP with a CLI.

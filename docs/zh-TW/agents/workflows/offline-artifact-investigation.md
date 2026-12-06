---
description: 對 allowlisted EVTX、Prefetch、Amcache、Registry 或 NTFS artifact 做唯讀離線解析與定向補證。
---

# /offline-artifact-investigation <path> <type>

[English](../../../../.agents/workflows/offline-artifact-investigation.md) | 繁體中文

此 AGY 別名映射到 agent-neutral `offline-artifact-investigation` 工作流。`type` 必須是
`evtx`、`prefetch`、`amcache`、`registry` 或 `ntfs`。

1. 以 `get_artifact_forensic_info` 驗證工具與 SHA-256。
2. Standalone artifact 以 `inventory_evidence_path` 記錄來源 metadata 與 SHA-256；ZIP member 以 `inventory_archive_members` 確認精確、唯一且可解析的 member，並記錄各 artifact coverage。
3. Standalone 以 `parse_windows_artifact_with_eztools`；ZIP member 以 `parse_archive_member_with_eztools` 做 bounded CSV 解析。Registry 與 Amcache companion 只限同目錄、同 hive 名稱的 `.LOG1/.LOG2`。
4. 只有會改變判讀時，才對 EVTX 補 Hayabusa，或對程式檔補 binary inspection／capa／YARA；standalone 與 ZIP member 必須使用各自對應工具。
5. 主 AI agent 完成因果、反證、限制與報告；工具命中不是惡意判決。

不得執行或修改 artifact，不得傳入任意 RECmd batch，不得用 Shell 解壓 ZIP 或用 CLI 繞過 MCP。

---
description: 對 allowlisted 離線檔案做結構、PE、entropy、strings、capa 與選用 YARA 靜態調查，全程不執行樣本。
---

# /offline-file-investigation <path>

[English](../../../../.agents/workflows/offline-file-investigation.md) | 繁體中文

此 AGY 別名映射到 agent-neutral `offline-file-investigation` 工作流。

1. 驗證 analyzer 與 SHA-256。
2. 盤點檔案 metadata／hash。
3. 以 `inspect_binary_file` 解析格式、entropy、PE sections、overlay 與 bounded strings。
4. 以 capa 做靜態 capability enrichment；只有 reviewed YARA rules 可用且會影響判讀時才掃描。
5. 主 AI agent 做因果、反證、限制與報告。

不得執行、修改、上傳、隔離或刪除檔案；單一 hash、timestamp、entropy、string、capa 或 YARA 命中都不是惡意判決。

---
name: forensic-scan
description: 針對 Autoruns 初步覆核清單執行最小必要的簽章、程序、網路與 DLL 定向補證。
---

# 定向鑑識補證

[English](../../../../.agents/skills/forensic-scan.md) | 繁體中文

## 前置條件

必須已有 `review_items`。沒有覆核清單時，不得無目的執行全量補證。

## 工具限制

只能直接調用 `local-forensic` MCP：

- `check_file_signatures`
- `check_file_signatures_batch`
- `list_running_processes`
- `list_network_connections`
- `list_loaded_dlls`

不得建立臨時腳本、使用 Shell 或讀取舊報告。

## 最小化調用策略

1. 對可明確抽出的實體檔案路徑做簽章補證；多個路徑優先使用 `check_file_signatures_batch`。
2. 將需覆核的檔名、完整路徑或 PID 傳給 `list_running_processes`，避免取得無關全量程序。
3. 只有確認相關程序正在執行後，才以 PID 或 Process Name 定向調用 `list_network_connections`。
4. 只有 DLL 資訊可能改變判定時，才調用 `list_loaded_dlls`。
5. 同一證據已在目前對話中取得時不得重複蒐集；不同時間取得的結果必須分開標示。

## 關聯注意事項

- 完整路徑一致可作為強關聯。
- 只有檔名一致而路徑未知，只能視為可能關聯。
- 程序目前未執行，不代表從未執行。
- 目前沒有網路連線，不代表從未連線。
- 已簽章不等同安全；未簽章不等同惡意。
- 檔案不存在只表示目前指定路徑未找到，不證明已刪除或已清除。

## 輸出契約

每個 `review_item` 產生：

- `signature_evidence`
- `process_evidence`
- `network_evidence`
- `module_evidence`
- `collection_times`
- `tool_errors`
- `evidence_gaps`

此階段不輸出主機整體結論。

完成狀態：`ENRICHMENT_COMPLETE` 或 `ENRICHMENT_DEGRADED`。

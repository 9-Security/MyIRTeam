---
name: file-triage
description: 對明確檔案路徑進行 Metadata、Hash、ADS、Signature、Handle、Process 與 Network 定向調查。
---

# 可疑檔案分流

[English](../../../../.agents/skills/file-triage.md) | 繁體中文

## 工具順序

1. `local-forensic/get_file_metadata`
2. `local-forensic/check_file_signatures`
3. `local-forensic/list_open_handles`
4. `local-forensic/list_running_processes`
5. 對應程序存在時才使用 `local-forensic/list_network_connections`
6. 需要模組證據時才使用 `local-forensic/list_loaded_dlls`

## 規則

- 只處理使用者或既有 MCP 證據指出的明確檔案路徑。
- 不得預設全磁碟掃描。
- Hash 只作為識別值；無外部情報證據時不得宣告惡意。
- ADS、未簽章、陌生發行者或 Open Handle 均不能單獨證明惡意。
- 檔案時間戳需與 Event Log、Prefetch、Amcache 或 MFT 交叉驗證。
- 不得刪除、隔離、執行或上傳檔案。

## 輸出

- 路徑與存在性
- Metadata、Hash、Version、Signature 與 Publisher
- Alternate Data Streams
- Open Handle
- Process／Network／DLL 關聯
- 風險訊號、合法解釋與證據缺口

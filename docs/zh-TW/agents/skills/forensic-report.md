---
name: forensic-report
description: 依目前 Workflow 將本次 MCP 證據、@shar 因果關聯與最終覆核整理成對話報告，並在同意後建立新的 HTML 報告。
---

# 鑑識報告輸出

[English](../../../../.agents/skills/forensic-report.md) | 繁體中文

## 共通內容

必須先在目前聊天中輸出，而且除非使用者明確要求檔案，不得建立 Markdown、JSON、HTML 或其他報告檔：

1. 調查類型、目標與時間範圍
2. 工具、權限與證據完整性
3. 整體結論與信心水準
4. 高風險／可疑項目
5. `@shar` 因果關聯摘要
6. 支持與不支持惡意判定的證據
7. 證據矛盾與限制
8. 建議處置

對話報告與任何 HTML 報告都使用使用者提問的語言。標題、表頭、結論標籤與說明跟隨該語言；工具名稱、參數、狀態、路徑、Hash 與其他證據值維持 MCP 回傳的原樣。

## `/infection-investigation`

必須包含 Autoruns 覆核完整性與逐項基準表：

| Category | 啟動項 | 映像路徑／命令 | 發行者 | 單項風險 | 判斷原因 |
|---|---|---|---|---|---|

- 涵蓋本次實際取得的每筆 Autoruns 資料列。
- 大量資料按 Category 分表。
- Baseline 不完整時必須明確標示。

## `/event-investigation`

必須包含：

- 查詢成功與失敗的 Channel
- Event ID、RecordId、UTC 時間、Account、Process／Command Line 與 Message 摘要
- 依 UTC 排序的事件時間線
- Service／Task／WMI／Defender／RDP 等交叉驗證
- 不得把同 Event ID 的不同事件合併成一筆證據

建議表格：

| UTC 時間 | Channel | Event ID | RecordId | 帳號／程序 | 摘要 | 關聯狀態 |
|---|---|---:|---:|---|---|---|

## `/file-investigation`

必須包含：

- Path、存在性、Size、Timestamps
- SHA-256／SHA-1／MD5
- Version、Signature、Publisher
- ADS
- Open Handle
- Process／Parent／Network／DLL 關聯
- 時間戳限制與缺少的歷史執行證據

## 不可虛構

不得虛構 Hash、Process Tree、Timeline、IOC、Threat Intelligence、歷史網路活動或檔案來源。

## HTML 報告

對話報告完成後才以使用者的語言詢問：

> 是否要根據本次對話中的 MCP 證據，在目前專案目錄建立新的 HTML 鑑識報告？

只有明確同意後才建立：

`forensic_report_YYYYMMDD_HHMMSS.html`

限制：

- 只使用本次對話證據。
- 不讀取、修改或覆寫舊報告。
- HTML 必須與對話報告的結論、表格、因果關聯及限制一致。
- 基礎證據未成功取得時不得生成假報告。

完成狀態：`DIALOG_REPORT_COMPLETE`；建立 HTML 後為 `HTML_REPORT_COMPLETE`。

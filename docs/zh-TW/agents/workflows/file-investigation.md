---
description: 對指定 Windows 檔案執行 Metadata、Hash、Signature、ADS、Handle、Process、Network 與 DLL 定向調查。
---

# /file-investigation <path>

[English](../../../../.agents/workflows/file-investigation.md) | 繁體中文

## 狀態機

```text
START
  ↓ forensic-preflight
PREFLIGHT_OK | PREFLIGHT_DEGRADED
  ↓ file-triage
FILE_EVIDENCE_COMPLETE | FILE_EVIDENCE_PARTIAL
  ↓ @shar 因果關聯
CORRELATION_COMPLETE
  ↓ strict-study
ASSESSMENT_COMPLETE
  ↓ forensic-report
DIALOG_REPORT_COMPLETE
```

## 規則

- `<path>` 必須是明確單一檔案。
- 不執行、刪除、隔離、上傳或修改檔案。
- 不做全磁碟搜尋。
- Hash、ADS、未簽章或 Open Handle 均不得單獨等同惡意。
- 只有對應程序存在時才查網路；DLL 僅在會改變判定時查詢。
- 核心流程不等待使用者核准。

## 執行

1. 執行 `forensic-preflight`。
2. 執行 `file-triage`。
3. 切換 `@shar`，關聯 File → Signature → Handle → Process → Network → DLL。
4. 執行 `strict-study`。
5. 執行 `forensic-report`。

## 完成條件

- 路徑、存在性、Metadata、Hash、Signature、ADS
- Handle／Process／Network／DLL 關聯或明確缺口
- 合法解釋、結論與信心水準

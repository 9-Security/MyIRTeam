---
description: 以 Windows Event Log、端點背景與 @shar 因果關聯調查登入、PowerShell、服務、排程、RDP、Defender 與 WMI 事件。
---

# /event-investigation

[English](../../../../.agents/workflows/event-investigation.md) | 繁體中文

適用於可疑登入、PowerShell、服務安裝、排程、帳號異動、RDP、Defender 或 Event Log 清除調查。

## 狀態機

```text
START
  ↓ forensic-preflight
PREFLIGHT_OK | PREFLIGHT_DEGRADED
  ↓ event-triage
EVENT_BASELINE_COMPLETE | EVENT_BASELINE_PARTIAL
  ↓ persistence-crosscheck（有持久化線索時）
  ↓ endpoint-context（有端點背景需求時）
  ↓ @shar 因果關聯
CORRELATION_COMPLETE
  ↓ strict-study
ASSESSMENT_COMPLETE
  ↓ forensic-report
DIALOG_REPORT_COMPLETE
```

## 不可變限制

- 此流程僅適用於這台 live Windows 主機。若使用者的請求針對 Linux、macOS 或其他非 Windows 主機，不得執行此流程或在這台 Windows 主機上執行現場採集；請詢問收集結果路徑，並以 `input_kind="unix_collection"` 重新呼叫 `myirteam-core/resolve_investigation_intent`。
- 只能使用目前對話中的 `local-forensic` MCP 證據。
- 不建立 Subagent、不使用 Shell、不讀取舊報告或 AGY 內部檔案。
- 不得因 Event ID 命中直接宣告入侵。
- 核心流程不等待使用者核准。

## 執行

1. 執行 `forensic-preflight`。
2. 執行 `event-triage`，預設最近 24 小時；若使用者提供時間範圍則優先採用。
3. 若事件指向 Service、Task 或 WMI，執行 `persistence-crosscheck`。
4. 若涉及 Defender、帳號或網路背景，執行 `endpoint-context`。
5. 切換 `@shar`，將 Event、Account、Process、Persistence、File 與 Network 證據按 UTC 重建因果關係。
6. 執行 `strict-study`。
7. 執行 `forensic-report`。

## 完成條件

- 明確時間範圍與 Channel 狀態
- 事件時間線
- 證據關聯與反證
- 結論、信心水準與限制

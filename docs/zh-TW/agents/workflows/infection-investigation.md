---
description: 以狀態機依序完成 Windows Autoruns 持久化基準、定向補證、@shar 因果分析、嚴格覆核與報告輸出。
---

# /infection-investigation

[English](../../../../.agents/workflows/infection-investigation.md) | 繁體中文

使用者詢問「我電腦有中毒嗎」、「幫我檢查是否被入侵」、「這台 Windows 是否可疑」或相近問題時，啟動此流程。

## 預設範圍

未指定目標時，直接調查目前執行 AGY 的 Windows 主機，不先反問。

開始時只需以使用者的語言簡短告知：

```text
我會先確認本機鑑識工具與權限，再以 Autoruns 建立持久化基準，針對需覆核項目補做簽章、程序、網路與必要 DLL 證據，接著由 @shar 進行因果關聯，最後完成嚴格覆核與報告。
```

## 不可變限制

- 此流程僅適用於這台 live Windows 主機。若使用者的請求針對 Linux、macOS 或其他非 Windows 主機，不得執行此流程或在這台 Windows 主機上執行現場採集；請詢問收集結果路徑，並以 `input_kind="unix_collection"` 重新呼叫 `myirteam-core/resolve_investigation_intent`。
- 同一個 AGY 主代理依序切換角色，不建立 Subagent。
- 只能直接調用 `local-forensic` MCP。
- 不得使用 Shell、臨時腳本、內部步驟輸出檔、brain、scratch 或舊報告。
- 不得在調查中修改代理、Skill、Workflow、MCP Server 或設定。
- 不得等待 `@shar` 或使用者核准核心流程。
- MCP 不負責風險分類、因果分析或報告。
- 不得把缺少證據解釋為活動未發生。

## 狀態機

```text
START
  ↓ forensic-preflight
PREFLIGHT_OK | PREFLIGHT_DEGRADED
  ↓ autoruns
BASELINE_COMPLETE | BASELINE_PARTIAL
  ↓ 初步覆核
TRIAGE_COMPLETE
  ↓ forensic-scan
ENRICHMENT_COMPLETE | ENRICHMENT_DEGRADED
  ↓ shar-causal-analysis
CORRELATION_COMPLETE
  ↓ strict-study
ASSESSMENT_COMPLETE
  ↓ forensic-report
DIALOG_REPORT_COMPLETE
  ↓ 使用者選用
HTML_REPORT_COMPLETE
```

## 執行步驟

### 1. 環境預檢

切換至證據蒐集員，執行 `forensic-preflight`。

- `PREFLIGHT_FAILED`：停止調查並說明具體原因。
- `PREFLIGHT_DEGRADED`：繼續，但將限制帶入所有後續結論。

### 2. Autoruns 基準

證據蒐集員執行 `autoruns`。

- 先以 `collect_autoruns(category="*", view="summary")` 取得摘要：列數、各 Category 計數、事實屬性 flags、最多 200 筆 flagged rows、輸出 SHA-256（`output_text_sha256`，autorunsc 各 selector XML 位元組依序串接；`collected_selectors` 有各 selector 的值）與 `autoruns_snapshot_id`。
- 需要更多列時，以 `read_autoruns_snapshot(snapshot_id, ...)` 對**同一 snapshot** 分頁（可依 Category 或 `flagged_only` 篩選）；不得為分頁重新採集。
- `flagged_rows_paging_required=true` 時，以 `flagged_only=true`、不加 Category 篩選，從 `offset=0` 開始分頁（摘要列不是分頁順序的前段）到 `next_offset` 為 null；分頁失敗時將基準標為不完整；讀完所有 flagged rows 前基準不算完整。帶大量 flag 的誘餌列可能把其他列擠出摘要；每個 flag 保留少量名額（`shown_for_flag`），但不能取代分頁。
- 摘要回報 `summary_available=false`（DEGRADED，無法解析任何 Autoruns XML 輸出）時，改用 `view="full"`；full 輸出截斷時，以官方 Category selector 分段重取。摘要 `rows_truncated=true` 時同樣按 Category selector 分段重取摘要，並在報告標示基準不完整。`failed_selectors` 不為空時，這些 selector 的 Category 不在計數與分頁中：以 `category` 設為這些 selector 字母再次調用 `collect_autoruns`，仍失敗者改用 `view="full"`，但這些 Category 的基準須標示不完整：tab 分隔文字可能含偽造列（見 SECURITY.md）。`incomplete_selectors` 列出因列數上限截斷而未解析的 selector。
- Flags 只用於排定覆核優先順序，不是判定；未被 flag 的列不代表已排除。
- 不得讀取 MCP 以外的轉存檔補齊。
- 產生 `review_items`、Baseline 完整性狀態，以及各 Category「逐列覆核數／總列數」。

沒有任何可見 Autoruns 證據時，不得繼續產生主機安全結論。

### 3. 初步覆核

切換至資深鑑識調查員。

只根據啟動位置、啟動方式、檔案存在性及 Autoruns 實際欄位，將項目分成：

- `REVIEW_REQUIRED`
- `LOW_PRIORITY`
- `INSUFFICIENT_DATA`

此階段不得輸出已確認惡意。

### 4. 定向補證

切換至證據蒐集員，執行 `forensic-scan`。

- 只處理 `review_items`。
- 優先批次簽章與定向程序查詢。
- 只有相關程序存在時才查該 PID／名稱的網路連線。
- DLL 僅在可能改變判定時取得。
- Review Item 涉及 Service、Scheduled Task 或 WMI 時，執行 `persistence-crosscheck`。
- 涉及 Defender Detection、Exclusion、帳號或目前網路背景時，執行 `endpoint-context`。
- 工具失敗不使用替代 Shell，改列為證據缺口。

### 5. @shar 因果分析

切換至 `@shar`，執行 `shar-causal-analysis`。

- 重用既有證據。
- 建立 Autorun → File → Signature → Process → Network → DLL 關聯鏈。
- 每個節點標示關聯狀態。
- 最多允許一次會改變判定的定向補證循環。
- 不得宣告使用者核准，也不得停止等待確認。

### 6. 嚴格覆核與最終判定

切換至資深鑑識調查員，執行 `strict-study`。

必須同時說明：

- 支持高風險解釋的證據
- 合法或低風險解釋
- 證據矛盾
- Baseline 與工具限制
- 單項風險、主機整體結論及信心水準

### 7. 報告輸出

切換至報告撰寫員，執行 `forensic-report`。

先完成對話報告，再詢問是否建立 HTML。這個詢問只影響額外檔案，不影響調查、`@shar` 分析或最終判定。

## 失敗與降級策略

| 狀況 | 處理方式 |
|---|---|
| MCP Tool 未註冊 | 停止並回報 client/server 未載入；不得在調查中自行改設定，維護完成後開始新調查 |
| Bundled EXE 缺失 | 停止並回報部署缺口；不得在調查中自行修復或建替代腳本，部署完成後開始新調查 |
| Access denied | 保留錯誤並標示證據不完整 |
| Autoruns 摘要無表頭 | 改用 `view="full"`；full 截斷時以 Category selector 分段重取 |
| Autoruns snapshot 不存在 | server 已重啟或 snapshot 被淘汰；重新取得摘要，不混用不同 snapshot 的列 |
| Signature 失敗 | 不將失敗視為未簽章 |
| Process 未觀察到 | 標示 `NOT_OBSERVED`，不推論從未執行 |
| Network 未觀察到 | 標示目前無可見連線，不推論歷史活動 |
| DLL 無法列舉 | 標示權限或程序狀態限制，不推論沒有模組 |
| Baseline Partial | 不得以 HIGH confidence 宣告未見中毒 |

## 完成條件

核心流程完成必須具備：

- Preflight 狀態
- Autoruns Baseline 與完整性
- 初步覆核清單
- 定向補證或明確工具限制
- `@shar` 因果關聯結果
- 嚴格覆核、整體結論與信心水準
- 對話報告：Snapshot ID、各 Category 列數、所有 flagged 與逐列覆核的項目、未逐列覆核的列數
- 是否建立 HTML 的詢問

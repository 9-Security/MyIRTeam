---
name: autoruns
description: 以 Autoruns 摘要與同一 snapshot 的分頁建立持久化基準與初步覆核清單。
---

# Autoruns 持久化基準

[English](../../../../.agents/skills/autoruns.md) | 繁體中文

## 目標

建立本次調查唯一的 Autoruns 基準，並產生後續定向補證需要的項目清單。

## 工具限制

- 只能使用 `local-forensic/collect_autoruns` 與 `local-forensic/read_autoruns_snapshot`。
- 不得建立解析腳本或改用 Shell。
- MCP 不產生風險分類；分類由 AGY 完成。

## 蒐集順序

1. 先調用 `collect_autoruns(category="*", view="summary")`，記錄 `autoruns_snapshot_id`、`row_count`、`counts_by_category` 與 `output_text_sha256`。
2. 以 `read_autoruns_snapshot` 對同一 snapshot 分頁：`flagged_rows_paging_required=true` 時以 `flagged_only=true` 分頁到 `next_offset` 為 null（帶大量 flag 的誘餌列可能把其他列擠出摘要）；初步判讀需要的 Category（Logon、Scheduled Tasks、Services、WMI 等）逐頁讀取未被 flag 的列。不得為分頁重新採集。`category` 必須是 `counts_by_category` 中的完整名稱（不分大小寫），例如 `Logon` 不會包含 `Winlogon`。
3. 摘要可用且分頁完成時，設定 `BASELINE_COMPLETE`；並記錄各 Category 逐列覆核數與總列數。`failed_selectors` 不為空時，這些 selector 的 Category 不在計數與分頁中：以 `category` 設為這些 selector 字母再次調用 `collect_autoruns`，仍失敗者改用 `view="full"`，但這些 Category 的基準須標示不完整：tab 分隔文字可能含偽造列（見 SECURITY.md）。`incomplete_selectors` 列出因列數上限截斷而未解析的 selector。
4. 摘要回報 `summary_available=false`（無法解析任何 Autoruns XML 輸出）時，改用 `view="full"`；若 full 輸出遭截斷或無法確認完整性，改用官方 Category selector 分段重取，不讀取內部 output file：
   - `b` Boot execute
   - `c` Codecs
   - `d` AppInit DLLs
   - `e` Explorer add-ons
   - `g` Sidebar gadgets
   - `h` Image hijacks
   - `i` Internet Explorer add-ons
   - `k` Known DLLs
   - `l` Logon startups
   - `m` WMI entries
   - `n` Winsock/network providers
   - `o` Office add-ins
   - `p` Printer monitor DLLs
   - `r` LSA security providers
   - `s` Services and non-disabled drivers
   - `t` Scheduled tasks
   - `w` Winlogon entries
5. 分段結果必須保留 Category，不得把不同時間點輸出假裝成同一快照。

## 初步判讀

主要依據：

1. 啟動位置
2. 啟動方式
3. 檔案存在性

補充依據：Signer、Company、Description、Enabled、Profile 與實際回傳欄位。

初步標籤：

- `REVIEW_REQUIRED`
- `LOW_PRIORITY`
- `INSUFFICIENT_DATA`

初步標籤不是惡意結論。Server 回傳的 flags（例如 `empty_company`、`script_host_launcher`）只是事實屬性，用於排定覆核順序；未被 flag 的列不代表已排除。

## 輸出契約

產生：

- `baseline_scope`：全量或已取得的 Category
- `baseline_complete`：true/false
- `collection_time`：MCP 回傳或目前對話可確認的時間
- `autoruns_snapshot_id` 與 `output_text_sha256`
- `row_count`：snapshot 總列數
- `reviewed_row_count`：各 Category 逐列覆核的列數
- `review_items`：需要補證的 Entry、Category、Image Path／Launch String 與理由
- `low_priority_items`
- `insufficient_items`
- `limitations`

完成狀態：`BASELINE_COMPLETE` 或 `BASELINE_PARTIAL`。

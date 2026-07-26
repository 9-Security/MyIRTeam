---
name: autoruns
description: 直接閱讀 Autorunsc 原始 tab-delimited 輸出，建立完整持久化基準與初步覆核清單。
---

# Autoruns 持久化基準

## 目標

建立本次調查唯一的 Autoruns 基準，並產生後續定向補證需要的項目清單。

## 工具限制

- 只能使用 `local-forensic/collect_autoruns`。
- 不得建立解析腳本或改用 Shell。
- MCP 不產生風險分類；分類由 AGY 完成。

## 蒐集順序

1. 先調用 `collect_autoruns`，預設 `category="*"`。
2. 若完整輸出在對話中可見，設定 `BASELINE_COMPLETE`。
3. 若輸出遭截斷或無法確認完整性，改用官方 Category selector 分段重取，不讀取內部 output file：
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
4. 分段結果必須保留 Category，不得把不同時間點輸出假裝成同一快照。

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

初步標籤不是惡意結論。

## 輸出契約

產生：

- `baseline_scope`：全量或已取得的 Category
- `baseline_complete`：true/false
- `collection_time`：MCP 回傳或目前對話可確認的時間
- `visible_row_count`：AGY 實際看見的資料列數
- `review_items`：需要補證的 Entry、Category、Image Path／Launch String 與理由
- `low_priority_items`
- `insufficient_items`
- `limitations`

完成狀態：`BASELINE_COMPLETE` 或 `BASELINE_PARTIAL`。

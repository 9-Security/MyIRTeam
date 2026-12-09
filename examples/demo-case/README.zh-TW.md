# 示範案例 DEMO-2026-001（合成資料）— 5 分鐘上手

[English](README.md) | 繁體中文

不需要真實事件、不需要 `9SEC_EvidW.exe`，在任何作業系統上都能跑完一次完整的
MyIRTeam 調查。案例是一起跨兩台 Windows 主機的虛構入侵，以 IR_Collect JSON 報告
的形式提供。

> **這裡的所有內容都是合成的。** 報告依 IR_Collect 的匯出格式（`summary_v3`、
> `correlation_v1`、`graph_v1`）手工撰寫，不是 IR_Collect 產出，也不含任何真實
> 系統的資料。網域使用保留的 `.invalid` 頂級網域，IP 為私有位址，hash 是固定示範
> 字串的摘要，Guided Hunt 規則 ID 僅供示意。請勿把這些值匯入威脅情資平台。

## 案例內容

| 檔案 | 內容 |
|---|---|
| `evidence/WKSTN-DEMO-01.summary.json` | 工作站：巨集文件、編碼 PowerShell 下載、執行、排程工作、明確憑證使用。另有一條良性線索（使用者目錄下的 Teams），用來練習反證。 |
| `evidence/SRV-DEMO-02.summary.json` | 伺服器：服務帳號網路登入、經 `ADMIN$` 複製檔案、新增自動啟動服務。 |
| `evidence/correlation.json` | 兩台主機共有的實體（執行檔 hash、帳號、來源 IP）與 15 分鐘活動區間。 |
| `evidence/graph-updsvc-hash.json` | 從共有執行檔 hash 展開的關係圖。 |
| [`example-report.md`](example-report.md) | 本案例的完整報告範例（英文），依[報告範本](../../templates/report-template.md)撰寫。 |

## 執行方式

1. **安裝 MCP SDK**（Python 3.11 以上），在專案根目錄執行：

   ```bash
   python -m pip install --require-hashes --only-binary=:all: -r requirements.lock.txt
   ```

2. **註冊 MCP server**：依[主 README](../../README.zh-TW.md) 的「通用 Agent 快速註冊」
   設定 client，並為 `ir-collect` 設定環境變數：

   ```text
   IRCOLLECT_EVIDENCE_ROOTS=examples/demo-case/evidence
   ```

   示範不需要引擎。下方流程表假設沒有安裝 `9SEC_EvidW.exe`；若已安裝，引擎檢查會成功，
   workflow 會經由一般的離線分析步驟，同樣走到讀入報告。

3. **向 agent 提出請求：**

   ```text
   用 deep-analysis 分析這些 IR_Collect 報告：
   examples/demo-case/evidence/WKSTN-DEMO-01.summary.json
   examples/demo-case/evidence/SRV-DEMO-02.summary.json
   examples/demo-case/evidence/correlation.json
   examples/demo-case/evidence/graph-updsvc-hash.json
   ```

   在 Claude Code 也可以使用 prompt `/mcp__myirteam-core__deep-analysis`，並以其中
   一個路徑作為 `input_path`。

## 預期流程

| 步驟 | 工具 | 預期結果 |
|---|---|---|
| 路由 | `myirteam-core/resolve_investigation_intent` | `deep-analysis`，沒有缺少的輸入 |
| 引擎檢查 | `ir-collect/get_ircollect_info` | `FAILED`（沒有 `9SEC_EvidW.exe`） |
| 判斷 | agent | 輸入全部是報告，改走只讀報告的路徑，並把引擎狀態列為限制 |
| 讀入 | `ir-collect/ingest_analysis_report` × 4 | `SUCCESS`；Guided Hunt 線索標為 `UNCONFIRMED` |
| 分析與覆核 | agent | 串起兩台主機的因果鏈；推翻 Teams 線索 |
| 報告 | `myirteam-core/get_report_template` | 依範本 11 個章節回傳對話報告 |

把 agent 的報告和 [`example-report.md`](example-report.md) 比較。好的報告應該：

- 把執行、持久化與橫向移動判為 `CONFIRMED`，但「文件是初始入侵途徑」與「檔案來自該下載」
  只到 `LIKELY`（沒有網路紀錄佐證），釣魚郵件則是 `UNCONFIRMED`；
- 把 AppData 下的 Teams 判為 `CONTRADICTED`，而不是第二個惡意程式；
- 把 SRUM、郵件、網路紀錄與缺少的執行檔列為限制，且不據此推論「沒有其他連線」；
- 以建議的形式提出 L2 升級與圍堵，而不是宣稱自己已經執行；
- 引用 evidence ID 與 ledger 的 `seq`／`prev_record_hash`。

## 驗證保管鏈

上面每一次讀入都寫入 ir-collect 的 ledger（預設 `cases/ledger/ir-collect/<YYYYMMDD>/`）。
從報告取一組 `seq` 與 `prev_record_hash`，執行：

```bash
python -m myirteam_common.ledger verify cases/ledger/ir-collect/<YYYYMMDD>/<file>.jsonl --anchor <seq>:<prev_record_hash>
```

## 練習

1. 請求中拿掉 `graph-updsvc-hash.json`，哪些發現失去支撐？結論會改變嗎？
2. 要求 agent 論證 `NetSyncSvc` 是合法部署。它需要哪些本案例沒有的證據？
3. 為只拿到報告與 ledger 的同事寫一份 L2 交接說明。
4. 請 agent 把報告中的 IoC 匯出成 STIX 2.1，供威脅情資平台使用（`myirteam-core/export_iocs`）。
   哪些指標沒有被匯出？為什麼？案例中的 `.invalid` 網域與私有 IP 會附帶警告，因為它們不是公開指標。

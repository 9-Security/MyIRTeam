---
description: 對「已採集的 artifact 資料夾」以 ir-collect 做離線深度分析、跨主機關聯與調查圖，再交由 @shar 因果關聯、嚴格覆核與報告。
---

# /deep-analysis <folder>

[English](../../../../.agents/workflows/deep-analysis.md) | 繁體中文

使用者提供一個已採集的 artifact 資料夾（KAPE／triage 輸出、解壓後的 IR_Collect case、或收集器 CSV 目錄），要求做離線深度分析時，啟動此流程。此流程唯讀，不碰 live 主機。

沒有提供資料夾時，不得改以 live 主機蒐證替代；請使用者提供路徑，或改用 `/infection-investigation`。

## 不可變限制

- 同一個 AGY 主代理依序切換角色，不建立 Subagent。
- 分析階段只直接調用 `ir-collect` MCP，以及對 ZIP 使用 `artifact-forensic/get_artifact_forensic_info`、`inventory_evidence_path`、`verify_sha256_manifest`、`inventory_archive_members`、`parse_archive_member_with_eztools` 與必要的 ZIP-member Hayabusa／binary inspection／capa／YARA 工具；不得用 Shell、臨時腳本、`local-forensic` 或 IR_Collect CLI 繞過。
- 不得在調查中修改代理、Skill、Workflow、MCP Server 或設定。
- 不得等待 `@shar` 或使用者核准核心流程。
- Guided Hunt 命中是線索，不是判決；風險分類與最終判定不由 MCP 完成。
- 不得把缺少證據或需提權而降級解釋為活動未發生。
- 本流程只做離線分析，不呼叫 `collect_triage_package`；live 採集是 opt-in、預設停用的高影響動作，不屬於任何自動流程。

## 狀態機

```text
START
  ↓ deep-artifact-analysis
DEEP_ANALYSIS_COMPLETE | DEEP_ANALYSIS_DEGRADED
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

### 1. 離線深度分析

切換至證據蒐集員，執行 `deep-artifact-analysis`。

- 先呼叫 `get_ircollect_info`。只有引擎存在、已設定可信 SHA-256 pin 且相符時才算通過驗證；pin 未設定、雜湊不符或引擎缺失則標為證據限制。此時若輸入全部是既有 IR_Collect JSON 報告，仍可只用 `ingest_analysis_report` 繼續；資料夾、ZIP、跨主機關聯與圖擴展則停止。
- ZIP 先以 `get_artifact_forensic_info` 記錄 artifact-forensic 的 server／analyzer 版本、完整性、evidence roots、limits 與不可用工具。
- 再以 `inventory_evidence_path`（`recursive=false`、`include_sha256=false`）盤點 ZIP 的父目錄，只找相鄰的 `<zip>.sha256`，檔名比對不分大小寫。盤點被截斷、不完整或無法判定是否恰有一個 sidecar 時立即停止，不得用 Shell 補看。每個 ZIP 都要完成此步與下一步，才開始分析任何 ZIP。
- sidecar 存在時，以 `verify_sha256_manifest` 驗證 ZIP。只有 ZIP 本身一筆乾淨的 `MATCH` 才繼續；出現 `MISMATCH`、`MISSING`、`INVALID`、`SKIPPED`、無效行或截斷時立即停止，不分析該 ZIP。
- 對每個主機資料夾 `analyze_artifact_folder`（預設對複本分析，證據夾不被改動）。
- ZIP 使用 `analyze_triage_zip`；若 bounded 回應留下實質 raw-artifact 覆蓋缺口，先 `inventory_archive_members` 記錄各類 coverage，再只解析或補證會改變判讀的精確 member。Registry companion 只限同目錄 hive `.LOG1/.LOG2`。
- 兩台以上主機時 `correlate_hosts`；有值得追的種子時 `expand_investigation_graph`；既有報告用 `ingest_analysis_report`。
- 產出 facts 摘要、Guided Hunt 線索、關聯／圖與 `analysis_provenance`。

### 2. @shar 因果分析

切換至 `@shar`，執行 `shar-causal-analysis`。

- 重用既有 ir-collect 證據，把 Guided Hunt 線索與共享實體折進因果關聯鏈。
- 每個節點標示關聯狀態，不得把線索直接當判決。

### 3. 嚴格覆核與最終判定

切換至資深鑑識調查員，執行 `strict-study`。

- 同時說明支持與不支持惡意判定的證據、矛盾、工具與提權限制、單項風險與整體結論及信心水準。

### 4. 報告輸出

切換至報告撰寫員，執行 `forensic-report`。先完成對話報告，再詢問是否建立 HTML。

## 失敗與降級策略

| 狀況 | 處理方式 |
|---|---|
| ir-collect 未註冊 | 停止並回報 client/server 未載入；不得在調查中自行改設定，維護完成後開始新調查 |
| IR_Collect.exe 缺失、pin 未設定或 SHA-256 不符 | 標為引擎不可用／完整性未通過，不宣稱重啟可修復 |
| ZIP 父目錄盤點不完整 | 立即停止，不得用 Shell 補看 sidecar。操作者可把 ZIP 與 sidecar 移到獨立資料夾後開始新調查 |
| ZIP sidecar 不符或無法完整驗證 | 立即停止，不分析該 ZIP；保留驗證結果與限制 |
| 資料夾或 ZIP 在 evidence roots 之外 | 回報設定限制，請使用者調整 `IRCOLLECT_EVIDENCE_ROOTS`；ZIP 的父目錄也必須位於 `ARTIFACT_EVIDENCE_ROOTS` 之下 |
| raw hive 需提權而降級 | 標示為證據缺口，不推論無該類證據 |
| 引擎逾時 | 保留錯誤，標示分析不完整 |

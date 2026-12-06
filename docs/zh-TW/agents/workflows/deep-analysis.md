---
description: 對「已採集的 artifact 資料夾」以 ir-collect 做離線深度分析、跨主機關聯與調查圖，再交由 @shar 因果關聯、嚴格覆核與報告。
---

# /deep-analysis <folder>

[English](../../../../.agents/workflows/deep-analysis.md) | 繁體中文

使用者提供已採集的 artifact 資料夾或 triage ZIP（解壓後的 IR_Collect case、UAC 收集結果，或 KAPE、Velociraptor 等其他收集工具的封包），要求做離線深度分析時，啟動此流程。引擎只從 IR_Collect 輸出與 UAC 收集結果建立 facts；其他封包改由 `artifact-forensic` 分析原始證物。此流程唯讀，不碰 live 主機。

沒有提供資料夾時，不得改以 live 主機蒐證替代；請使用者提供路徑，或改用 `/infection-investigation`。

## 不可變限制

- 同一個 AGY 主代理依序切換角色，不建立 Subagent。
- 分析階段只直接調用 `ir-collect` MCP，以及對 ZIP 使用 `artifact-forensic/get_artifact_forensic_info`、`inventory_evidence_path`、`verify_sha256_manifest`、`inventory_archive_members`、`parse_archive_member_with_eztools` 與必要的 ZIP-member Hayabusa／binary inspection／capa／YARA 工具，對引擎無法解析的資料夾則使用 `parse_windows_artifact_with_eztools`、`analyze_evtx_with_hayabusa`、`inspect_binary_file`、`analyze_file_with_capa` 與 `scan_file_with_yara`；不得用 Shell、臨時腳本、`local-forensic` 或 IR_Collect CLI 繞過。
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

- 先呼叫 `get_ircollect_info`。只有引擎存在、已設定可信 SHA-256 pin 且相符時才算通過驗證；pin 未設定、雜湊不符或引擎缺失則標為證據限制。在 `engine-unavailable-decision` 時不得執行引擎。僅在 `ir-collect` server 已載入時以 `ingest_analysis_report` 納入既有 IR_Collect JSON 報告；否則記為未分析。已納入的報告保留其引擎 facts、Guided Hunt 線索與關聯。以 `artifact-forensic` 分析原始證物的資料夾與 ZIP 沒有引擎 facts 或 Guided Hunt（ZIP 仍須先通過 sidecar 檢查）；新的跨主機關聯與圖擴展都無法使用。
- ZIP 先以 `get_artifact_forensic_info` 記錄 artifact-forensic 的 server／analyzer 版本、完整性、evidence roots、limits 與不可用工具。
- 再以 `inventory_evidence_path`（`recursive=false`、`include_sha256=false`）盤點 ZIP 的父目錄，只找相鄰的 `<zip>.sha256`，檔名比對不分大小寫。盤點被截斷、不完整或無法判定是否恰有一個 sidecar 時立即停止，不得用 Shell 補看。每個 ZIP 都要完成此步與下一步，才開始分析任何 ZIP。
- sidecar 存在時，以 `verify_sha256_manifest` 驗證 ZIP。只有 ZIP 本身一筆乾淨的 `MATCH` 才繼續；出現 `MISMATCH`、`MISSING`、`INVALID`、`SKIPPED`、無效行或截斷時立即停止，不分析該 ZIP。
- （僅驗證通過的引擎。）對每個主機資料夾 `analyze_artifact_folder`（預設對複本分析，證據夾不被改動）。
- （僅驗證通過的引擎。）ZIP 使用 `analyze_triage_zip`；若 bounded 回應留下實質 raw-artifact 覆蓋缺口，先 `inventory_archive_members` 記錄各類 coverage，再只解析或補證會改變判讀的精確 member。Registry 與 Amcache companion 只限同目錄 hive `.LOG1/.LOG2`。
- 依每個結果（包括錯誤結果）附帶的 `input_layout` 逐一分流各輸入，全部輸入處理完才做關聯。引擎不可用時，每個資料夾與 ZIP 直接分流到原始證物分析（沒有 `input_layout`）。`kind` 為 `unrecognized` 或 `undetermined`、引擎沒有產出任何 fact（`fact_count` 0），或引擎、ZIP 解壓失敗時，代表引擎無法解析這份封包（例如 KAPE 或 Velociraptor 的收集結果）：說明引擎 facts、Guided Hunt、跨主機關聯與圖擴展都不涵蓋它，不得把空結果解讀為沒有活動，改為分析原始證物。`mixed` 時保留引擎結果，並對其 `unmarked_subtrees` 這樣做。ZIP 使用 `inventory_archive_members` 與 ZIP-member 工具；資料夾先呼叫 `get_artifact_forensic_info`，以 `inventory_evidence_path`（`recursive=true`）盤點，再逐一用 `parse_windows_artifact_with_eztools`、`analyze_evtx_with_hayabusa` 或 binary 工具分析。涵蓋與問題相關的證物類型，每個輸入最多 12 項，其餘列為缺口。結果太大時先用 `contains_any` 與 `fields` 縮小範圍；每項最多 5 次後續呼叫可改 `contains_any` 或以 `record_offset` 翻頁，不算新的一項，仍未讀到的列（`next_record_offset` 不為 null）列為缺口。回應為了符合客戶端大小上限而截斷時，同樣從 `next_record_offset` 接著讀。Security 等登入相關日誌以 `min_level="low"` 執行 Hayabusa（大量登入失敗屬 low 等級規則），翻頁前先看涵蓋全部符合列的 `rule_title_counts`；`rule_title_count_complete` 為 false 時，它只列出最常見的規則名稱，以及 high 與 critical 等級的規則；`severe_rule_titles_complete` 表示是否有 high 或 critical 規則未列出。沒有 fact 的 `uac` 收集結果只記錄為限制，因為這些解析工具是給 Windows 用的。
- （僅驗證通過的引擎。）兩台以上主機時 `correlate_hosts`；有值得追的種子時 `expand_investigation_graph`。
- `ir-collect` server 已載入時，既有 IR_Collect JSON 報告用 `ingest_analysis_report`。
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
| ir-collect 未註冊 | 回報 client/server 未載入，視為引擎不可用：資料夾與 ZIP 只以 `artifact-forensic` 分析原始證物；不得在調查中自行改設定 |
| 9SEC_EvidW.exe 缺失、pin 未設定或 SHA-256 不符 | 標為引擎不可用／完整性未通過，絕不執行它；改做原始證物分析，並回報缺少引擎涵蓋；不宣稱重啟可修復 |
| ZIP 父目錄盤點不完整 | 立即停止，不得用 Shell 補看 sidecar。操作者可把 ZIP 與 sidecar 移到獨立資料夾後開始新調查 |
| ZIP sidecar 不符或無法完整驗證 | 立即停止，不分析該 ZIP；保留驗證結果與限制 |
| 資料夾或 ZIP 在 evidence roots 之外 | 回報設定限制；引擎分析需要 `IRCOLLECT_EVIDENCE_ROOTS`，資料夾的原始證物分析需要 `ARTIFACT_EVIDENCE_ROOTS`，ZIP 的父目錄必須位於 `ARTIFACT_EVIDENCE_ROOTS` 之下 |
| 其他收集工具的封包（不是 IR_Collect 或 UAC 格式，或引擎沒有產出 fact） | 以 `artifact-forensic` 分析原始證物；說明引擎 facts、Guided Hunt、跨主機關聯與圖擴展不涵蓋它 |
| raw hive 需提權而降級 | 標示為證據缺口，不推論無該類證據 |
| 引擎逾時 | 保留錯誤，標示分析不完整 |

---
description: 對「已採集的 artifact 資料夾」以 ir-collect 做離線深度分析、跨主機關聯與調查圖，再交由 @shar 因果關聯、嚴格覆核與報告。
---

# /deep-analysis <folder>

[English](../../../../.agents/workflows/deep-analysis.md) | 繁體中文

使用者提供已採集的 artifact 資料夾、triage ZIP 或 Linux／macOS UAC 收集結果（`input_kind="unix_collection"`，資料夾或 `.tar`／`.tar.gz`／`.tgz`／ZIP，或解壓後的 IR_Collect case，或 KAPE、Velociraptor 等其他收集工具的封包），要求做離線深度分析時，啟動此流程。引擎只從 IR_Collect 輸出與 UAC 收集結果建立 facts（不含 macOS unified logs、磁碟映像或記憶體分析）；其他 Windows 封包改由 `artifact-forensic` 分析原始證物。此流程唯讀，不碰 live 主機。

沒有提供資料夾或壓縮檔路徑時，不得改以 live 主機蒐證替代；請使用者提供收集路徑。針對 Linux、macOS 或其他 Unix 請求絕不提議改用 `/infection-investigation`（它僅適用於 live Windows 主機）。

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

- 先呼叫 `get_ircollect_info`。只有引擎存在、已設定可信 SHA-256 pin 且相符時才算通過驗證；pin 未設定、雜湊不符或引擎缺失則標為證據限制。在 `engine-unavailable-decision` 時不得執行引擎。僅在 `ir-collect` server 已載入時以 `ingest_analysis_report` 納入既有 IR_Collect JSON 報告；否則記為未分析。已納入的報告保留其引擎 facts、Guided Hunt 線索與關聯。UAC 收集結果，或任何配置為 `uac` 的輸入（含 `unix_collection` 輸入），絕不送往只有 Windows 解析器的 `artifact-forensic`；引擎不可用時記錄為覆蓋限制，絕不解讀為活動未發生。引擎不可用時沒有 `input_layout`：頂層含有 `uac.log` 的資料夾或壓縮檔，或使用者稱為 UAC、Linux 或 macOS 收集結果的輸入，一律視為 UAC 收集結果（絕不送往 Windows raw-folder 路徑，記錄為覆蓋限制）。由於 `artifact-forensic` 只讀取 ZIP 壓縮檔，沒有引擎 facts 的非 UAC TAR、TAR.GZ 或 TGZ 壓縮檔會記錄為覆蓋限制，不送往原始證物路徑。以 `artifact-forensic` 分析原始證物的非 UAC 資料夾與 ZIP 沒有引擎 facts 或 Guided Hunt（每個 triage archive 仍須先通過 sidecar 檢查）；新的跨主機關聯與圖擴展都無法使用。
- 對於 triage archive（ZIP、TAR、TAR.GZ 或 TGZ，含 `unix_collection` 輸入），先以 `get_artifact_forensic_info` 記錄 artifact-forensic 的 server／analyzer 版本、完整性、evidence roots、limits 與不可用工具。
- 再以 `inventory_evidence_path`（`recursive=false`、`include_sha256=false`）盤點壓縮檔的父目錄，只找相鄰的 `<archive>.sha256`，檔名比對不分大小寫。盤點被截斷、不完整或無法判定是否恰有一個 sidecar 時立即停止，不得用 Shell 補看。每個提供的 triage archive 都要完成此步與下一步，才開始分析任何壓縮檔。
- sidecar 存在時，以 `verify_sha256_manifest` 驗證壓縮檔。只有壓縮檔本身一筆乾淨的 `MATCH` 才繼續；出現 `MISMATCH`、`MISSING`、`INVALID`、`SKIPPED`、無效行或截斷時立即停止，不分析該壓縮檔。
- （僅驗證通過的引擎。）對每個主機資料夾 `analyze_artifact_folder`（預設對複本分析，證據夾不被改動）。
- （僅驗證通過的引擎。）triage archive（`.zip`、`.tar`、`.tar.gz` 或 `.tgz`，須先通過 sidecar 檢查）使用 `analyze_triage_zip`；對非 UAC ZIP，若 bounded 回應留下實質 raw-artifact 覆蓋缺口，先 `inventory_archive_members` 記錄各類 coverage，再只解析或補證會改變判讀的精確 member。Registry 與 Amcache companion 只限同目錄 hive `.LOG1/.LOG2`。絕不將 UAC 收集結果或 TAR 壓縮檔送往僅支援 ZIP 的 `artifact-forensic` 壓縮檔工具。
- 依每個結果（包括錯誤結果）附帶的 `input_layout` 逐一分流各輸入，全部輸入處理完才做關聯。UAC 收集結果，或任何 `input_layout.kind` 為 `uac` 的輸入（含 `unix_collection` 輸入），絕不送往只有 Windows 解析器的 `artifact-forensic`：引擎不可用，或引擎沒有產出任何 fact（`fact_count` 0，或引擎、解壓失敗）時，記錄為覆蓋限制，絕不解讀為活動未發生。當 `input_layout.kind` 為 `uac` 且引擎有回傳 facts 時，保留引擎結果（facts、跨主機關聯、攻擊路徑圖與 Guided Hunt 皆比照 IR_Collect 案例適用），回報 `uac` 區塊（`collection_claims` 中來自 `uac.log` 的未驗證宣稱：作業系統、主機名稱與採集時間，以及 `parse_coverage`），並把 `not_parsed_by_engine` 列為覆蓋限制、絕不解讀為活動未發生（在 `mixed` 配置中，UAC 部分依此分支處理）。關聯 UAC 結果時，綜合判讀 Unix fact 來源（`UacAuth`、`UacJournalEvent`、帳號、shell 歷史、持久化、程序與網路）。在驗證資料列中，`Origin` 為 `verified`、`unverified` 或空白（純文字 `auth.log`／`syslog` 資料列）；務必從 `Origin` 欄位本身讀取，絕不從 `Details` 讀取。任何 `Origin` 不是 `verified` 的列，以及任何標記為 `user_suspicious` 或 `remote_ambiguous` 的列，一律僅為線索：任何本機使用者都能用 `logger` 偽造這類資料列，遠端用戶端也能偽造使用者名稱。即使是 `verified` 列，也只是待交叉佐證的事實，不是判決。引擎不可用時沒有 `input_layout`：頂層含有 `uac.log` 的資料夾或壓縮檔，或使用者稱為 UAC、Linux 或 macOS 收集結果的輸入，一律視為 UAC 收集結果，絕不送往 Windows raw-folder 路徑，並記錄為覆蓋限制。對於非 UAC 輸入，引擎不可用時，每個非 UAC 資料夾與 ZIP 直接分流到原始證物分析（沒有 `input_layout`）。當 `input_layout.kind` 為 `windows_tree`（保留原始路徑的 Windows 檔案，例如 KAPE、Velociraptor、CyLR 的收集結果或手動複製）且引擎有回傳 facts 時，保留引擎結果：facts、跨主機關聯與 Guided Hunt 皆比照 IR_Collect 案例適用。引擎只讀取其中一個 Windows 安裝的選定事件記錄、Prefetch、`$MFT` 與 SRUM。把每則載入警告（未讀的記錄、略過的事件、其他安裝）列為覆蓋限制、絕不解讀為活動未發生。引擎結果絕不取代這份輸入的原始證物路徑：引擎不執行 Sigma 規則，沒有 Guided Hunt 線索也不代表沒有事發生。一律接著使用 `artifact-forensic`：先對 Security 與 System 記錄，以及存在的每個 PowerShell、Windows Defender、TaskScheduler 與 TerminalServices 記錄執行 Hayabusa（引擎讀過的、EZ Tools 無法解析的也要），再解析引擎沒有讀取的部分，例如 SYSTEM、SOFTWARE 與使用者 hive、Amcache、排程工作、有意義的未讀記錄，以及其他安裝。非 UAC 輸入的 `kind` 為 `unrecognized` 或 `undetermined`、引擎沒有產出任何 fact（`fact_count` 0），或引擎、ZIP 解壓失敗時，代表引擎無法解析這份封包（例如沒有保留原始路徑的零散檔案）：說明引擎 facts、Guided Hunt、跨主機關聯與圖擴展都不涵蓋它，不得把空結果解讀為沒有活動，改為分析原始證物。`mixed` 時保留引擎結果（其中 UAC 部分依上述 UAC 分支處理），並對其 `unmarked_subtrees` 這樣做。非 UAC ZIP 使用 `inventory_archive_members` 與 ZIP-member 工具；由於 `artifact-forensic` 只讀取 ZIP 壓縮檔，沒有引擎 facts 的非 UAC TAR、TAR.GZ 或 TGZ 壓縮檔會記錄為覆蓋限制、絕不解讀為活動未發生，亦不送往原始證物路徑；非 UAC 資料夾先呼叫 `get_artifact_forensic_info`，以 `inventory_evidence_path`（`recursive=true`）盤點，再逐一用 `parse_windows_artifact_with_eztools`、`analyze_evtx_with_hayabusa` 或 binary 工具分析。涵蓋與問題相關的證物類型，每個輸入最多 12 項，其餘列為缺口。結果太大時先用 `contains_any` 與 `fields` 縮小範圍；每項最多 5 次後續呼叫可改 `contains_any` 或以 `record_offset` 翻頁，不算新的一項，仍未讀到的列（`next_record_offset` 不為 null）列為缺口。回應為了符合客戶端大小上限而截斷時，同樣從 `next_record_offset` 接著讀。Security 等登入相關日誌以 `min_level="low"` 執行 Hayabusa（大量登入失敗屬 low 等級規則），翻頁前先看涵蓋全部符合列的 `rule_title_counts`；`rule_title_count_complete` 為 false 時，它只列出最常見的規則名稱，以及 high 與 critical 等級的規則；`severe_rule_titles_complete` 表示是否有 high 或 critical 規則未列出。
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
| ir-collect 未註冊 | 回報 client/server 未載入，視為引擎不可用：絕不把 UAC 收集結果送往 `artifact-forensic`（記錄為覆蓋限制）；非 UAC 資料夾與 ZIP 只以 `artifact-forensic` 分析原始證物；不得在調查中自行改設定 |
| 9SEC_EvidW.exe 缺失、pin 未設定或 SHA-256 不符 | 標為引擎不可用／完整性未通過，絕不執行它；UAC 收集結果維持記錄為覆蓋限制（絕不送往 `artifact-forensic`），非 UAC 輸入改做原始證物分析並回報缺少引擎涵蓋；不宣稱重啟可修復 |
| 壓縮檔父目錄盤點不完整 | 立即停止，不得用 Shell 補看 sidecar。操作者可把壓縮檔與 sidecar 移到獨立資料夾後開始新調查 |
| 壓縮檔 sidecar 不符或無法完整驗證 | 立即停止，不分析該壓縮檔；保留驗證結果與限制 |
| 資料夾或壓縮檔在 evidence roots 之外 | 回報設定限制；引擎分析需要 `IRCOLLECT_EVIDENCE_ROOTS`，資料夾的原始證物分析需要 `ARTIFACT_EVIDENCE_ROOTS`，triage archive 的父目錄必須位於 `ARTIFACT_EVIDENCE_ROOTS` 之下 |
| 其他收集工具的封包（不是 IR_Collect 或 UAC 格式，或引擎沒有產出 fact） | 以 `artifact-forensic` 分析原始證物；說明引擎 facts、Guided Hunt、跨主機關聯與圖擴展不涵蓋它 |
| raw hive 需提權而降級 | 標示為證據缺口，不推論無該類證據 |
| 引擎逾時 | 保留錯誤，標示分析不完整 |

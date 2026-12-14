---
name: deep-artifact-analysis
description: 對已採集的 artifact 資料夾以 ir-collect MCP 做離線深度分析，取得驗證過的 facts 與 ATT&CK Guided Hunt 線索、跨主機關聯與調查圖。
---

# 離線深度 Artifact 分析

[English](../../../../.agents/skills/deep-artifact-analysis.md) | 繁體中文

此技能用於「已採集好的 artifact 資料夾」、triage ZIP 或 Linux／macOS UAC 收集結果（`input_kind="unix_collection"`，資料夾或 `.tar`／`.tar.gz`／`.tgz`／ZIP，或解壓後的 IR_Collect case，或 KAPE、Velociraptor 等其他收集工具的封包），不是 live 主機蒐證。引擎只從 IR_Collect 輸出與 UAC 收集結果建立 facts（不含 macOS unified logs、磁碟映像或記憶體分析）；其他 Windows 封包請以 `artifact-forensic` 分析原始證物。全程唯讀，不碰 live 主機。

## 前置條件

- 必須有明確的資料夾或壓縮檔路徑。引擎分析要求路徑位於 ir-collect 的 evidence roots 之下；原始證物分析要求位於 artifact-forensic 的 evidence roots（`ARTIFACT_EVIDENCE_ROOTS`）之下。對於 triage archive（ZIP、TAR、TAR.GZ 或 TGZ，含 `unix_collection` 輸入），其父目錄也必須位於 artifact-forensic 的 evidence roots 之下，才能找到並驗證 `<archive>.sha256` sidecar。
- 沒有路徑時不得自行對 live 主機蒐證來替代；請使用者提供收集路徑（針對 Linux、macOS 或其他 Unix 請求絕不提議改走 live Windows 流程）。

## 工具限制

主要調用 `ir-collect` MCP：

- `get_ircollect_info`
- `analyze_artifact_folder`
- `analyze_triage_zip`
- `ingest_analysis_report`
- `correlate_hosts`
- `expand_investigation_graph`

ZIP sidecar、member 盤點、必要的定向 raw-artifact 補證，以及引擎無法解析的封包之原始證物，可調用 `artifact-forensic` MCP：

- `get_artifact_forensic_info`
- `inventory_evidence_path`
- `verify_sha256_manifest`
- `inventory_archive_members`
- `parse_archive_member_with_eztools`
- `analyze_evtx_archive_member_with_hayabusa`
- `inspect_archive_member_binary`
- `analyze_archive_member_with_capa`
- `scan_archive_member_with_yara`
- `parse_windows_artifact_with_eztools`
- `analyze_evtx_with_hayabusa`
- `inspect_binary_file`
- `analyze_file_with_capa`
- `scan_file_with_yara`

不得使用 Shell、臨時腳本，也不得用 `local-forensic` 或 IR_Collect CLI 繞過 `ir-collect`。

## 調用策略

1. 先呼叫 `get_ircollect_info` 確認引擎存在、已設定可信 SHA-256 pin 且相符，並記錄 `tool_version`。pin 未設定、完整性不符、引擎缺失或 `ir-collect` server 未載入時，標為證據限制，絕不執行引擎。僅在 `ir-collect` server 已載入時以 `ingest_analysis_report` 納入既有 IR_Collect JSON 報告（`summary_v3`／`correlation_v1`／`graph_v1`）；否則記為未分析。已納入的報告保留其引擎 facts、Guided Hunt 線索與關聯。UAC 收集結果，或任何配置為 `uac` 的輸入（含 `unix_collection` 輸入），絕不送往只有 Windows 解析器的 `artifact-forensic`；引擎不可用時記錄為覆蓋限制，絕不解讀為活動未發生。引擎不可用時沒有 `input_layout`：頂層含有 `uac.log` 的資料夾或壓縮檔，或使用者稱為 UAC、Linux 或 macOS 收集結果的輸入，一律視為 UAC 收集結果（絕不送往 Windows raw-folder 路徑，記錄為覆蓋限制）。由於 `artifact-forensic` 只讀取 ZIP 壓縮檔，沒有引擎 facts 的非 UAC TAR、TAR.GZ 或 TGZ 壓縮檔會記錄為覆蓋限制，不送往原始證物路徑。非 UAC 資料夾與 ZIP 直接進行原始證物分析（步驟 7，壓縮檔先完成 sidecar 步驟），沒有引擎 facts 或 Guided Hunt；新的跨主機關聯與圖擴展都無法使用。略過步驟 5、6、8、9。
2. 對於 triage archive（ZIP、TAR、TAR.GZ 或 TGZ，含 `unix_collection` 輸入），在使用其他 artifact-forensic 工具前，先呼叫 `get_artifact_forensic_info`，記錄 server／analyzer 版本、完整性、evidence roots、limits 與不可用工具。可選 analyzer 缺失不阻擋盤點與 sidecar 工具。
3. 以 `inventory_evidence_path`（`recursive=false`、`include_sha256=false`）盤點壓縮檔的父目錄，只選相鄰的 `<archive>.sha256`，檔名比對不分大小寫。盤點被截斷、不完整或無法判定是否恰有一個 sidecar 時立即停止，不得用 Shell 補看。有多個壓縮檔時，每個提供的壓縮檔都要完成此步與下一步，才開始分析任何壓縮檔。
4. sidecar 存在時，以 `verify_sha256_manifest` 驗證壓縮檔。只有壓縮檔本身一筆乾淨的 `MATCH` 才繼續；出現 `MISMATCH`、`MISSING`、`INVALID`、`SKIPPED`、無效行、截斷或無法確認壓縮檔目標時立即停止。
5. 對每個主機資料夾呼叫 `analyze_artifact_folder`（預設 `work_on_copy=true`）；triage archive（`.zip`、`.tar`、`.tar.gz` 或 `.tgz`，須先完成步驟 2–4）呼叫 `analyze_triage_zip`。保留 `guided_hunt.rule_matches`、`fact_source_counts`、`uac`、`provenance`（`tool_version`／`evidence_digest`）。
6. 僅針對非 UAC 的 ZIP 壓縮檔，當 bounded ZIP 回應留下實質 raw-artifact 覆蓋缺口時，才用 `inventory_archive_members` 取得明確 coverage 並找精確 member；結構化 artifact 用 `parse_archive_member_with_eztools`，Registry 與 Amcache companion 只限同目錄 hive `.LOG1/.LOG2`，EVTX／程式檔補證則使用對應 ZIP-member Hayabusa／binary inspection／capa／YARA 工具。絕不將 UAC 收集結果或 TAR 壓縮檔（`.tar`、`.tar.gz` 或 `.tgz`）送往這些僅支援 ZIP 的 `artifact-forensic` 壓縮檔工具，也不得把 ZIP member 送進 standalone 工具或用 Shell 解壓。
7. 依各輸入的 `input_layout`（錯誤結果也會附帶）逐一分流，全部輸入處理完才進行步驟 8。UAC 收集結果，或任何 `input_layout.kind` 為 `uac` 的輸入（含 `unix_collection` 輸入），絕不送往只有 Windows 解析器的 `artifact-forensic`：引擎不可用，或引擎沒有回傳任何 fact（`fact_count` 為 0，或引擎、解壓失敗）時，記錄為覆蓋限制，絕不解讀為活動未發生。當 `input_layout.kind` 為 `uac` 且引擎有回傳 facts 時，保留引擎結果（facts、跨主機關聯、攻擊路徑圖與 Guided Hunt 皆比照 IR_Collect 案例適用），回報 `uac` 區塊（`collection_claims` 中來自 `uac.log` 的未驗證宣稱：作業系統、主機名稱與採集時間，以及 `parse_coverage`），並把 `not_parsed_by_engine` 列為覆蓋限制、絕不解讀為活動未發生。關聯 UAC 結果時，綜合判讀 Unix fact 來源（`UacAuth`、`UacJournalEvent`、帳號、shell 歷史、持久化、程序與網路）。在驗證資料列中，`Origin` 為 `verified`、`unverified` 或空白（純文字 `auth.log`／`syslog` 資料列）；務必從 `Origin` 欄位本身讀取，絕不從 `Details` 讀取。任何 `Origin` 不是 `verified` 的列，以及任何標記為 `user_suspicious` 或 `remote_ambiguous` 的列，一律僅為線索：任何本機使用者都能用 `logger` 偽造這類資料列，遠端用戶端也能偽造使用者名稱。即使是 `verified` 列，也只是待交叉佐證的事實，不是判決。引擎不可用時沒有 `input_layout`：頂層含有 `uac.log` 的資料夾或壓縮檔，或使用者稱為 UAC、Linux 或 macOS 收集結果的輸入，一律視為 UAC 收集結果，絕不送往 Windows raw-folder 路徑，並記錄為覆蓋限制。對於非 UAC 輸入，引擎不可用時，每個非 UAC 資料夾與 ZIP 直接分流到原始證物分析（沒有 `input_layout`）。當 `input_layout.kind` 為 `windows_tree`（保留原始路徑的 Windows 檔案，例如 KAPE、Velociraptor、CyLR 的收集結果或手動複製）且引擎有回傳 facts 時，保留引擎結果：facts、跨主機關聯與 Guided Hunt 皆比照 IR_Collect 案例適用。引擎只讀取其中一個 Windows 安裝的選定事件記錄、Prefetch、`$MFT` 與 SRUM。把每則載入警告（未讀的記錄、略過的事件、其他安裝）列為覆蓋限制、絕不解讀為活動未發生。引擎結果絕不取代這份輸入的原始證物路徑：引擎不執行 Sigma 規則，沒有 Guided Hunt 線索也不代表沒有事發生。一律接著使用 `artifact-forensic`：先對 Security 與 System 記錄，以及存在的每個 PowerShell、Windows Defender、TaskScheduler 與 TerminalServices 記錄執行 Hayabusa（引擎讀過的、EZ Tools 無法解析的也要），再解析引擎沒有讀取的部分，例如 SYSTEM、SOFTWARE 與使用者 hive、Amcache、排程工作、有意義的未讀記錄，以及其他安裝。非 UAC 輸入的 `input_layout.kind` 為 `unrecognized` 或 `undetermined`、`fact_count` 為 0，或引擎、ZIP 解壓失敗時，代表引擎無法解析這份封包：記錄引擎 facts、Guided Hunt、跨主機關聯與圖擴展都不涵蓋它，改為分析原始證物。非 UAC ZIP 使用 `inventory_archive_members` 與 ZIP-member 工具（依需要用 `parse_archive_member_with_eztools`、`analyze_evtx_archive_member_with_hayabusa`、`inspect_archive_member_binary`、`analyze_archive_member_with_capa` 與 `scan_archive_member_with_yara`）；由於 `artifact-forensic` 只讀取 ZIP 壓縮檔，沒有引擎 facts 的非 UAC TAR、TAR.GZ 或 TGZ 壓縮檔會記錄為覆蓋限制、絕不解讀為活動未發生，亦不送往原始證物路徑；非 UAC 資料夾先呼叫 `get_artifact_forensic_info`，以 `inventory_evidence_path`（`recursive=true`）盤點，再逐一選精確檔案用 `parse_windows_artifact_with_eztools` 解析，規則線索有意義時對 EVTX 再用 `analyze_evtx_with_hayabusa`，可疑執行檔則用 `inspect_binary_file`／`analyze_file_with_capa`／`scan_file_with_yara`。涵蓋與問題相關的證物類型，每個輸入最多 12 項、不重複同一項，其餘列為證據缺口。結果太大時先用 `contains_any` 與 `fields` 縮小範圍；每項最多 5 次後續呼叫可改 `contains_any` 或以 `record_offset` 翻頁，不算新的一項，仍未讀到的列（`next_record_offset` 不為 null）列為缺口。回應為了符合客戶端大小上限而截斷時，同樣從 `next_record_offset` 接著讀。Security 等登入相關日誌以 `min_level="low"` 執行 Hayabusa（大量登入失敗屬 low 等級規則），翻頁前先看涵蓋全部符合列的 `rule_title_counts`；`rule_title_count_complete` 為 false 時，它只列出最常見的規則名稱，以及 high 與 critical 等級的規則；`severe_rule_titles_complete` 表示是否有 high 或 critical 規則未列出。ZIP 成員清單太大時，用 `member_offset`、`name_contains_any` 或 `candidate_type` 翻頁或篩選。`mixed` 時保留引擎結果（其中 UAC 部分依上述 UAC 分支處理），只對其 `unmarked_subtrees` 這樣分析。
8. 有兩台以上主機時，呼叫 `correlate_hosts` 找跨主機共享實體（Hash／User／Path／IP／AppId）。
9. 出現值得追的種子實體（例如可疑檔案 Hash）時，用 `expand_investigation_graph` 展開多跳關係。
10. `ir-collect` server 已載入且已有既存的 IR_Collect JSON 報告時，用 `ingest_analysis_report` 納入，不重跑引擎。
11. 同一份分析已在目前對話取得時不得重複執行。

## 關聯注意事項

- **Guided Hunt 命中是由 facts 推導、可解釋的線索，不是判決。** 交給 `@shar` 折進因果關聯，由資深鑑識調查員在 `strict-study` 做反證與最終判定。
- `evidence_digest` 與 `tool_version` 是可呈堂溯源欄位，結論中應保留。
- 完整路徑一致為強關聯；僅檔名一致而路徑不同只能視為可能關聯（同一支 Hash 可跨路徑，屬強關聯）。
- 工具失敗、或某來源需提權才可解析（raw hive）而降級，都是證據缺口，不得解釋為未發生。

## 輸出契約

- `deep_facts_summary`（每個主機的 fact 來源計數與重點）
- `guided_hunt_leads`（規則 id／severity／ATT&CK／證據行，明確標為線索非判決）
- `cross_host_correlation`（若適用）
- `investigation_graph`（若適用）
- `analysis_provenance`（`tool_name`／`tool_version`／`evidence_digest`／是否對複本分析）
- `input_layout_routing`（每個輸入的 `input_layout.kind`、引擎 facts 是否涵蓋，以及改為分析的原始證物）
- `evidence_gaps`

完成狀態：`DEEP_ANALYSIS_COMPLETE` 或 `DEEP_ANALYSIS_DEGRADED`。此階段不輸出主機整體判定；判定由 `strict-study` 完成。

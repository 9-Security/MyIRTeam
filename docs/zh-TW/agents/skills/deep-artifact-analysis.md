---
name: deep-artifact-analysis
description: 對已採集的 artifact 資料夾以 ir-collect MCP 做離線深度分析，取得驗證過的 facts 與 ATT&CK Guided Hunt 線索、跨主機關聯與調查圖。
---

# 離線深度 Artifact 分析

[English](../../../../.agents/skills/deep-artifact-analysis.md) | 繁體中文

此技能用於「已採集好的 artifact 資料夾」或 triage ZIP（解壓後的 IR_Collect case、UAC 收集結果，或 KAPE、Velociraptor 等其他收集工具的封包），不是 live 主機蒐證。引擎只從 IR_Collect 輸出與 UAC 收集結果建立 facts；其他封包請以 `artifact-forensic` 分析原始證物。全程唯讀，不碰 live 主機。

## 前置條件

- 必須有明確的資料夾路徑。引擎分析要求資料夾位於 ir-collect 的 evidence roots 之下；原始證物分析要求位於 artifact-forensic 的 evidence roots（`ARTIFACT_EVIDENCE_ROOTS`）之下。ZIP 的父目錄也必須位於 artifact-forensic 的 evidence roots 之下，才能找到並驗證 sidecar。
- 沒有路徑時不得自行對 live 主機蒐證來替代；改回 live 流程或請使用者提供資料夾。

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

1. 先呼叫 `get_ircollect_info` 確認引擎存在、已設定可信 SHA-256 pin 且相符，並記錄 `tool_version`。pin 未設定、完整性不符、引擎缺失或 `ir-collect` server 未載入時，標為證據限制，絕不執行引擎。僅在 `ir-collect` server 已載入時以 `ingest_analysis_report` 納入既有 IR_Collect JSON 報告（`summary_v3`／`correlation_v1`／`graph_v1`）；否則記為未分析。已納入的報告保留其引擎 facts、Guided Hunt 線索與關聯。資料夾與 ZIP 直接進行原始證物分析（步驟 7，ZIP 先完成 sidecar 步驟），沒有引擎 facts 或 Guided Hunt；新的跨主機關聯與圖擴展都無法使用。略過步驟 5、6、8、9。
2. ZIP 在使用其他 artifact-forensic 工具前，先呼叫 `get_artifact_forensic_info`，記錄 server／analyzer 版本、完整性、evidence roots、limits 與不可用工具。可選 analyzer 缺失不阻擋盤點與 sidecar 工具。
3. 以 `inventory_evidence_path`（`recursive=false`、`include_sha256=false`）盤點 ZIP 的父目錄，只選相鄰的 `<zip>.sha256`，檔名比對不分大小寫。盤點被截斷、不完整或無法判定是否恰有一個 sidecar 時立即停止，不得用 Shell 補看。有多個 ZIP 時，每個 ZIP 都要完成此步與下一步，才開始分析任何 ZIP。
4. sidecar 存在時，以 `verify_sha256_manifest` 驗證 ZIP。只有 ZIP 本身一筆乾淨的 `MATCH` 才繼續；出現 `MISMATCH`、`MISSING`、`INVALID`、`SKIPPED`、無效行、截斷或無法確認 ZIP 目標時立即停止。
5. 對每個主機資料夾呼叫 `analyze_artifact_folder`（預設 `work_on_copy=true`）；ZIP 呼叫 `analyze_triage_zip`。保留 `guided_hunt.rule_matches`、`fact_source_counts`、`provenance`（`tool_version`／`evidence_digest`）。
6. ZIP 的 bounded 回應留下實質 raw-artifact 覆蓋缺口時，才用 `inventory_archive_members` 取得明確 coverage 並找精確 member；結構化 artifact 用 `parse_archive_member_with_eztools`，Registry 與 Amcache companion 只限同目錄 hive `.LOG1/.LOG2`，EVTX／程式檔補證則使用對應 ZIP-member Hayabusa／binary inspection／capa／YARA 工具。不得把 member 送進 standalone 工具或用 Shell 解壓。
7. 依各輸入的 `input_layout`（錯誤結果也會附帶）逐一分流，全部輸入處理完才進行步驟 8。引擎不可用時，每個資料夾與 ZIP 直接分流到原始證物分析（沒有 `input_layout`）。`input_layout.kind` 為 `unrecognized` 或 `undetermined`、`fact_count` 為 0，或引擎、ZIP 解壓失敗時，代表引擎無法解析這份封包：記錄引擎 facts、Guided Hunt、跨主機關聯與圖擴展都不涵蓋它，改為分析原始證物。ZIP 使用 `inventory_archive_members` 與 ZIP-member 工具（依需要用 `parse_archive_member_with_eztools`、`analyze_evtx_archive_member_with_hayabusa`、`inspect_archive_member_binary`、`analyze_archive_member_with_capa` 與 `scan_archive_member_with_yara`）；資料夾先呼叫 `get_artifact_forensic_info`，以 `inventory_evidence_path`（`recursive=true`）盤點，再逐一選精確檔案用 `parse_windows_artifact_with_eztools` 解析，規則線索有意義時對 EVTX 再用 `analyze_evtx_with_hayabusa`，可疑執行檔則用 `inspect_binary_file`／`analyze_file_with_capa`／`scan_file_with_yara`。涵蓋與問題相關的證物類型，每個輸入最多 12 項、不重複同一項，其餘列為證據缺口。結果太大時先用 `contains_any` 與 `fields` 縮小範圍；每項最多 5 次後續呼叫可改 `contains_any` 或以 `record_offset` 翻頁，不算新的一項，仍未讀到的列（`next_record_offset` 不為 null）列為缺口。回應為了符合客戶端大小上限而截斷時，同樣從 `next_record_offset` 接著讀。Security 等登入相關日誌以 `min_level="low"` 執行 Hayabusa（大量登入失敗屬 low 等級規則），翻頁前先看涵蓋全部符合列的 `rule_title_counts`；`rule_title_count_complete` 為 false 時，它只列出最常見的規則名稱，以及 high 與 critical 等級的規則；`severe_rule_titles_complete` 表示是否有 high 或 critical 規則未列出。ZIP 成員清單太大時，用 `member_offset`、`name_contains_any` 或 `candidate_type` 翻頁或篩選。`mixed` 時保留引擎結果，只對其 `unmarked_subtrees` 這樣分析；沒有 fact 的 `uac` 收集結果記錄為限制，因為這些解析工具是給 Windows 用的。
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

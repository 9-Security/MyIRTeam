---
name: deep-artifact-analysis
description: 對已採集的 artifact 資料夾、triage ZIP 或既有 IR_Collect JSON report 做離線深度分析，取得驗證過的 facts 與 ATT&CK Guided Hunt 線索、跨主機關聯與調查圖。
---

# 離線深度 Artifact 分析

此技能用於「已採集好的 artifact 資料夾、triage ZIP 或既有 IR_Collect JSON report」（KAPE／triage 輸出、解壓後的 IR_Collect case、收集器 CSV 目錄或 IR_Collect 收集包），不是 live 主機蒐證。全程唯讀，不碰 live 主機。

## 前置條件

- 必須有明確的 artifact 資料夾、triage ZIP 或 JSON report 路徑。資料夾／report 位於 ir-collect evidence roots；ZIP 與相鄰 sidecar 的父目錄同時位於 ir-collect 與 artifact-forensic evidence roots。
- 沒有路徑時不得自行對 live 主機蒐證來替代；改回 live 流程或請使用者提供資料夾、ZIP 或 report。

## 工具限制

主要調用 `ir-collect` MCP：

- `get_ircollect_info`
- `analyze_artifact_folder`
- `analyze_triage_zip`
- `ingest_analysis_report`
- `correlate_hosts`
- `expand_investigation_graph`

ZIP sidecar、member 盤點與必要的定向 raw-artifact 補證可調用 `artifact-forensic` MCP：

- `get_artifact_forensic_info`
- `inventory_evidence_path`
- `verify_sha256_manifest`
- `inventory_archive_members`
- `parse_archive_member_with_eztools`
- `analyze_evtx_archive_member_with_hayabusa`
- `inspect_archive_member_binary`
- `analyze_archive_member_with_capa`
- `scan_archive_member_with_yara`

不得使用 Shell、臨時腳本，也不得用 `local-forensic` 或 IR_Collect CLI 繞過 `ir-collect`。

## 調用策略

1. 先依 resolver 的 input kind 分流。既有 IR_Collect JSON report 直接呼叫 `ingest_analysis_report`，不要求或執行 IR_Collect.exe。
2. 資料夾／ZIP 才呼叫 `get_ircollect_info` 確認引擎存在、可信 SHA-256 pin 已設定且相符，並記錄 `tool_version`。pin 未設定、完整性不符或引擎缺失時，立即停止且不執行分析。
3. ZIP 在使用 artifact-forensic 前先呼叫 `get_artifact_forensic_info`，記錄 server／analyzer 版本、SHA-256 完整性、evidence roots、limits 與不可用工具限制；可選 analyzer 缺失不阻擋內建 sidecar 操作。
4. ZIP 再呼叫 `inventory_evidence_path` 對父目錄做 `recursive=false` 盤點，只選精確相鄰 `<zip>.sha256`。盤點 truncated、不完整或無法判定時立即停止，不使用 Shell 補看。
5. 精確 sidecar 存在時，呼叫 `verify_sha256_manifest` 驗證 ZIP 本身。只有一筆乾淨、完整的 MATCH 才繼續；MISMATCH、MISSING、INVALID、SKIPPED、truncated 或無法確認 ZIP 目標時立即停止。
6. 對每個主機資料夾呼叫 `analyze_artifact_folder`（預設 `work_on_copy=true`）；ZIP 呼叫 `analyze_triage_zip`。保留 `guided_hunt.rule_matches`、`fact_source_counts`、`provenance`（`tool_version`／`evidence_digest`）。
7. ZIP 的 bounded 回應留下實質 raw-artifact 覆蓋缺口時，才用 `inventory_archive_members` 取得明確 coverage 並找精確 member；結構化 artifact 用 `parse_archive_member_with_eztools`，Registry companion 只限同目錄 hive `.LOG1/.LOG2`，EVTX／程式檔補證則使用對應 ZIP-member Hayabusa／binary inspection／capa／YARA 工具。不得把 member 送進 standalone 工具或用 Shell 解壓。
8. 有兩台以上主機時，呼叫 `correlate_hosts` 找跨主機共享實體（Hash／User／Path／IP／AppId）。
9. 出現值得追的種子實體（例如可疑檔案 Hash）時，用 `expand_investigation_graph` 展開多跳關係。
10. 同一份分析已在目前對話取得時不得重複執行。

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
- `evidence_gaps`

完成狀態：`DEEP_ANALYSIS_COMPLETE` 或 `DEEP_ANALYSIS_DEGRADED`。此階段不輸出主機整體判定；判定由 `strict-study` 完成。

# MyIRTeam 通用 AI Agent 工作區

本專案是一個以 Windows Autoruns 為主軸、透過 MCP 提供能力的本地鑑識教學環境。核心契約與特定 agent runtime 無關；先讀 `BOOTSTRAP.md`、`AI_AGENT_GUIDE.md` 與 `agent-manifest.json`。`.agents/` 是 AGY 相容 adapter,不是使用核心 MCP 的必要條件。

## 規則優先順序

1. 目前使用者指令
2. 本檔案、`BOOTSTRAP.md` 與 `AI_AGENT_GUIDE.md` 的共通證據契約
3. 與目前命令相符的 `.agents/workflows/*.md`（使用 AGY adapter 時）
4. `.agents/skills/*.md`（使用 AGY adapter 時）
5. `.agents/agents.md`（使用 AGY adapter 時）

若規則衝突，依上述順序處理；不得自行混用互斥規則。

## 執行模型

- 每個新調查對話先呼叫 `myirteam-core/resolve_investigation_intent`；使用者提供明確目標時一併傳入 `input_kind` 與對應的 presence-only path 欄位。`auto` 會依 manifest 關鍵字與路徑副檔名提示回傳已解析的 `input_kind`；無法唯一判定時才要求該欄位。resolver 已取得必要輸入且回傳 workflow 時，不再詢問是否開始，接著呼叫 `get_workflow` 並依狀態機執行。
- 所有角色都是目前呼叫端主 AI agent 在不同階段採用的工作視角,不依賴任何平台的角色或 subagent 功能。
- 鑑識調查期間不得建立 Subagent；證據與因果鏈保留在同一個主 agent 上下文。
- `@shar` 是 AGY adapter 對 SOC 因果分析階段的相容別名，不代表使用者本人，也不是人工核准節點；其他 agent 直接執行該推理階段。
- 核心調查流程不得等待使用者核准；只有是否額外建立 HTML 報告需要詢問使用者。

## 證據邊界

- 蒐證與分析只能透過 MCP：`local-forensic` 負責 live 主機蒐證；`ir-collect` 負責對「指定的已採集 artifact 資料夾／ZIP／既有分析 report」做離線深度分析或純 report ingestion；`artifact-forensic` 負責對 allowlisted `.evtx`／檔案及 ZIP 內單一安全 member 做 EZ Tools、Hayabusa、capa、YARA 離線 hunt（離線工具皆 read-only，不碰 live 主機、不執行樣本）。不得調用未列出的其他管道。
- 只能使用 MCP 在目前 agent 執行上下文中回傳的證據。
- evidence server 預設使用 `response_format="evidence_v1"`；機器可讀工作流仍應明確要求此格式，legacy 只能由舊 client 明確指定作相容用途。
- IR_Collect engine-backed 操作只有在可信 SHA-256 pin 已設定且實際雜湊相符時才可執行；未設定或不相符都必須停止受影響流程。
- 既有 IR_Collect JSON report 使用純 `ingest_analysis_report`，不得要求或執行 IR_Collect.exe。
- ZIP 使用 artifact-forensic 前先呼叫 `get_artifact_forensic_info`，保留 server／analyzer 版本、SHA256 完整性、evidence roots、limits 與不可用工具限制；可選 analyzer 缺失不阻擋內建 sidecar 盤點與驗證。
- ZIP sidecar 必須先以 `artifact-forensic/inventory_evidence_path` 對 ZIP 父目錄做非遞迴 MCP 盤點，只選精確相鄰的 `<zip>.sha256`；盤點不完整時停止。已提供 sidecar 時，必須驗證 ZIP 本身得到乾淨、完整的 MATCH；MISMATCH 或無法完整驗證時立即停止，不得繼續分析該 ZIP。
- 不得使用 Bash、PowerShell、Python、Node、Sysinternals CLI 或 IR_Collect CLI 繞過 MCP。
- 不得讀取 agent runtime 的 brain、scratch、`.system_generated`、內部步驟輸出檔或舊報告。
- 不得建立臨時解析腳本。
- 不得在調查期間修改專案原始碼、adapter、workflow、MCP server、MCP 設定或工具檔案。
- 工具缺失或失敗時，不得自行修復、替換工具或建立 repair／scratch script 後繼續同一次調查；應停止受影響流程、回報阻礙，另於維護工作完成後開始新的調查。
- MCP 只負責蒐集、封裝及定向篩選工具輸出；風險分類、因果關聯與鑑識結論由目前呼叫端主 AI agent 完成。
- 對話報告只在目前聊天回傳；除非使用者明確要求檔案，否則不得建立 Markdown、JSON、HTML 或其他報告檔。

## 調查入口

可用工作流 ID（AGY adapter 同時提供斜線別名）：

- `/infection-investigation`：Autoruns 與持久化快速調查。
- `/event-investigation`：Windows Event Log 與帳號／程序／持久化事件調查。
- `/file-investigation <path>`：明確可疑檔案定向調查。
- `/deep-analysis <folder-or-zip-or-report>`：對「已採集的 artifact 資料夾、triage ZIP 或既有 IR_Collect JSON report」（KAPE／triage 輸出、解壓後的 IR_Collect case、收集器 CSV 目錄）以 `ir-collect` 做離線深度分析或純 report ingestion；ZIP 有實質 raw-artifact 覆蓋缺口時，以 `artifact-forensic` 盤點並定向解析精確 member（read-only，不碰 live 主機）。
- `/offline-artifact-investigation <path> <type>`：以 `artifact-forensic` 盤點並解析單一 allowlisted standalone artifact；若來源位於 ZIP，改提供 ZIP path、精確 member path 與 type，由 archive member 工具安全解析 EVTX、Prefetch、Amcache、Registry（可明確加帶同目錄 hive `.LOG1/.LOG2`）或 NTFS artifact，並使用 ZIP-member 專用 Hayabusa／capa／YARA 補證工具。
- `/offline-file-investigation <path>`：對單一 allowlisted 離線檔案做雜湊、格式、entropy、PE／overlay／strings、capa 與選用 YARA 靜態調查，不執行樣本。

使用者只問「我電腦有中毒嗎？」或「幫我分析電腦有沒有異常」時，resolver 固定回傳 `infection-investigation`，預設調查目前執行 `local-forensic` MCP 的 Windows 主機，不先追問目標。這是唯讀 live-host triage；`default_live_collection=false` 仍禁止自動建立蒐證 ZIP。`deep-analysis` 需要使用者提供 artifact 資料夾、triage ZIP 或既有 JSON report 路徑，不預設以 live 主機蒐證替代。

## 跨 Agent 使用

- 支援 MCP 的 agent：先以 `portable_setup.py` 產生目前路徑的設定並註冊四個 stdio server；人工映射可參考 `mcp-config.example.json`。若 runtime 不會自動載入專案指令，先匯入 `BOOTSTRAP.md`，或呼叫 `myirteam-core/get_bootstrap_instructions`。每個新調查先呼叫 `myirteam-core/resolve_investigation_intent`，再以 `get_workflow` 取得已解析的工作流；需要完整能力清單時才另呼叫 `get_project_capabilities`。
- 支援 `AGENTS.md` 的 agent：本檔案是入口,詳細步驟以 `AI_AGENT_GUIDE.md` 為準。
- AGY：可繼續使用 `.agents/` skills、workflows 與斜線命令。
- 不支援 MCP 的模型：必須透過 MCP bridge；不得自行改走 Shell 或 CLI 蒐證。

# MyIRTeam — Agent-neutral DFIR Workspace

[English](README.md) | 繁體中文 | [日本語](README.ja.md)

[![MyIRTeam MCP server on Glama](https://glama.ai/mcp/servers/9-Security/MyIRTeam/badges/score.svg)](https://glama.ai/mcp/servers/9-Security/MyIRTeam)

一個以證據為核心、**不綁定特定 AI agent runtime** 的數位鑑識工作區。Live triage 僅限 Windows；離線分析涵蓋 Windows 證物，以及透過 IR_Collect 引擎分析的 Linux／macOS UAC 收集結果（不含 macOS unified logs、磁碟映像或記憶體分析）。MCP server 負責受限蒐證與離線分析,呼叫端 AI 負責因果、反證、風險與報告。Claude、Codex、Cursor、AGY 或自製 agent 只要能連接 stdio MCP,都能使用相同核心能力。

跨 runtime 最小入口見 [`BOOTSTRAP.md`](BOOTSTRAP.md)，通用操作契約見 [`AI_AGENT_GUIDE.zh-TW.md`](AI_AGENT_GUIDE.zh-TW.md)（中文翻譯；以英文版 [`AI_AGENT_GUIDE.md`](AI_AGENT_GUIDE.md) 為準）,機器可讀能力見 [`agent-manifest.json`](agent-manifest.json),MCP 設定起點見 [`mcp-config.example.json`](mcp-config.example.json)。[`AGENTS.md`](AGENTS.md) 是支援該格式之 agent 的入口（英文；中文翻譯見 [`AGENTS.zh-TW.md`](AGENTS.zh-TW.md)）；[`.agents/`](.agents/) 則只是選用的 AGY adapter,不是核心依賴。

## 為什麼是 MyIRTeam

AI agent 讀 log 與鑑識檔案的速度遠超過任何分析師，但事件調查的難處從來不是速度。一個會猜結論、會碰到受駭主機、或講不出依據來源的 agent，只會增加最後要簽報告的分析師的工作量。MyIRTeam 以相反的習慣為核心：繁瑣的蒐證、解析與關聯交給 agent；每一個論點都能追溯到證據；判斷權留在分析師手上。

### 核心理念

| 原則 | 實際做法 |
|---|---|
| **證據優先，線索不等於結論** | MCP 工具只回傳事實、來源與線索。因果分析由呼叫端 AI 負責，每個結論都必須標示 `CONFIRMED`、`LIKELY`、`UNCONFIRMED`、`CONTRADICTED` 或 `NOT_OBSERVED`，並附上反證與限制。YARA 或 Hayabusa 命中是待查證的線索，不是定論。 |
| **不破壞證據** | Live 工具一律唯讀；可疑檔案絕不執行、修改、隔離或上傳。會改變主機狀態的蒐證預設關閉，並須通過三道閘門：部署旗標、明確確認、人員確認。 |
| **可驗證的保管鏈** | 每個回應都是 Evidence Envelope，包含 ID、快照、狀態、限制與來源。每次工具呼叫都寫入 hash-chained ledger；回應附帶的錨點保存在主機以外時，可偵測整份 ledger 被改寫。 |
| **由機制強制，而非只靠提示** | 安全規則同時寫在程式與設定中，不只寫在 prompt：拒絕代碼、路徑白名單、大小與壓縮比限制，以及在調查期間阻擋 Shell、寫檔與直接讀取證據的 Claude Code hooks。 |
| **不綁定 agent、開放** | 任何支援 MCP 的 agent（Claude、Codex、Cursor、AGY 或自製）都能使用相同的工具、機器可讀 workflow 與證據契約，流程不被單一廠商綁定。 |
| **為現場設計** | 用 USB 在端點上只做蒐證，端點上不安裝任何東西；回實驗室再分析，受駭主機上不跑 AI。分析工作區可整個複製攜帶，備妥 Python 與 MCP SDK 即可離線執行（見 [`PORTABLE.zh-TW.md`](PORTABLE.zh-TW.md)）。 |

### 適合誰

處理端點告警的 SOC L1／L2 分析師、處理 Windows 主機或分析 Windows 與 Linux／macOS UAC 收集結果的事件應變與數位鑑識人員、需要跨客戶可重複且可稽核流程的 MSSP 團隊，以及想示範「AI 如何協助調查而不取代調查」的教育者。

### 不是什麼

它不是 EDR、不是防毒軟體，也不是自動下結論的引擎。它不取代受過訓練的分析師，而是讓分析師以更快、更安全、紀錄更完整的方式工作。調查結果在用於圍堵或報告之前，仍需人員覆核。Live triage 僅限 Windows；離線分析透過 IR_Collect 引擎涵蓋 Windows 證物與 Linux／macOS UAC 收集結果，不涵蓋 macOS unified logs、磁碟映像或記憶體分析。

## 5 分鐘上手

[合成示範案例](examples/demo-case/README.zh-TW.md)帶你走過一起虛構的跨兩台主機入侵（巨集文件、編碼 PowerShell、排程工作、以服務帳號橫向移動、新增服務），任何作業系統都能執行，不需要 `9SEC_EvidW.exe` 或真實證據。可以把 agent 的結果和[報告範例](examples/demo-case/example-report.md)比較；範例依照所有 workflow 共用的[調查報告範本](templates/report-template.md)撰寫。

[EVTX 示範](examples/evtx-demo/README.zh-TW.md)是在真實橫向移動的公開記錄檔上錄製的一次執行：包含調查報告、一次被拒絕的繞過 MCP 工具讀取證據嘗試、hook 對這些呼叫的回應，以及這次執行的保管鏈 ledger 驗證結果，連單一字元的竄改都能抓到。

## Agent-neutral 核心

```text
任一 MCP-capable AI agent
        │
        ├─ myirteam-core MCP  → deterministic intent、能力、schema、機器化工作流
        ├─ local-forensic MCP → live Windows 唯讀 triage
        ├─ ir-collect MCP     → 已採集 Windows 與 Linux／macOS UAC artifacts 深度分析與關聯
        └─ artifact-forensic  → allowlisted standalone／ZIP-member Windows artifact 的 EZ Tools、Hayabusa、capa、YARA leads
                │
                └─ facts / provenance / leads → 呼叫端 AI 判讀
```

- 不要求 AGY 的 slash command、角色系統或內部狀態。
- `@shar` 是 AGY adapter 沿用的 SOC 因果分析別名；其他 agent 直接執行同一推理階段即可。
- Adapter 可以改變 UI 與命令名稱,不能改變 MCP 證據邊界及「線索不是判決」原則。

`myirteam-core` 是跨平台、唯讀的 discovery server,提供 `get_bootstrap_instructions`、`resolve_investigation_intent`、`get_project_capabilities`、`get_workflow`、`get_evidence_schema`、`get_report_template`（所有 workflow 最終報告共用的[調查報告範本](templates/report-template.md)），以及 `export_iocs`（把報告中已評估的 IoC 轉成附 TLP 標記的 STIX 2.1 bundle 或 CSV，供 SIEM 或威脅情資平台匯入）;它不讀 live 主機或 evidence path。resolver 只依 manifest 與參數是否存在決定 workflow，不會開啟路徑。即使 agent 無法直接讀取專案檔案,也能透過 MCP 取得相同契約。

四個 server 都透過 MCP initialization `instructions` 宣告共通入口與禁止繞過規則，
讓不會自動讀取 workspace 文件的 client 也能取得最低限度的執行提示。

所有 `local-forensic`、`ir-collect` 與 `artifact-forensic` 工具預設回傳 `response_format="evidence_v1"`,取得統一的 evidence ID、snapshot、狀態、errors、limitations 與 provenance。`response_format="legacy"` 已預設關閉：未經 operator 設定 `MYIRTEAM_LEGACY_RESPONSE_FORMAT=on` 時，legacy 請求在工具執行前即被拒絕並回傳 `LEGACY_RESPONSE_FORMAT_DISABLED`；此開關僅供尚未遷移的整合在移除前暫時使用。

## 只含原始碼的儲存庫

公開儲存庫包含 MCP 原始碼、工作流程、schema、執行環境轉接層、文件與匿名化的測試資料，
並刻意不包含：

- 真實端點證據、蒐證 ZIP、sidecar 與鑑識報告；
- 個別機器專屬的 MCP 或 agent 設定；
- 第三方執行檔、DLL、解析器 map／plugin 與規則包；
- 另外建置或散布的現場蒐證工具 `9SEC_EvidW.exe`。

選用工具請依 [`External Tools/README.md`](External%20Tools/README.md) 安裝在本機。
預期版本、固定路徑與 SHA-256 以機器可讀的形式記錄在
[`external_tools_manifest.json`](External%20Tools/external_tools_manifest.json)。
`python bootstrap_tools.py --install --accept-licenses` 會下載並驗證 Hayabusa、capa、
YARA-X、IR_Collect、EZ Tools（EZ Tools 需要 .NET 10 執行環境）與 local-forensic 使用的
Sysinternals 工具；它只在你明確執行時
才會運作，MCP server 從不下載任何東西。
沒有這些工具時，source-only 驗證照常可跑；需要工具的 E2E 測試在固定版本的工具安裝前會回報
`SKIP`。

## 通用 Agent 快速註冊

```powershell
python -m pip install --require-hashes --only-binary=:all: -r requirements.lock.txt
```

`requirements.lock.txt` 把四個 server 需要的每個套件（含間接相依）鎖定在已審閱的版本與
SHA-256，檔案不符時 pip 會拒絕安裝。目前四個 server 統一鎖定 MCP Python SDK v2 線（`mcp>=2.3,<3`），支援 MCP 協定
2025-11-25 與 2026-07-28。每個 server 一次只執行一個工具呼叫。升級到 SDK v3 必須另行
完成相容性驗證。

接著依目前專案位置自動產生 MCP 設定：

```powershell
python portable_setup.py
```

這會產生 generic、Claude、Cursor、AGY JSON 與 Codex TOML；選擇對應檔案匯入或合併後重新載入。專案搬移或 USB 磁碟代號改變時，再執行一次即可；完整說明見 [`PORTABLE.zh-TW.md`](PORTABLE.zh-TW.md)。若 runtime 不自動讀取 workspace 指令，將 [`BOOTSTRAP.md`](BOOTSTRAP.md) 匯入 project/system instructions。每個新調查的固定入口為：

```text
myirteam-core/resolve_investigation_intent("<完整使用者請求>")
myirteam-core/get_workflow("<resolver 回傳的 workflow_id>")
```

Codex 由 [`AGENTS.md`](AGENTS.md) 載入此入口，AGY 由 [`.agents/`](.agents/) adapter 載入，Claude Code 由 [`CLAUDE.md`](CLAUDE.md) 載入。其他 client 使用 `BOOTSTRAP.md`；若只能先發現 MCP，也可呼叫 `myirteam-core/get_bootstrap_instructions`。所有 client 仍使用相同 manifest resolver 與 machine-readable workflow。

## 四種使用形態

| 形態 | 用途 | 入口 |
|---|---|---|
| **Live 主機 AI 調查** | 對「目前執行 MCP server 的 Windows 主機」即時 triage；請以系統管理員身分啟動 MCP client，否則 Windows 會隱藏部分證據 | `local-forensic` MCP（[`mcp-server/`](mcp-server/)）；工作流 ID `infection-investigation`、`event-investigation`、`file-investigation` |
| **離線深度分析** | 對「已採集的 Windows artifact 資料夾／ZIP 與 Linux／macOS UAC 收集結果（資料夾、`.tar`、`.tar.gz`、`.tgz` 或 ZIP；`input_kind="unix_collection"`）」做安全複本分析、facts + ATT&CK Guided Hunt + 跨主機關聯 + 調查圖；壓縮檔具 member／大小／壓縮比防護與來源前後 SHA-256，缺失的 count map 明確標為 unavailable。引擎 facts 涵蓋 IR_Collect Windows 案例與 Linux／macOS UAC 收集結果（回報 `uac` 區塊，並將 `not_parsed_by_engine` 列為覆蓋限制；不含 macOS unified logs、磁碟映像或記憶體分析）；保留 Windows 原始路徑的封包（KAPE、Velociraptor、CyLR 或手動複製）也會取得引擎 facts，每個輸入限一套 Windows 安裝，之後一律執行 Hayabusa 並由 `artifact-forensic` 分析原始證物，沒有安裝 IR_Collect 引擎時也能使用（`artifact-forensic` 僅含 Windows 解析器，絕不用於 UAC） | `ir-collect` MCP（[`ir-collect-mcp/`](ir-collect-mcp/)）；工作流 ID `deep-analysis`（AGY 別名 `/deep-analysis <folder>`） |
| **離線 artifact hunt** | 驗證 sidecar、盤點／雜湊證據與 ZIP members，回傳明確 artifact coverage，安全定向解析 ZIP 或 standalone 的 Windows EVTX、Prefetch、Amcache 與 Registry（含受限 `.LOG1/.LOG2`）、MFT／USN，檢查 PE／entropy／strings，並產生來源型態正確的 Hayabusa、capa、YARA leads | `artifact-forensic` MCP（[`artifact-forensic-mcp/`](artifact-forensic-mcp/)）；工作流 ID `offline-artifact-investigation`、`offline-file-investigation` |
| **Model A：隨身碟採集 → 實驗室分析** | 帶鑑識 USB 到受駭端點**只採集**,回實驗室才分析(受害機不跑 AI) | 採集 [`usb-collect/`](usb-collect/) → 分析 `ir-collect` |

## Model A：受駭端點純採集,實驗室分析（推薦的現場鑑識流程）

受害端只跑一支採集器、輸出寫 USB、最小足跡;分析全部回實驗室,AI 全程不碰受害機。

```
[現場] 提權跑 usb-collect\COLLECT.bat  ->  <HOST>-<UTC>.zip (+.sha256) 落在 USB
   |                                        （寫 USB，不寫端點 C:；記保管鏈）
[實驗室] 驗 SHA-256  ->  ir-collect: analyze_triage_zip("<...>.zip")
   |                     （或 correlate_hosts / expand_investigation_graph）
[判定] 呼叫端 AI 執行 SOC 因果 + 嚴格覆核 + 報告（Guided Hunt 命中是線索,不是判決）
```

- 現場速查:[`usb-collect/FIELD_SOP.zh-TW.md`](usb-collect/FIELD_SOP.zh-TW.md)
- 實驗室分析主機部署:[`DEPLOYMENT_CHECKLIST.zh-TW.md`](DEPLOYMENT_CHECKLIST.zh-TW.md)
- 完整使用手冊:[`usb-collect/MANUAL.zh-TW.md`](usb-collect/MANUAL.zh-TW.md)
- 分析引擎(MCP)設計與工具清單:[`ir-collect-mcp/DESIGN.zh-TW.md`](ir-collect-mcp/DESIGN.zh-TW.md)、[`ir-collect-mcp/README.md`](ir-collect-mcp/README.md)

## ir-collect MCP（AI 無關,任何 MCP client 可用）

把 IR_Collect 的**離線分析引擎**包成獨立 MCP server,任何 agent runtime 都可消費。7 個工具:6 個唯讀分析（`get_ircollect_info`、`analyze_artifact_folder`、`analyze_triage_zip`、`ingest_analysis_report`、`correlate_hosts`、`expand_investigation_graph`）+ 1 個 **gated** 採集（`collect_triage_package`,預設停用）。細節見 [`ir-collect-mcp/`](ir-collect-mcp/)。

> 部署提醒:分析工具在 `IRCOLLECT_EVIDENCE_ROOTS` 設定前會安全地拒絕所有路徑。請在使用中的 MCP client 設定把它指到證據資料夾；通用範例見 [`mcp-config.example.json`](mcp-config.example.json),AGY adapter 設定則位於 [`.agents/mcp_config.json`](.agents/mcp_config.json)。

## 強制控制與保管鏈

- **Tool annotations**：每支 MCP 工具宣告 `readOnlyHint`／`destructiveHint`，client 在呼叫前即可分辨唯讀工具與會改變主機的工具。
- **Evidence ledger**：三個 evidence server 會自動把每次呼叫寫入 `cases/ledger/` 的 append-only、hash-chained JSONL；回應中的 `provenance.ledger_ref` 指向對應紀錄，並以 `prev_record_hash` 提供外部錨點：把 `seq` 與 `prev_record_hash` 記在工單或 SIEM，覆核時以 `python -m myirteam_common.ledger verify <file> --anchor <seq>:<prev_record_hash>` 驗證，即使整份 ledger 被改寫並重算 hash 也能發現。基本驗證：`python -m myirteam_common.ledger verify <file>`。Ledger 核心是獨立、僅依賴標準函式庫的套件 [`packages/mcp-evidence-ledger`](packages/mcp-evidence-ledger/README.md)（格式見 [SPEC.md](packages/mcp-evidence-ledger/SPEC.md)），其他 MCP server 也可使用。
- **Live collection 三道閘門**：部署旗標 → `acknowledge_live_response` → MCP elicitation 人員確認（含 operator，記入回應與 ledger）。
- **Claude Code 調查模式**：[`.claude/settings.json`](.claude/settings.json) 的 hooks 在 resolver 被呼叫後阻擋 Shell、寫檔（新建 HTML 報告須使用者核准）、subagent、直接讀證據與 live collection；傳送只有 `#end-investigation`（前面可加簡短標籤）的訊息即結束。`permissions.deny` 另外永久禁止修改（Edit 規則同時涵蓋 Write 等工具） ledger、hooks、`.claude/settings*.json` 與 hook 狀態檔；這些控制約束 agent 的檔案工具，正式主機仍應以作業系統權限保護 `cases/ledger/` 與 `.claude/`。

- **MCP 原生入口**：每個 workflow 都是 `myirteam-core` 的 MCP Prompt（Claude Code：`/mcp__myirteam-core__infection-investigation` 等）；契約文件以 `myirteam://` Resources 提供；`evidence_v1` 回應同時以 `structuredContent` 回傳。
- **Autoruns 摘要與分頁**：`collect_autoruns(view="summary")` 回傳計數、事實屬性 flags 與 snapshot ID，`read_autoruns_snapshot` 對同一 snapshot 分頁，避免一次灌入數千列。
- **其他即時結果的分頁**：結果過大時先回傳前面的列，其餘以 `read_live_snapshot` 讀取同一次採集的內容。server 沒有以系統管理員身分執行而可能缺少資料時，結果會帶有限制 `NOT_ELEVATED`。

細節見 [`AI_AGENT_GUIDE.zh-TW.md`](AI_AGENT_GUIDE.zh-TW.md) §5。

## 驗證與開發

全部測試由 [`tests/suite/test_scripts.py`](tests/suite/test_scripts.py) 統一執行；每支測試仍是可單獨執行的腳本（`python -B <script>`），方便在沒有 pytest 的現場 Windows 主機上驗證。新增測試腳本必須登錄到該清單，否則 suite 會失敗。

```powershell
python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.lock.txt
python -m pytest -q -rs                                  # 全部 source + MCP SDK 測試（缺 SDK 時 SKIP）
python -m ruff check .                                   # lint
python -m mypy                                           # myirteam_common、portable_*.py、validation 與三個 server package
python portable_setup.py --check-reference               # 已提交的 MCP config 與工具 pin 是否一致
```

Coverage（每支腳本在子程序中以 `coverage run --parallel-mode` 執行，設定與門檻在 `pyproject.toml` 的 `[tool.coverage]`）：

```powershell
python -m coverage erase                                 # 清除先前（含中斷執行）留下的資料
$env:MYIRTEAM_COVERAGE = "1"; python -m pytest -q -rs; Remove-Item Env:MYIRTEAM_COVERAGE
python -m coverage combine
python -m coverage report                                # 低於 fail_under 時失敗
```

工具層級測試（`tests/test_local_forensic_tools.py`、`ir-collect-mcp/tests/test_ircollect_tools.py`、`artifact-forensic-mcp/tests/test_artifact_tools.py`）以替身取代 PowerShell／Sysinternals／IR_Collect／Hayabusa／capa／YARA／EZ Tools 執行器（有界執行器本身則以目前的 Python 直譯器實測），驗證參數驗證先於執行、只以 `FORENSIC_*` 環境變數傳遞輸入、Evidence Envelope 的工具名稱與 target，以及來源證據不被修改。

需要實際外部工具或主機的手動 e2e 不在 suite 內：

```powershell
python artifact-forensic-mcp\tests\e2e_static_tools.py   # installed pinned tools; missing tools are SKIP
python ir-collect-mcp\tests\e2e_sample_case.py           # installed pinned 9SEC_EvidW.exe; missing tool is SKIP
```

- **工具 pin 單一事實來源**：外部工具版本與 SHA-256 只在 [`External Tools/external_tools_manifest.json`](External%20Tools/external_tools_manifest.json) 維護；`mcp_env_pin` 指定對應的 server 環境變數。`portable_setup.py` 由此產生 per-machine config，`--write-reference` 重產 `mcp-config.example.json` 與 `.agents/mcp_config.json`。Server 內建的 `BUNDLED_*` 常數是執行期備援，由 `static_validate.py` 強制與 manifest 相同。
- **CI**：`source-only`（Windows、無 SDK）驗證核心不依賴 SDK；`full`（Windows／Ubuntu × Python 3.11／3.13）跑 lint、型別、config drift 與全部測試；其中 Ubuntu／Python 3.13 另外強制 coverage 門檻。Dependabot 每週檢查 pip 與 GitHub Actions。

## 其他文件

- 通用 AI agent 契約:[`AI_AGENT_GUIDE.md`](AI_AGENT_GUIDE.md)（英文，為準）／[`AI_AGENT_GUIDE.zh-TW.md`](AI_AGENT_GUIDE.zh-TW.md)（中文翻譯）
- 跨 runtime 最小啟動契約:[`BOOTSTRAP.md`](BOOTSTRAP.md)
- AGY adapter:[`.agents/`](.agents/agents.md)（英文，為準）／[`docs/zh-TW/agents/`](docs/zh-TW/agents/agents.md)（中文翻譯）
- Claude Code 啟動 adapter:[`CLAUDE.md`](CLAUDE.md)
- 機器可讀能力與工具清單:[`agent-manifest.json`](agent-manifest.json)
- 通用 MCP 設定範本:[`mcp-config.example.json`](mcp-config.example.json)
- 可攜部署與 USB 搬移:[`PORTABLE.md`](PORTABLE.md)（英文，為準）／[`PORTABLE.zh-TW.md`](PORTABLE.zh-TW.md)（中文翻譯）
- 實驗室分析主機部署檢查清單:[`DEPLOYMENT_CHECKLIST.md`](DEPLOYMENT_CHECKLIST.md)（英文，為準）／[`DEPLOYMENT_CHECKLIST.zh-TW.md`](DEPLOYMENT_CHECKLIST.zh-TW.md)（中文翻譯）
- 證據隱私、實體隔離與本地模型:[`PRIVACY.md`](PRIVACY.md)（英文，為準）／[`PRIVACY.zh-TW.md`](PRIVACY.zh-TW.md)（中文翻譯）
- 以公開 DFIR 資料集驗證:[`VALIDATION.md`](VALIDATION.md)（英文，為準）／[`VALIDATION.zh-TW.md`](VALIDATION.zh-TW.md)（中文翻譯）
- 調查報告範本:[`templates/report-template.md`](templates/report-template.md)
- 合成示範案例與上手指南:[`examples/demo-case/`](examples/demo-case/README.zh-TW.md)
- 公開 EVTX 錄製示範:[`examples/evtx-demo/`](examples/evtx-demo/README.zh-TW.md)
- Evidence／Workflow schemas:[`schemas/`](schemas/)
- 機器可讀工作流:[`workflows/`](workflows/)
- 外部工具放置規範:[`External Tools/README.md`](External%20Tools/README.md)
- 安全漏洞與證據提交規範:[`SECURITY.md`](SECURITY.md)

## 參與貢獻

歡迎回報錯誤、提供實際使用的 workflow 回饋（請勿附上證據）、合成測試資料、翻譯與新的
artifact 解析器。開發環境、CI 檢查與貢獻時的證據規範請見
[`CONTRIBUTING.md`](CONTRIBUTING.md)（英文）；所有參與者都須遵守
[行為準則](CODE_OF_CONDUCT.md)。版本變更記錄在 [`CHANGELOG.md`](CHANGELOG.md)。
安全漏洞請依 [`SECURITY.md`](SECURITY.md) 私下回報。

## License

MyIRTeam source code and project-authored documentation are released under the
[MIT License](LICENSE). Third-party tools are not included and remain subject to their
own licenses or EULAs.

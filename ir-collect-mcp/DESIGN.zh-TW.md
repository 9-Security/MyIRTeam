# `ir-collect` MCP Server — 落地設計文件 (v1)

[English](DESIGN.md) | 繁體中文

> 本文件是[英文版設計文件](DESIGN.md)的繁體中文翻譯。兩者不一致時以英文版為準；
> 修改時請同時更新兩個版本（`tests/test_translations.py` 會檢查兩者是否一致）。

**狀態**:M1–M3 已實作並端到端驗證（見 `server.py` 與 `tests/`）。
**目標讀者**:任何要消費此 server 的人／AI，以及實作者。
**日期基準**:2026-07-20。

> **設計紀錄。** 本文件記錄 v1 設計。此後的變更：所有工具預設回傳共用 Evidence Envelope（`response_format="evidence_v1"`）；新增 `analyze_triage_zip` 與受 gate 管制的 `collect_triage_package`；IR_Collect 已登錄於 `External Tools/external_tools_manifest.json`；引擎只在 SHA-256 與 pin 相符時執行：不符會拒絕，缺少 pin（自訂 `IRCOLLECT_EXE` 但未設定 `IRCOLLECT_EXPECTED_SHA256`）也會拒絕，取代 §6 的拒跑或僅警告選項；檢查在 `run_ircollect` 內執行，且在 Windows 上執行期間鎖定執行檔、禁止寫入。目前的工具介面與設定以 [`README.md`](README.md) 為準。

---

## 1. 目標與範圍

把 **IR_Collect 的離線分析引擎**（`-analyze` / `-correlate` / `-graph` / `-version`）包成一個
**獨立、與 AI 無關 (AI-agnostic)** 的 MCP server，名為 `ir-collect`，讓**任何** MCP client
（Claude Code、Codex、Cursor、Claude Desktop、以及 MyIRTeam/AGY）都能:

1. **活用工具** —— 呼叫 MCP 現場對「一個已採集好的 artifact 資料夾」跑 IR_Collect 分析，取得
   驗證過的 facts + Guided Hunt ATT&CK 線索 + 跨主機關聯 + 調查圖。
2. **把 LOG 當來源** —— ingest 一份既有的 IR_Collect JSON 輸出
   （`summary_v3` / `correlation_v1` / `graph_v1`）當作證據流之一。

### 明確非目標 (v1)

- **live 採集預設關閉、僅 opt-in**（`collect_triage_package` 包 `9SEC_EvidW.exe -c`）。採集是高影響、
  需 admin、會改動主機（非零足跡），採**三道 gate**（部署開關、呼叫確認、MCP elicitation 人員核准）且不進任何自動流程；預設路徑仍是分析
  already-collected 資料夾（見「採集（gated）」里程碑）。
- **不下判決**。Guided Hunt 命中是「leads, not verdicts」，原樣傳遞，分類與結論交給呼叫端的 AI。
- **不自動下載/更新** 9SEC_EvidW.exe 或任何工具。
- **不修改** IR_Collect 原始碼；整合面只有它的 CLI + 穩定 JSON schema。
- **不依賴 AGY**。此 server 不讀 `AGENTS.md`、不依賴 `.agents` 角色系統；AGY 只是眾多消費者之一。

---

## 2. 為什麼是「MCP 包裝」而不是「AI 直接呼叫 exe」

兩個獨立理由指向同一個結論:

1. **MyIRTeam 的共通證據邊界**（`BOOTSTRAP.md` 與 `AI_AGENT_GUIDE.md`）禁止任何呼叫端
   用 Bash/PowerShell/Python 繞過 MCP。要讓任一 AI agent 合規地用 IR_Collect，
   唯一路徑就是把它變成 MCP 工具。
2. **AI-agnostic 的要求**。若每個 AI 各自 shell-out 呼叫 exe，就得各自處理:winexe stdout 不可靠、
   衍生 CSV 寫入、路徑白名單、輸出上限、schema 驗證、完整性檢查。把這些**收斂進一個 server**，
   任何 client 都拿到一致、安全、結構化的結果。

**整合面 = IR_Collect 的穩定 JSON schema**（本專案 v0.24.1 已正式化 `docs/schemas/*.schema.json`、
v0.24.2 帶 `tool_version` 與 `evidence_digest`）。兩個 repo 保持解耦:server 只認 CLI + JSON 契約，
不碰 C# source。

### IR_Collect 與 MyIRTeam 蒐證紀律的對應（天然契合）

| MyIRTeam 紀律 | IR_Collect 現況 |
|---|---|
| Schema Version | `export_schema` = `summary_v3` / `correlation_v1` / `graph_v1` |
| 完整性 (SHA-256) | 每份輸出帶 `evidence_digest` + 逐檔 `evidence[]` SHA-256 manifest |
| 工具身分 | 每份輸出帶 `tool_name` / `tool_version`（`-version` 可查） |
| 輸出上限 | 分析輸出本就有界（fact_samples ≤100、graph node/edge cap 等） |
| 偵測 ≠ 判定 | Guided Hunt 自述「explainable leads derived from facts, not verdicts」|

---

## 3. 架構與拓撲

```text
  任一 MCP client (Claude Code / Codex / Cursor / AGY)
        │  MCP (stdio, JSON-RPC)
        ▼
  ir-collect MCP server  (Python, MCP SDK v2)   ← 本文件的產物
        │  subprocess（沿用 autoruns_mcp.py 既有 run/decode 機制）
        ▼
  9SEC_EvidW.exe  -analyze/-correlate/-graph  <work_dir>\out.json
        │  （winexe：stdout 不可靠 → server 一律讀 out.json 檔案）
        ▼
  out.json (summary_v3 / correlation_v1 / graph_v1)
        │  驗證 + 上限截斷 + 附上 provenance
        ▼
  結構化 MCP 回應 → 呼叫端 AI 推理
```

- **獨立 server**（拓撲決策：新 `ir-collect` server，不併入 `local-forensic`）。理由:C#/.NET 引擎
  與 Python Sysinternals wrapper 職責不同，獨立可分別版本化、獨立測試、可抽離成自己的 repo。
  對任何 AI 而言仍只是「多一組 MCP 工具」，evidence boundary 不變。
- **MyIRTeam 消費方式**:在 `mcp_config.json` 併列第二個 server（見 §7），AGY 同時擁有
  `local-forensic` 與 `ir-collect` 兩組工具。**server 本身不知道 AGY 存在。**

---

## 4. 工具介面 (Tool Surface, v1)

沿用 `autoruns_mcp.py` 慣例:結構化回傳 `dict[str, Any]`，帶 `schema_version` / `collected_at_utc`；
失敗回傳含 `error` 欄位的 dict（不丟例外）。所有工具 **read-only 對 live 主機**（只讀 artifact 資料夾/JSON）。

### 4.1 `get_ircollect_info()`

比照 `get_external_tool_inventory` / `get_forensic_context` 的預檢工具。

```python
@mcp.tool()
def get_ircollect_info() -> dict[str, Any]:
    """Report the wrapped 9SEC_EvidW.exe: path, version, SHA-256, integrity vs
    manifest, and the output schemas this server understands. Call first to
    confirm the engine is present and trusted before analysis."""
```

**回傳**
```jsonc
{
  "schema_version": "1.0",
  "collected_at_utc": "2026-07-20T...Z",
  "exe": { "path": "...\\9SEC_EvidW.exe", "exists": true, "size_bytes": 891904,
           "sha256": "5c00...", "file_version": "0.32.0.0" },
  "reported": { "tool_name": "9SEC Evidence Workbench", "tool_version": "0.32.0" },  // from -version when readable, otherwise file_version
  "supported_schemas": ["summary_v3", "correlation_v1", "graph_v1"],
  "integrity": { "expected_sha256": "5c00...", "match": true },        // compared with the manifest
  "evidence_roots": ["<project-root>\\evidence"],                       // relative settings resolve from the project root
  "notes": []
}
```

### 4.2 `analyze_artifact_folder(folder_path, work_on_copy=True)`  ← 旗艦工具

```python
@mcp.tool()
def analyze_artifact_folder(folder_path: str, work_on_copy: bool = True) -> dict[str, Any]:
    """Run IR_Collect offline analysis on an already-collected artifact folder
    (an unzipped IR_Collect case or a UAC collection) and return validated facts
    plus ATT&CK-mapped Guided Hunt leads, with input_layout classified from file
    names. Never touches a live host. Guided Hunt matches are investigative LEADS,
    not verdicts."""
```

**CLI 對應**:`9SEC_EvidW.exe -analyze <work_folder> <work_dir>\summary.json` → 讀 `summary.json`。

**回傳（精簡後的 `summary_v3`）**
```jsonc
{
  "schema_version": "1.0",
  "collected_at_utc": "...",
  "provenance": { "tool_name": "9SEC Evidence Workbench", "tool_version": "0.32.0",
                  "export_schema": "summary_v3", "evidence_digest": "...",
                  "analyzed_copy": true, "source_folder": "...", "exit_code": 0 },
  "host": "WKSTN-07",
  "fact_count": 12,
  "fact_source_counts": { "BAM": 2, "Amcache": 3, "Autorun": 2, "NetworkResource": 2, "EventLog:Security": 2, "...": 0 },
  "entity_type_counts": { "Path": 6, "Hash": 2, "User": 4, "...": 0 },
  "guided_hunt": {
    "rule_matches": [
      { "id": "GH-EXEC-SUSPATH-001", "severity": "High", "attack_technique_id": "T1204",
        "attack_technique_name": "User Execution", "title": "...", "summary": "...",
        "evidence": ["2025-03-14T09:12:33 | BAM/Executed | path=C:\\Users\\jdoe\\AppData\\Local\\Temp\\invoice_update.exe", "..."] },
      { "id": "GH-LOGCLEAR-001", "severity": "High", "attack_technique_id": "T1070.001", "...": "..." }
    ],
    "hypothesis_templates": [ { "id": "GH-HYP-EXEC-SUSPATH", "question": "...", "why": "..." } ]
  },
  "parser_notes": ["..."],
  "load_warnings": ["..."],
  "evidence_manifest_count": 8,
  "disclaimer": "Guided Hunt rule matches are explainable leads derived from facts, not verdicts."
}
```

**上限**:`rule_matches` 全帶但每條 `evidence` ≤ N 行（IR_Collect 已 cap 5–8）；丟掉 `fact_samples`
（過大，需要時另出工具）；`fact_source_counts` / `entity_type_counts` 只保留非零；整體回應若超過位元組上限
則截斷並標 `"truncated": true`。

### 4.3 `ingest_analysis_report(report_path)`  ← 「LOG 當來源」

```python
@mcp.tool()
def ingest_analysis_report(report_path: str) -> dict[str, Any]:
    """Ingest an existing IR_Collect JSON output (summary_v3 / correlation_v1 /
    graph_v1) produced elsewhere, as one evidence source. Detects the schema,
    validates required fields, caps size, and returns it normalized. Does not run
    the engine — pure read of an existing report."""
```

- 讀檔 → 依 `export_schema` 分派 → 驗證必要欄位（比對 `docs/schemas/*.schema.json` 的 required）
  → 套用與 4.2/4.4/4.5 相同的上限 → 回傳。schema 不認得則回 `error`。

### 4.4 `correlate_hosts(folder_paths, work_on_copy=True)`

```python
@mcp.tool()
def correlate_hosts(folder_paths: list[str], work_on_copy: bool = True) -> dict[str, Any]:
    """Cross-host shared-entity + temporal correlation over >=2 artifact folders."""
```

**CLI**:`9SEC_EvidW.exe -correlate <work_dir>\corr.json <folderA> <folderB> [...]` → 讀 `corr.json`。
**注意**：`-correlate` CLI 不接受 entity-types 參數，固定使用預設集合 Path/Hash/User/IP/AppId，因此本工具**不暴露** `entity_types`（以實際 CLI 為準，非早期草稿）。**回傳**精簡 `correlation_v1`（`shared_entities` /
`temporal_correlations` 取前 N 名 + 每項 hosts；帶 provenance）。

### 4.5 `expand_investigation_graph(seed_type, seed_value, max_depth, folder_paths, work_on_copy=True)`

```python
@mcp.tool()
def expand_investigation_graph(seed_type: str, seed_value: str, max_depth: int,
                               folder_paths: list[str], work_on_copy: bool = True) -> dict[str, Any]:
    """Multi-hop investigation graph expanded from a seed entity across folders."""
```

**CLI**:`9SEC_EvidW.exe -graph <seed_type> <seed_value> <max_depth> <work_dir>\graph.json <folderA> [...]`。
`max_depth` 驗證 1–4。**回傳**精簡 `graph_v1`（node/edge 取上限；帶 depth、hosts；provenance）。

---

## 5. 兩個一定要處理的 IR_Collect 行為（關鍵落地細節）

### 5.1 winexe → **stdout 不可靠，一律讀 out 檔**

9SEC_EvidW.exe 是 WinForms/.NET Framework winexe（GUI subsystem）。headless 執行時 console 輸出會延遲/晚 flush，
**但指定的 out.json 一定會寫出**。因此每個工具**必須**傳明確的 out 路徑並讀該檔案，**絕不**解析 stdout。
stdout 只用來判斷 exit code / 抓錯誤訊息。

### 5.2 `-analyze` 會在資料夾內**寫衍生 CSV**（非純唯讀）

`LoadCaseFromFolder` 為了讓外來 triage 也能產生 facts，會在資料夾內:
- 由 raw hive 衍生 `amcache_files.csv` / `shimcache_entries.csv` / `srum_*.csv`（若不存在）；
- 由 `.evtx` 重建 `*_filtered.csv`。

這對鑑識完整性有影響。設計對策:**`work_on_copy` 預設 `True`** —— server 先 `shutil.copytree` 把輸入複製到
`IRCOLLECT_WORK_DIR` 的暫存夾，對**複本**分析，原始證據夾零改動。`provenance.analyzed_copy` 誠實回報。
逃生門:`work_on_copy=False`（大型 `$MFT` 複製成本高時），但回應會帶 warning 標明原始夾可能被寫入衍生 CSV。它也會略過安全複製時的連結檢查，因此除非操作人員設定 `IRCOLLECT_ALLOW_IN_PLACE=1`，伺服器一律拒絕；模型無法自行選用。

### 5.3 權限

- 對**已含 CSV 的資料夾**（含本專案 `docs/sample-case/`）分析:**免 admin**。
- 對 **raw hive**（SOFTWARE / SYSTEM / NTUSER.DAT / UsrClass.dat / SAM / Amcache.hve）衍生:引擎 v0.32.0 起以內建唯讀讀取器處理，
  **免 elevation**，並在記憶體中重播 `.LOG1`／`.LOG2`；只有該讀取器失敗時才以複本 `reg load`（需 elevation）作為備援。未正常關閉的
  SRUDB.dat 會在私有複本上以 `esentutl` 復原。無法讀取時 IR_Collect 會優雅降級並在 `load_warnings` 標示 —— server 原樣傳遞，
  不視為錯誤（工具失敗 ≠ 沒有證據）。

---

## 6. 安全與邊界

- **路徑白名單**:`folder_path` / `report_path` / `folder_paths[]` 必須位於 `IRCOLLECT_EVIDENCE_ROOTS`
  設定的根目錄下（`Path.resolve()` 後前綴比對，擋 `..` 穿越）。否則回 `error`。避免此工具變成任意檔案讀取器。
- **無網路**、**不自動下載**。
- **只寫** `IRCOLLECT_WORK_DIR`（out.json + 選用複本）。分析結束清理暫存（可設保留供稽核）。
- **subprocess timeout**:analyze 對大型 `$MFT`/SRUM 可能數十秒 → 預設 timeout 較長且可設；逾時回結構化錯誤。
- **輸出上限**:每個工具都套位元組/筆數上限，超過標 `truncated`。
- **完整性**:執行前用 `sha256_file` 比對 manifest 的 `expected_sha256`；不符則 `integrity.match=false` 並可設定為
  拒跑或僅警告。
- **untrusted 輸入**:artifact 資料夾可能來自受害主機。server 不執行其中任何內容，只交給 IR_Collect 解析
  （IR_Collect 本身已對 malformed 輸入強化，如 Prefetch 上限/邊界檢查）。

---

## 7. 設定與部署

### 7.1 9SEC_EvidW.exe 放置（沿用 External Tools 紀律）

以 build artifact 形式放到固定路徑，記 SHA-256（不入任一 repo）。建議在 `external_tools_manifest.json`
新增一筆:
```jsonc
{
  "name": "IR_Collect",
  "stable_relative_path": "External Tools/IR_Collect/9SEC_EvidW.exe",
  "version": "0.32.0",
  "sha256": "<actual value>",
  "source": "9-Security/IR_Collect GitHub Releases (self-signed)"
}
```

### 7.2 環境變數

| 變數 | 用途 | 範例 |
|---|---|---|
| `IRCOLLECT_EXE` | 9SEC_EvidW.exe 路徑 | `External Tools/IR_Collect/9SEC_EvidW.exe` |
| `IRCOLLECT_EVIDENCE_ROOTS` | 允許分析的根目錄（`os.pathsep` 分隔；相對於 project root） | `evidence;cases` |
| `IRCOLLECT_WORK_DIR` | 暫存複本/out.json | `%TEMP%\ir-collect-mcp` |
| `IRCOLLECT_EXPECTED_SHA256` | 完整性期望值（或讀 manifest） | `5c00...` |

### 7.3 mcp_config.json — 任一 client（standalone）

```json
{
  "mcpServers": {
    "ir-collect": {
      "command": "python",
      "args": ["-B", "-E", "portable_mcp.py", "ir-collect"],
      "env": { "PYTHONUTF8": "1", "PYTHONUNBUFFERED": "1",
               "IRCOLLECT_EVIDENCE_ROOTS": "evidence" }
    }
  }
}
```

### 7.4 MyIRTeam 併列（AGY 同時有兩組工具）

在 MyIRTeam 的 `.agents/mcp_config.json` 併入 `ir-collect`（與 `local-forensic` 並列）。AGY 的
evidence boundary（「只能用 MCP 工具」）自動涵蓋新 server，不需改 `AGENTS.md` 的邊界語意。

---

## 8. AI-agnostic 消費方式

**核心原則:tool docstring 就是契約。** 一般 client 不會讀 AGENTS.md，所以每個工具的描述必須自帶
語意（read-only、leads-not-verdicts、schema 意義、參數限制）。回應同時給人類可讀摘要與機器欄位。

- **Claude Code / Cursor / Codex / Claude Desktop**:在各自的 MCP 設定註冊 `ir-collect`，即可
  `get_ircollect_info()` → `analyze_artifact_folder("evidence\\host1")`。
- **MyIRTeam / AGY**:併列 server 後，*可選*加一個薄 skill `deep-artifact-analysis.md` 教 AGY:
  何時呼叫（當有 triage 資料夾/深層 artifact）、如何把 Guided Hunt leads 折進 @shar 關聯與資深調查員反證覆核
  （**不當判決**）。此 skill 屬 MyIRTeam，不屬 server —— server 對其它 AI 仍完全可用。

---

## 9. 測試策略

- **確定性端到端夾具**:直接用 IR_Collect 的 `docs/sample-case/`（合成、零真實證據）。
  - `analyze_artifact_folder(sample-case/WKSTN-07)` 必回 4 條規則
    (`GH-EXEC-SUSPATH-001` / `GH-AUTORUN-001` / `GH-SMB-001` / `GH-LOGCLEAR-001`)；
  - `FILE-SRV01` 必回 2 條 (`GH-EXEC-SUSPATH-001` / `GH-LOGCLEAR-001`)；
  - `correlate_hosts([WKSTN-07, FILE-SRV01])` 必見共享 Hash `a94a8fe5...`。
  - 這是跨 AI、免真實主機、可重現的整合測試（IR_Collect 那邊也用同一夾具當 drift guard，兩邊對齊）。
- **helper 單元測試**（免 exe，比照 `tests/test_mcp_helpers.py`）:路徑白名單、`..` 穿越、上限截斷、
  schema 偵測/驗證、integrity 比對。
- **靜態驗證**（比照 `tests/static_validate.py`）:Python 語法、工具簽章、docstring 存在。
- **平台**:exe 是 Windows/.NET Framework → 整合測試在 Windows 跑；helper/靜態測試可跨平台（CI）。

---

## 10. 里程碑

| 里程碑 | 內容 | 狀態 |
|---|---|---|
| **M1 骨架 + 旗艦** | `server.py`（FastMCP）、`get_ircollect_info`、`analyze_artifact_folder`、路徑白名單、`work_on_copy`、讀 out 檔、sample-case 整合測試 | ✅ 完成 |
| **M2 其餘工具** | `ingest_analysis_report`、`correlate_hosts`、`expand_investigation_graph` + 各自上限/驗證 | ✅ 完成 |
| **M3 生態整合** | External Tools manifest 註冊 + SHA-256、9SEC_EvidW.exe 置於固定路徑、MyIRTeam `mcp_config.json` 併列 `ir-collect`、`deep-artifact-analysis` skill + `/deep-analysis` workflow/入口、AGENTS.md 邊界調和、Claude/Codex/Cursor 使用說明 | ✅ 完成 |
| **採集（gated）** | `collect_triage_package`（`-c`）—— 三道 gate（`IRCOLLECT_ALLOW_COLLECTION=1` 部署開關 + `acknowledge_live_response=true` 呼叫確認 + MCP elicitation 人員核准，fail closed）、預設停用、不進任何自動流程、輸出 ZIP + SHA-256；真實採集用 `tests/e2e_collect_manual.py` 手動觸發 | ✅ 完成 |

---

## 11. 待決事項與風險

1. **server 程式碼落腳**（建議:自己的資料夾 `ir-collect-mcp/`，未來可抽成獨立 repo；與 MyIRTeam、IR_Collect 皆解耦）。
2. **9SEC_EvidW.exe 散佈**:build artifact 放固定路徑 + SHA-256（External Tools 流程）。**版本／schema 對齊**:
   server 記錄自己理解的 schema 版本，若 exe 吐出更新 schema 版本 → 警告而非崩潰。
3. **Windows-only exe（執行主機需求）**：v1 引擎執行檔僅在 Windows 上執行，但其分析的離線證據可以來自
   Windows 主機或 Linux／macOS 的 UAC 收集結果（不含 macOS unified logs、磁碟映像或記憶體分析）。
   非 Windows 分析主機的緩解方向：未來 IR_Collect 出 self-contained .NET build，或 server 於非 Windows
   上僅提供 `ingest_analysis_report`（純讀 JSON，不需 exe）。
4. **大型資料夾 `work_on_copy` 複製成本**（$MFT 可達 GB 級）:提供 `work_on_copy=False` 逃生門並警示。

---

## 12. 一頁摘要

> 新增一個**獨立、AI 無關**的 `ir-collect` MCP server，把 IR_Collect 驗證過的離線分析引擎
> （facts + Guided Hunt ATT&CK 線索 + 跨主機關聯 + 調查圖）以幾個 read-only MCP 工具暴露給**任何** MCP client。
> 整合面是 IR_Collect 的穩定 JSON schema（本 session 剛正式化），兩個 repo 解耦。關鍵落地細節:一律讀 out
> 檔（winexe stdout 不可靠）、預設對複本分析（避免衍生 CSV 污染證據）、路徑白名單、輸出上限、SHA-256 完整性、
> Guided Hunt 原樣當「線索非判決」。確定性測試直接用 IR_Collect 的 `docs/sample-case/`。MyIRTeam/AGY 是眾多
> 消費者之一，不是依賴。

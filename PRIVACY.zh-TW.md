# 證據隱私、實體隔離部署與本地模型

[English](PRIVACY.md) | 繁體中文

> 本文件是[英文版](PRIVACY.md)的繁體中文翻譯。兩者不一致時以英文版為準；
> 修改時請同時更新兩個版本（`tests/test_translations.py` 會檢查兩者是否一致）。

本文件說明鑑識證據在分析主機上的位置、哪些經過上限處理的工具結果可能進入 AI
client 的對話情境並送到語言模型、MyIRTeam 不會做哪些去識別化、伺服器如何在
執行期避免對外連線，以及如何在不連網或使用本地模型時部署。

## 1. 證據去哪裡

```text
[Evidence files on the analysis host]
        |
        |  read locally (allowlisted roots, work directories)
        v
[MyIRTeam MCP servers: local-forensic, ir-collect, artifact-forensic, myirteam-core]
        |
        |  Evidence Envelope v1 JSON (bounded tool results)
        v
[AI client conversation context: system prompt, user messages, tool results]
        |
        |  provider API (unless the client uses a local model)
        v
[Language model]

On the host alongside evidence files:
  cases/ledger/          chain-of-custody ledger (persists)
  per-call work dirs     parser output and ZIP copies; removed when the tool returns
  Autoruns summaries     in-memory only (`SNAPSHOT_CACHE_SIZE` = 8); not written to disk
```

證據檔案留在分析主機上。MCP 伺服器透過 allowlist 在本機讀取。parser 中間輸出與
ZIP 解壓副本僅在單次工具呼叫期間存在，結束後即刪除；預設會持久保存的是
`cases/ledger/` 下的 ledger。除非 client 改連分析主機或實驗室網路上的本地模型，
否則 AI client 會把工具結果轉送到其模型服務商。

**例外：** `ir-collect` 預設 `work_on_copy=True`。若為 `work_on_copy=False`，IR_Collect
可能在來源 artifact 資料夾寫入衍生 CSV；該模式時工具回應會附警告（`ir-collect-mcp/server.py`）。

## 2. 各伺服器會讓模型看到什麼

表格列出 **Evidence Envelope v1** 工具結果中常見的資料種類。上限來自伺服器程式
與共用 limit 模組；有參數的工具會標示預設值。

### myirteam-core

| Tool or group | Value kinds in results | Bounds and notes |
|---|---|---|
| `get_project_capabilities`, `get_bootstrap_instructions`, `get_evidence_schema`, `get_report_template` | Project contract text, manifest metadata, schema and template documents | Reads project files server-side; returns JSON or embedded text, not live host evidence |
| `resolve_investigation_intent` | Route and workflow IDs, policy flags, required and missing input names, execution contract | Uses `user_request` only for keyword routing inside the server; success JSON does not repeat the request text; the MCP client still retains tool-call arguments in context |
| `get_workflow` | Workflow state machine: tool names, phases, gates | One machine-readable workflow from `workflows/` |
| `export_iocs` | Analyst-supplied indicators (hashes, domains, IPv4/IPv6, URLs, file paths, registry paths, emails) | No host reads; values come only from the caller's `iocs` argument |

### local-forensic

| Tool or group | Value kinds in results | Bounds and notes |
|---|---|---|
| `get_forensic_context` | Host identifier, tool versions, configured paths | Environment metadata only |
| `collect_autoruns` (`view="full"`) | Raw Autorunsc TSV: paths, command lines, registry locations, publishers | Full Sysinternals text returned; prefer `view="summary"` and `read_autoruns_snapshot` paging (`CLAUDE.md`) |
| `collect_autoruns` (`view="summary"`), `read_autoruns_snapshot` | Autorun rows: paths, command lines, registry values, image paths | Snapshot parse limit `MAX_SNAPSHOT_ROWS` = 50,000 rows; paging `limit` 1–500 (`MAX_PAGE_LIMIT`) |
| `check_file_signatures`, `check_file_signatures_batch` | Sigcheck text: paths, hashes, publisher strings, signature status | Batch at most `MAX_BATCH_FILES` = 32 paths |
| `list_running_processes` | Process names, PIDs, image paths, command lines, user names | `process_identifiers` optional filter of at most `MAX_IDENTIFIER_COUNT` = 64 names; with no filter, all running processes (no row cap) |
| `list_network_connections` | IP addresses, ports, process names, connection state | Raw Tcpvcon CSV (`-a`, `-c`, `-n`; no VirusTotal switches) |
| `list_loaded_dlls` | Module paths for one process | One `process_identifier` per call |
| `collect_event_log_events`, `collect_ir_event_bundle` | Event fields: accounts, IPs, command lines, registry-style strings in messages | At most `MAX_EVENT_COUNT` = 1,000 events per query; at most `MAX_EVENT_IDS` = 64 IDs |
| `build_process_tree_snapshot` | Parent/child PIDs, paths, command lines | Same process query as `list_running_processes`; optional filter of at most 64 identifiers, otherwise all running processes |
| `list_services` | Service names, binary paths, accounts, start types | At most 500 rows (`Select-Object -First 500`) |
| `list_scheduled_tasks` | Task names, actions, authors, command lines | At most `MAX_TASK_COUNT` = 500 tasks |
| `list_wmi_subscriptions` | WMI filter, consumer, and binding names | Fixed PowerShell JSON |
| `collect_defender_context` | Detection names, paths, users, threat names | `max_detections` default 100, at most 500 per call |
| `list_local_users_and_admins` | Local account and group names | Fixed PowerShell JSON |
| `collect_network_context` | Adapter addresses, routes, DNS cache hostnames, neighbor entries with MAC addresses, proxy settings | `max_entries` default 200, at most 1,000, applied separately to DNS cache, routes, and neighbors |
| `get_file_metadata` | Path, size, timestamps, MD5/SHA-256 | Single allowlisted file |
| `list_open_handles` | Handle table text: paths, process names | `target` at most `MAX_HANDLE_TARGET_LENGTH` = 520 characters |
| `get_external_tool_inventory` | Bundled tool paths, SHA-256 pins from manifest | Reads `External Tools/external_tools_manifest.json` only |

### ir-collect

| Tool or group | Value kinds in results | Bounds and notes |
|---|---|---|
| `get_ircollect_info` | Engine path, SHA-256, version, evidence roots | Contract metadata only |
| `analyze_artifact_folder`, `analyze_triage_zip` | IR_Collect facts, Guided Hunt leads: paths, hashes, accounts, IPs, command lines | Shaped `summary_v3`: at most `MAX_EVIDENCE_PER_RULE` = 8 evidence items per rule, `MAX_NOTES` = 50 notes; ZIP defaults `DEFAULT_MAX_ZIP_BYTES` = 8 GiB, `DEFAULT_MAX_ZIP_MEMBER_BYTES` = 4 GiB, `DEFAULT_MAX_ZIP_TOTAL_BYTES` = 16 GiB, `MAX_ZIP_MEMBERS` = 20,000; `input_layout` markers capped at `MAX_REPORTED_MARKERS` = 20 |
| `ingest_analysis_report` | Normalized engine JSON (`summary_v3`, `correlation_v1`, `graph_v1`) | Full report read server-side; shaping applies the same caps as analysis |
| `correlate_hosts` | Shared entities: paths, hashes, users, IPs, AppIds | At most `MAX_SHARED_ENTITIES` = 100, `MAX_TEMPORAL` = 100 |
| `expand_investigation_graph` | Graph nodes and edges with hosts and depths | `max_depth` 1–`MAX_GRAPH_DEPTH` (4); at most `MAX_NODES` = 300, `MAX_EDGES` = 600 |
| `collect_triage_package` (gated) | Live collection status, output ZIP path, hashes | Host-changing; disabled unless explicitly gated |

### artifact-forensic

| Tool or group | Value kinds in results | Bounds and notes |
|---|---|---|
| `get_artifact_forensic_info` | Analyzer versions, integrity status, configured limits and roots | Contract metadata |
| `inventory_evidence_path` | File paths, sizes, optional SHA-256 | Default `max_files` = 1,000; hard cap `MAX_INVENTORY_FILES` = 5,000; hash budget `MAX_INVENTORY_HASH_BYTES` = 512 MiB |
| `inventory_archive_members` | ZIP member paths, sizes, optional SHA-256 | Default `max_members` = 1,000; `MAX_ARCHIVE_MEMBERS` = 10,000 |
| `inspect_binary_file`, `inspect_archive_member_binary` | Hashes, entropy, format, PE headers, ASCII/UTF-16 strings | Default `max_strings` = 100; cap `MAX_FILE_STRINGS` = 500; file cap `DEFAULT_MAX_FILE_BYTES` = 256 MiB |
| `verify_sha256_manifest` | Manifest paths and SHA-256 lines | Default `max_entries` = 500; cap `MAX_HASH_MANIFEST_ENTRIES` = 1,000 |
| `parse_windows_artifact_with_eztools`, `parse_archive_member_with_eztools` | Registry values, event fields, paths, timestamps, prefetch strings | Default `max_records` = 500; cap `MAX_RECORDS_LIMIT` = 1,000; `MAX_TEXT_FIELD` = 2,000 characters per field |
| `analyze_evtx_with_hayabusa`, `analyze_evtx_archive_member_with_hayabusa` | Event timestamps, rule titles, levels, MITRE tags, usernames, IPs in events | `json-timeline` only; default `max_records` = 500; cap `MAX_RECORDS_LIMIT` = 1,000 |
| `analyze_file_with_capa`, `analyze_archive_member_with_capa` | Capability rule names and namespaces | Default `max_capabilities` = 200; cap `MAX_CAPABILITIES_LIMIT` = 500 |
| `scan_file_with_yara`, `scan_archive_member_with_yara` | Rule names, matched strings, offsets | Default `max_matches` = 200; cap `MAX_YARA_MATCHES_LIMIT` = 1,000; at most `MAX_RULE_FILES` = 64 rule files |

## 3. MyIRTeam 不會送出什麼

MyIRTeam 不會把磁碟上的完整證據**檔**當作附件回傳。多數離線工具會在單次呼叫的 work
目錄產生 parser CSV 或 JSONL；**artifact-forensic** 在呼叫結束時刪除該目錄，
**ir-collect** 在分析完成後刪除工作副本。`cases/ledger/` 下的 ledger 會保留；
Autoruns 摘要快照僅存於伺服器程序記憶體（`SNAPSHOT_CACHE_SIZE` = 8）。

`work_on_copy=False` 時，IR_Collect 可能在來源 artifact 資料夾留下衍生 CSV（見第 1
節）。

下列工具仍會在 Evidence Envelope 中回傳其範圍內的**完整文字輸出**，而非經過塑形的
JSON 上限：

- `collect_autoruns` 且 `view="full"` 回傳完整 Autorunsc TSV；
- `check_file_signatures`、`check_file_signatures_batch`、`list_network_connections`
  與 `list_open_handles` 回傳 Sysinternals 原始文字；
- `list_running_processes` 與 `build_process_tree_snapshot` 在未指定篩選時回傳所有執行中
  程序（`process_identifiers` 為選用，至多 `MAX_IDENTIFIER_COUNT` = 64 個名稱；程序
  清單本身無列數上限）。

Autoruns 請優先使用 `view="summary"` 並以 `read_autoruns_snapshot` 分頁，如
`CLAUDE.md` 建議。

MyIRTeam 不會在回傳工具結果前做去識別化、假名化或移除識別碼。

**注意：** AI client 仍可能用自身工具讀檔。在 Claude Code 中，調查模式下的
`.claude/hooks/`（見 `CLAUDE.md`）會在調查期間拒絕對 `evidence/`、`cases/`、
`collections/`、`reports/`、work 目錄與 `External Tools/` 的 Read、Grep、Glob。其他
runtime 須以同等權限或沙箱機制實作（見 `DEPLOYMENT_CHECKLIST.md` 第 0.2 項）。

## 4. 不做去識別化

請擇一部署方式：

1. **可接受條款的雲端模型：** 選擇其合約、DPA、留存政策與訓練用途允許處理客戶
   證據（例如工具回傳的路徑、帳號、命令列與指標）的服務商。
2. **本地模型：** 在分析主機或實驗室網路執行 OpenAI 相容的模型伺服器（見第 7 節）。
3. **完全實體隔離：** 不對外呼叫模型 API；事先將相依套件與工具複製到主機（見第 6 節）。

## 5. 連線行為

程式與測試可確認的事實：

- **唯一會下載東西的專案元件是 `bootstrap_tools.py`**，且僅在帶 `--install` 與
  `--accept-licenses`（且未使用 `--from-dir`）時，從 `github.com` 與 GitHub 的發行檔
  主機，以及 EZ Tools 的 `download.ericzimmermanstools.com`（僅允許該主機的重新導向）
  下載 `External Tools/external_tools_manifest.json` 所列的 ZIP。MCP 伺服器從不下載工具。
  `bootstrap_tools.py --verify --signatures` 在檢查 Authenticode 時可能連線至線上憑證撤銷
  服務。MyIRTeam 不依賴該撤銷狀態決定 EZ Tools 安裝允許清單；請以 manifest 的
  `signer_thumbprints`、`revoked_thumbprints` 與選用的 `--trust-thumbprint` 為控制手段。
  外部工具本身的連網行為（例如 Sigcheck 的撤銷檢查）見下方說明。
- **`tests/test_no_network.py` 為靜態檢查**（不觀察即時流量）。它斷言 `core-mcp/`、
  `mcp-server/`、`ir-collect-mcp/`、`artifact-forensic-mcp/`、`myirteam_common/` 與
  `packages/mcp-evidence-ledger/src/` 的 MCP runtime Python 未 import 網路 client
  函式庫；`local-forensic` PowerShell 腳本不含對外網路 cmdlet 模式；且 Sysinternals 與
  artifact-forensic 外部工具的字面參數維持離線（字串常數中無 VirusTotal 參數、`--sync`
  或 `update-rules`）。
- **Autorunsc** 執行時不帶 `-v`、`-vt`、`-vr`、`-vs`，因此不查詢 VirusTotal
  （`mcp-server/autoruns_mcp.py`）。
- **Sigcheck** 執行時不帶 `-v`、`-vt`、`-vr`、`-vs` 或 `-r`。未加 `-r` 時，Sigcheck
  預設會連線檢查憑證撤銷狀態（`mcp-server/autoruns_mcp.py`）。
- **Hayabusa** 僅執行 `json-timeline`；artifact-forensic 伺服器程式中不出現 `update-rules`。
- **EZ Tools** 在 artifact-forensic 伺服器程式中執行時不帶 `--sync`。
- **YARA-X** 執行 `scan`；**capa** 在本機分析。
- **IR_Collect**（`9SEC_EvidW.exe`）僅透過 `ir-collect-mcp` 的 CLI 模式呼叫；不使用 IR_Collect GUI 的可選 AI 或 VirusTotal 功能。
- **作業系統撤銷檢查：** Windows 可能在 Sigcheck 之外另做 Authenticode 連線撤銷查詢。
  在實體隔離主機上，撤銷狀態可能無法取得；解讀簽章輸出時須考量此限制。

## 6. 實體隔離部署

在可連網的準備機上：

1. 依 `DEPLOYMENT_CHECKLIST.md` 第 2 節列出的每個 requirements 檔，下載符合分析主機
   Python 版本與平台的 wheels。若準備機與分析主機不同，每次 `pip download` 須加上
   `--platform`、`--python-version` 與 `--only-binary=:all:`（以下為 `win_amd64`、
   Python 3.11 範例）：

```powershell
pip download -r core-mcp\requirements.txt -d wheels
pip download -r mcp-server\requirements.txt -d wheels
pip download -r ir-collect-mcp\requirements.txt -d wheels
pip download -r artifact-forensic-mcp\requirements.txt -d wheels
pip download -r core-mcp\requirements.txt -d wheels --platform win_amd64 --python-version 3.11 --only-binary=:all:
```

2. 從官方來源取得外部工具，並以 `External Tools/external_tools_manifest.json`
   驗證 SHA-256。Hayabusa、capa、YARA-X、IR_Collect 可在準備機執行
   `python bootstrap_tools.py --install --accept-licenses`，或下載相同 ZIP 後於任一台主機使用
   `python bootstrap_tools.py --install --from-dir <folder> --accept-licenses`。資料夾內
   ZIP 檔名須與 manifest URL 一致（例如 `EvtxECmd.zip`）。

將專案目錄、wheels 與已驗證工具複製到隔離分析主機。在該主機上：

```powershell
pip install --no-index --find-links wheels -r core-mcp\requirements.txt
pip install --no-index --find-links wheels -r mcp-server\requirements.txt
pip install --no-index --find-links wheels -r ir-collect-mcp\requirements.txt
pip install --no-index --find-links wheels -r artifact-forensic-mcp\requirements.txt
```

MCP 執行期不需要網際網路。ledger 錨點應保存在主機外，見 `DEPLOYMENT_CHECKLIST.md`
第 9 節。

## 7. 本地模型

能使用 OpenAI 相容 HTTP API、並以本地伺服器會轉交給模型的形式送出 MCP 工具定義的 MCP
用戶端，可對本地伺服器執行 MyIRTeam，例如 llama.cpp `llama-server`（下方已測試）、
Ollama 或 LM Studio（尚未測試）。

需求：

- **工具呼叫**須足以穩定執行多步驟工作流。對 llama.cpp，請以 `--jinja` 啟動伺服器，
  以便正確解析 tool call。
- **每次請求的上下文**須容納 bootstrap 文字、選定的工作流與累積的工具結果。每個
  slot 至少需要 **32k tokens**，建議 64k；使用 `llama-server` 時，總上下文 `-c`
  會依 `-np` 平行 slot 數拆分。不同模型的 tokenizer 算出的 token 數不同：同一個開場
  請求，一個模型算出 7,741 tokens，另一個算出 13,438。

較小或較弱的模型可能跳過工作流步驟或誤讀閘門，即使 MCP 伺服器已強制上限與工作流檢查；
推理品質仍取決於模型。

**用戶端相容性。** 在一組測試過的環境中（Codex CLI 0.174.0 透過 Responses API 連接
llama.cpp `llama-server` build 12669），Codex 把 MCP 工具包成 namespace 工具送出，
模型只收到 Codex 的內建工具，因此無法呼叫 MyIRTeam 的 MCP 工具；模型改試圖執行 shell
指令，被唯讀沙箱擋下。Codex CLI 0.174.0 已不接受 `wire_api = "chat"`。請選擇能讓
模型收到 MCP 工具定義的用戶端與伺服器組合（例如透過 Chat Completions 送出一般
function 工具）；開始調查前，先確認模型的工具清單裡有 MyIRTeam 的工具；並讓用戶端維持
在沙箱內，使不照工作流走的模型無法透過 shell 接觸證據。

### 驗證狀態

測試於 2026-12-05，使用 MyIRTeam 1.6.0 與合成的 demo 案例（`examples/demo-case`，
使用其標準提示），硬體為搭載 Intel Iris Xe 內顯與 64 GB RAM 的 Windows 11 筆電，
使用以 `--jinja` 啟動的 llama.cpp `llama-server` build 12669。用戶端是一個不屬於本
repository 的最小 MCP 用戶端：只開放 48 個 MyIRTeam MCP 工具（沒有 shell），以
`BOOTSTRAP.md` 為系統提示，透過 Chat Completions 呼叫模型，每輪最多輸出 4,096 tokens。
第一次 Gemma 執行時，用戶端另把每個工具結果截在 16,000 個字元，因此 `get_workflow`
的結果被截短；其餘三次執行都完整傳遞工具結果。

| 模型 | 硬體 | 上下文 | 結果 | 速度 |
|---|---|---|---|---|
| Gemma 4 26B-A4B（QAT Q4_0） | 內顯（Vulkan） | 32k，單一 slot | 兩次執行，分別 11 與 13 分鐘完成，模型 8 與 9 輪；提示達 25,690 tokens，所以 16k 放不下 | 讀入提示 32–98 tokens/秒，生成 5.8–9.3 tokens/秒 |
| Inkling 2 Mini（IQ4_NL） | CPU，4 執行緒 | 32k | 50 分鐘、模型 4 輪後中止：請求達 36,192 tokens，超過 32,768 tokens 的上下文 | 讀入提示 8.9–12 tokens/秒，生成 2.3–3.3 tokens/秒 |
| Inkling 2 Mini（IQ4_NL） | CPU，4 執行緒 | 64k | 100 分鐘完成，模型 5 輪；最後的提示為 36,231 tokens；報告在用戶端 4,096 tokens 的輸出上限處中斷 | 讀入提示 8.5–12.1 tokens/秒，生成 1.9–3.4 tokens/秒 |

讀入提示的速度只計入實際讀入新文字的輪次；提示大多來自伺服器快取的輪次不計入。

與 `examples/demo-case/README.md` 的預期結果比較：

- **Gemma（兩次執行）**遵守了路由合約（`resolve_investigation_intent`、
  `get_workflow`、`get_ircollect_info`，再 `ingest_analysis_report`）。兩次都只匯入
  四份報告中的三份，也沒有取用報告範本；其中一次以相同參數重複呼叫
  `expand_investigation_graph`。兩份報告都描述了正確的跨主機攻擊鏈。其中一次把六個
  指標全標成 `CONFIRMED`，包括下載來源（預期為 `LIKELY`），並把釣魚當成事實陳述（預期
  為 `UNCONFIRMED`）；另一次沒有使用評估狀態，只有非正式的措辭。兩次都漏掉 Teams 這項
  反證（預期為 `CONTRADICTED`）與限制說明。
- **Inkling（兩次執行）**兩次都取用了報告範本並匯入全部四份報告。64k 那次依範本章節
  撰寫，每項發現都有評估狀態與證據 ID，反證段落也指出 Teams 是正當的應用程式，但報告在
  第五節被輸出上限截斷。它比預期保守：執行、持久化與橫向移動標為 `LIKELY`，預期結果為
  `CONFIRMED`。

兩個模型在這台硬體上都能驅動 MCP 工具並走完工作流的開頭步驟，但都無法在沒有協助下
產出符合報告合約的報告。請把本地模型的執行結果視為準確度未經驗證，每個結論都要由分析
師覆核；以公開資料集進行的準確度驗證會另外規劃。在這一級硬體上，速度適合無人值守的
執行，不適合互動使用。

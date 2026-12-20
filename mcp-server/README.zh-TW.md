# Local Forensic MCP Server

[English](README.md) | 繁體中文

> 本文件是[英文版說明](README.md)的繁體中文翻譯。兩者不一致時以英文版為準；
> 修改時請同時更新兩個版本（`tests/test_translations.py` 會檢查兩者是否一致）。

獨立、與 AI runtime 無關的 stdio MCP server。AGY、Claude、Codex、Cursor 或自製 agent 都可直接註冊；它不讀取 `.agents/`，也不依賴 slash command。通用工作流見 [`../AI_AGENT_GUIDE.zh-TW.md`](../AI_AGENT_GUIDE.zh-TW.md)。

## Runtime

- Windows 10/11 or Windows Server
- Python 3.11+
- PowerShell 5.1+ or PowerShell 7+
- `python -m pip install --require-hashes --only-binary=:all: -r requirements.lock.txt`（在專案根目錄執行）

## Register with any MCP client

優先在專案根目錄執行 `python portable_setup.py`，使用產生的 client 設定。下列相對路徑範例適用於以專案根目錄為工作目錄的 client；完整範例見 [`../mcp-config.example.json`](../mcp-config.example.json)。

```json
{
  "mcpServers": {
    "local-forensic": {
      "command": "python",
      "args": ["-B", "-E", "portable_mcp.py", "local-forensic"],
      "env": { "PYTHONUTF8": "1", "PYTHONUNBUFFERED": "1" }
    }
  }
}
```

## 程式結構

| 位置 | 內容 |
|---|---|
| `autoruns_mcp.py` | MCP tool 層、Evidence Envelope 回應，以及所有定位或執行外部程式的函式（`run_sysinternals_tool`、`run_powershell_json`、`find_powershell`、`collect_event_log_internal`） |
| `local_forensic/powershell_scripts.py` | 各工具執行的固定 PowerShell 腳本（raw string；輸入只經 `FORENSIC_*` 環境變數傳入，不做字串插補） |
| `local_forensic/validation.py` | 工具參數驗證與 PowerShell 結果正規化 |
| `local_forensic/limits.py` | 輸入上限、Autoruns category／view、允許的 event channel |
| `local_forensic/paging.py` | 回應大小上限，以及 `read_live_snapshot` 讀取的記憶體快照 |
| `local_forensic/common.py` | 主機識別、時間、輸出解碼、雜湊 |

`autoruns_mcp.py` 會重新匯出子模組名稱；執行期只應替換 `run_*` 函式。新增執行外部程式的函式請放在 `autoruns_mcp.py`，新增 PowerShell 腳本請放在 `powershell_scripts.py`。

## Autoruns／程序工具

- `get_forensic_context`
- `collect_autoruns`（`view="full"` 原始輸出；`view="summary"` 摘要＋snapshot）
- `read_autoruns_snapshot`（同一 snapshot 分頁，不重新採集）
- `read_live_snapshot`（讀取其他即時工具因回應過大而未顯示的列，不重新採集）
- `check_file_signatures`
- `check_file_signatures_batch`
- `list_running_processes`
- `build_process_tree_snapshot`
- `list_network_connections`
- `list_loaded_dlls`
- `list_open_handles`

## Windows IR 工具

- `collect_event_log_events`
- `collect_ir_event_bundle`
- `list_services`
- `list_scheduled_tasks`
- `list_wmi_subscriptions`
- `collect_defender_context`
- `list_local_users_and_admins`
- `collect_network_context`
- `get_file_metadata`
- `get_external_tool_inventory`

MCP Server 只做唯讀、參數受限的確定性蒐證與封裝，不負責風險分類、因果判定或報告。工具錯誤和權限不足必須由呼叫端保留為證據限制；不得解讀為活動未發生。

要完整進行即時調查，請以系統管理員身分執行 MCP client。未提升權限時，Windows 會省略部分資料且不回報錯誤，例如部分排程工作、DNS 快取，以及其他帳戶的程序所開啟的 handle；受影響的結果會帶有限制 `NOT_ELEVATED`。此時 `Security` 事件記錄完全無法讀取，該查詢會回報為失敗。

`list_open_handles` 接受 PID，或已開啟物件名稱的一部分（例如檔案路徑）；輸入程序名稱並不會選取該程序。未提升權限時，依名稱搜尋可能需要數分鐘，因為 Handle 會等待每個正在被程序讀取的管線；使用 PID 則很快。

所有工具預設使用 `response_format="evidence_v1"`，回傳 MyIRTeam Evidence
Envelope；未知格式會在工具執行前被拒絕，回傳 `UNSUPPORTED_RESPONSE_FORMAT` 與允許值。`response_format="legacy"` 已預設
關閉，僅在 operator 設定 `MYIRTEAM_LEGACY_RESPONSE_FORMAT=on` 時作舊 client 暫時相容。

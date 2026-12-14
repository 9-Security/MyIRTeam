# MyIRTeam 可攜部署

[English](PORTABLE.md) | 繁體中文

> 本文件是[英文版可攜部署說明](PORTABLE.md)的繁體中文翻譯。兩者不一致時以英文版為準；
> 修改時請同時更新兩個版本（`tests/test_translations.py` 會檢查兩者是否一致）。

本專案可整個複製到其他資料夾或 USB。內建工具與相對設定一律以
`portable_mcp.py` 所在的專案根目錄解析，不依賴 MCP client 的目前工作目錄。

## 第一次設定

在專案根目錄執行：

```powershell
python portable_setup.py
```

這會：

1. 建立 `evidence/` 與 `yara-rules/`（若尚不存在）。
2. 依目前磁碟代號、完整路徑與目前 Python 絕對路徑產生各 client 設定。
3. 將四個 server 都指向同一個 `portable_mcp.py`，並保留工具 SHA-256 pin。

預設產生：

- `mcp-config.generated.json`：generic `mcpServers` 格式。
- `mcp-config.claude.generated.json`：Claude JSON。
- `mcp-config.cursor.generated.json`：Cursor JSON。
- `mcp-config.agy.generated.json`：AGY JSON。
- `mcp-config.codex.generated.toml`：可合併進 Codex `config.toml` 的表格。

可選外部工具（Hayabusa、capa、YARA-X、IR_Collect、EZ Tools、Sysinternals）可在執行
`portable_setup.py` 前後，以釘選或驗證簽章的下載檔驗證或安裝：

```powershell
python bootstrap_tools.py --verify
python bootstrap_tools.py --install --accept-licenses
python bootstrap_tools.py --upgrade --accept-licenses
```

實體隔離主機請先把發行 ZIP 放在暫存資料夾，再執行
`python bootstrap_tools.py --install --from-dir <folder> --accept-licenses`。
授權與範圍見 `External Tools/README.md`。

這些檔案不會自動覆寫 client 的全域設定。把對應檔案匯入或合併後重新載入
MCP；若 client schema 另有差異，保留每個 server 的 `command`、`args`、`env`
語意進行映射。

重新載入 MCP 後，每個新調查的第一個工具呼叫固定為
`myirteam-core/resolve_investigation_intent`，再以 resolver 回傳的 workflow ID
呼叫 `get_workflow`。Codex、AGY、Claude Code 分別由 `AGENTS.md`、`.agents/`、
`CLAUDE.md` 載入相同入口。其他 runtime 請把 `BOOTSTRAP.md` 放入 Project／System
Instructions；若它只能透過 MCP 發現規則，先呼叫
`myirteam-core/get_bootstrap_instructions`。

如需指定外部證據或規則資料夾：

```powershell
python portable_setup.py `
  --evidence-root cases `
  --yara-rule-root rules
```

同一選項可重複多次。相對路徑會以專案根目錄解析；絕對路徑保持不變。
先預覽、不寫檔可用：

```powershell
python portable_setup.py --stdout
```

只產生一種 client 格式可用 `--client codex`、`--client claude`、
`--client cursor`、`--client agy` 或 `--client generic`；此時也可用
`--output <path>` 指定輸出檔。

## 搬移、USB 換磁碟代號或升級

專案內部不需修改。只需在新位置再執行一次；每次升級後也請執行一次（現在
產生的設定以 `python -B -E` 啟動啟動器，會忽略 `PYTHONPATH` 等 `PYTHON*` 環境變數；
舊設定仍可使用，但沒有這層保護）：

```powershell
python portable_setup.py
```

然後讓 MCP client 重新載入新產生的對應設定。MCP client 必須先知道
啟動器在哪裡，因此 client 端仍需要一個絕對入口；自動產生器就是用來更新這個
唯一不可避免的外部錨點。

也可手動測試可攜入口：

```powershell
.\portable-mcp.cmd myirteam-core
```

此命令會啟動 stdio server 並等待 MCP 訊息，屬正常行為；一般由 MCP client 啟動。

## 安全邊界

- 預設只允許 `evidence/` 作為離線證據根目錄。
- 預設只允許 `yara-rules/` 作為 YARA 規則根目錄。
- 不會自動允許整個專案、USB 根目錄或整顆磁碟。
- 若證據放在其他位置，必須用 `--evidence-root` 明確加入 allowlist。
- 現場純採集的 `usb-collect/` 不需要在受害端啟動 Python、AI 或 MCP。

`mcp-config.example.json` 是人工設定範例；`mcp-config*.generated.*` 是目前機器／
磁碟位置的產物，搬移後應重新產生，不宜當作固定專案設定保存。

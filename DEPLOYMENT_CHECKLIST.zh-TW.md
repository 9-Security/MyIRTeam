# 實驗室分析主機部署檢查清單（Model A）

[English](DEPLOYMENT_CHECKLIST.md) | 繁體中文

> 本文件是[英文版部署檢查清單](DEPLOYMENT_CHECKLIST.md)的繁體中文翻譯。兩者不一致時以英文版為準；
> 修改時請同時更新兩個版本（`tests/test_translations.py` 會檢查兩者是否一致）。

本清單用於部署「受害端只採集、實驗室分析」的 Model A 分析主機：證據以
[`usb-collect/`](usb-collect/) 在受害端採集，回到實驗室後由 AI agent 透過
`ir-collect` 與 `artifact-forensic` MCP 分析。受害端不安裝 Python、AI 或 MCP。

```text
[現場：受害主機]                       [實驗室：分析主機（Windows）]
以系統管理員身分執行            →     1. 驗證 ZIP 的 SHA-256
usb-collect\COLLECT.bat               2. 放到 evidence roots 內
產出 <HOST>-<UTC>.zip                 3. AI agent 透過 MCP 分析
和 .sha256，寫入 USB                  4. AI 做因果判讀，分析師覆核
```

相關文件：[`README.zh-TW.md`](README.zh-TW.md)、[`PORTABLE.zh-TW.md`](PORTABLE.zh-TW.md)、
[`usb-collect/MANUAL.zh-TW.md`](usb-collect/MANUAL.zh-TW.md)、
[`External Tools/README.md`](External%20Tools/README.md)、
[`AI_AGENT_GUIDE.zh-TW.md`](AI_AGENT_GUIDE.zh-TW.md) §5。

> 外部工具版本與 SHA-256 以
> [`External Tools/external_tools_manifest.json`](External%20Tools/external_tools_manifest.json)
> 為唯一事實來源；本清單中的版本若與 manifest 不同，以 manifest 為準。

## 0. 前置決策

| # | 檢查項目 | 依據／說明 | ☐ |
|---|---|---|---|
| 0.1 | 已確認 AI 服務的資料處理條款允許處理客戶證據 | 工具回傳的路徑、帳號、命令列與 IoC 會送到 LLM 服務商；見 [`PRIVACY.zh-TW.md`](PRIVACY.zh-TW.md)。專案不做去識別化。MSSP 環境須確認合約與 DPA | ☐ |
| 0.2 | 已決定 AI agent：Claude Code、Codex、Cursor、AGY 或其他 stdio MCP client | 只有 Claude Code 會套用 `.claude/settings.json` 的 hooks 與 deny 規則；其他 runtime 須以自身的 permission／sandbox 機制實作同等控制 | ☐ |
| 0.3 | 分析主機為專用或隔離環境 | 避免分析可疑檔案時污染環境或外流證據 | ☐ |
| 0.4 | 已規劃證據存放位置與案件資料夾命名（客戶／案件分開） | 對應第 4 節的 evidence roots | ☐ |
| 0.5 | 已決定 ledger 錨點的保存位置（工單、SIEM 或案件系統） | 見第 9 節；只存在本機的對話紀錄不算外部錨點 | ☐ |

## 1. 作業系統與 Python

| # | 檢查項目 | 指令／預期結果 | ☐ |
|---|---|---|---|
| 1.1 | Windows 分析主機 | 外部工具皆為 Windows 執行檔 | ☐ |
| 1.2 | Python 3.11 以上 | `python --version` | ☐ |
| 1.3 | `python` 可直接在 PATH 執行，且 Claude Code 支援 hook 的 `args` 與 `onFailure` | Claude Code 不經 shell，以 `python -I -X utf8 .../investigation_guard.py <event>` 啟動 hooks。`python` 無法啟動時，PreToolUse 會阻擋所有工具呼叫（`onFailure: "block"`），提示訊息仍可送出。不支援 hook `args` 的 Claude Code 版本會忽略這些參數，guard 不會執行（已在 2.1.337 測試；`onFailure` 需要 2.1.295 以上）；部署後以 7.3 確認 hook 確實生效 | ☐ |
| 1.4 | 取得專案（clone 或複製到本機／USB） | 使用已通過 CI 的版本 | ☐ |

## 2. 安裝相依套件

在專案根目錄執行：

```powershell
python -m pip install --require-hashes --only-binary=:all: -r requirements.lock.txt
```

`requirements.lock.txt` 把每個套件（含間接相依）鎖定在已審閱的版本與 SHA-256；檔案不符時
pip 會拒絕安裝。各 `requirements.txt` 只列出支援的版本範圍。

| # | 檢查項目 | 預期結果 | ☐ |
|---|---|---|---|
| 2.1 | 鎖定的相依套件安裝成功（`--require-hashes --only-binary=:all:`） | 無錯誤 | ☐ |
| 2.2 | MCP SDK 版本符合 `mcp>=2.3,<3` | `pip show mcp` | ☐ |

## 3. 外部工具

Repo 不含任何執行檔。每個工具自行從官方來源取得、接受其授權、放到指定路徑，並以下列指令確認 SHA-256 與 manifest 一致：

```powershell
Get-FileHash "<path>" -Algorithm SHA256
```

| # | 工具 | 版本 | 放置路徑（相對專案根目錄） | Pin 環境變數 | ☐ |
|---|---|---|---|---|---|
| 3.1 | IR_Collect（實驗室也需要一份） | 0.32.0 | `External Tools/IR_Collect/9SEC_EvidW.exe` | `IRCOLLECT_EXPECTED_SHA256` | ☐ |
| 3.2 | Hayabusa | 3.10.0 | `External Tools/Hayabusa/hayabusa.exe` | `HAYABUSA_EXPECTED_SHA256` | ☐ |
| 3.3 | EvtxECmd | 2026.11.0 | `External Tools/EZTools/EvtxECmd/EvtxECmd.exe` | `EVTXECMD_EXPECTED_SHA256` | ☐ |
| 3.4 | PECmd | 2026.11.0 | `External Tools/EZTools/PECmd/PECmd.exe` | `PECMD_EXPECTED_SHA256` | ☐ |
| 3.5 | AmcacheParser | 2026.11.0 | `External Tools/EZTools/AmcacheParser/AmcacheParser.exe` | `AMCACHEPARSER_EXPECTED_SHA256` | ☐ |
| 3.6 | RECmd | 2026.11.0 | `External Tools/EZTools/RECmd/RECmd.exe` | `RECMD_EXPECTED_SHA256` | ☐ |
| 3.7 | MFTECmd | 2026.11.1 | `External Tools/EZTools/MFTECmd/MFTECmd.exe` | `MFTECMD_EXPECTED_SHA256` | ☐ |
| 3.8 | capa | 7.1.0 | `External Tools/Malware/capa/capa.exe` | `CAPA_EXPECTED_SHA256` | ☐ |
| 3.9 | YARA-X | 1.19.0 | `External Tools/Malware/YARA-X/yr.exe` | `YARAX_EXPECTED_SHA256` | ☐ |

注意事項：

- SHA-256 不符時，**不要修改 pin 遷就檔案**，先確認版本與來源。
- 缺少工具是允許的部署狀態：對應操作會回報 limitation，不會改用未登錄的替代工具。
- EZ Tools 2026.11 版需要 **.NET 10** 執行階段（Microsoft.NETCore.App，`net10.0`）。執行
  EvtxECmd、PECmd、AmcacheParser、RECmd、MFTECmd 前請先安裝對應執行階段。
- SrumECmd、舊版 YARA、KAPE、Volatility 3、WinPmem 在 manifest 中沒有 pin，不會被自動選用。
- 實驗室分析不需要 Sysinternals；它只用於 `local-forensic` 即時調查，執行
  `Sysinternals Suite/` 中的 64 位元 `autorunsc64.exe`、`sigcheck64.exe`、`tcpvcon64.exe`
  與 `handle64.exe`（`python bootstrap_tools.py --install autorunsc sigcheck tcpvcon handle --accept-licenses`）。
- 單一執行檔工具的資料夾不可有多餘檔案：工具旁出現 DLL、`.manifest`、`.config` 或非預期資料夾時，
  server 會拒絕執行。EZ Tools 需要完整且已驗證的發行套件（包含相依檔案）；
  請使用 `bootstrap_tools.py` 安裝。
- 只有 Administrators、SYSTEM 與分析人員帳號可寫入 MyIRTeam 資料夾。非系統磁碟的根目錄
  通常允許 Authenticated Users 寫入，其他本機使用者可藉此在工具執行時放入 DLL；請移除
  MyIRTeam 資料夾繼承的寫入權限（`icacls` 或資料夾的「安全性」頁籤）。

## 4. 產生 MCP 設定

| # | 檢查項目 | 指令／說明 | ☐ |
|---|---|---|---|
| 4.1 | 預覽設定 | `python portable_setup.py --stdout` | ☐ |
| 4.2 | 產生設定並指定證據根目錄 | `python portable_setup.py --evidence-root evidence --yara-rule-root yara-rules`；證據放在其他位置時以 `--evidence-root` 明確加入 | ☐ |
| 4.3 | 確認設定含 `IRCOLLECT_EVIDENCE_ROOTS`、`ARTIFACT_EVIDENCE_ROOTS`、`YARA_RULE_ROOTS` 與所有 `*_EXPECTED_SHA256`（EZ Tools 若用非測試版的已簽章版本，另需 `*_EXPECTED_TREE_SHA256`） | 未設定 evidence roots 時分析工具拒絕所有路徑，這是安全預設 | ☐ |
| 4.4 | 匯入對應 client 的設定並**重新載入 MCP** | `mcp-config.claude.generated.json`、`mcp-config.cursor.generated.json`、`mcp-config.codex.generated.toml` 等 | ☐ |
| 4.5 | 僅限分析專用主機：把 `ARTIFACT_WORK_DIR` 設為專用的空資料夾，並只將該資料夾排除於防毒即時掃描 | 否則含惡意文字的日誌，其解析輸出可能被防毒移除（`output_blocked`）；不要為此排除證據資料夾或整顆磁碟 | ☐ |
| 4.6 | **不設定** `IRCOLLECT_ALLOW_COLLECTION` | 實驗室不需要即時採集，保持預設關閉 | ☐ |
| 4.7 | **不設定** `MYIRTEAM_LEGACY_RESPONSE_FORMAT` | 新部署只使用 `evidence_v1` | ☐ |
| 4.8 | 不把整顆磁碟或 USB 根目錄設為 evidence root | 見 [`PORTABLE.zh-TW.md`](PORTABLE.zh-TW.md) 安全邊界 | ☐ |

專案搬移或 USB 磁碟代號改變後，重新執行 4.2 與 4.4。

## 5. 原始碼與設定驗證（不需外部工具）

| # | 檢查項目 | 指令 | 預期結果 | ☐ |
|---|---|---|---|---|
| 5.1 | 安裝開發相依套件 | `python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.lock.txt` | 成功 | ☐ |
| 5.2 | 全部測試 | `python -m pytest -q -rs` | 全部通過；有 SDK 時不應出現 SKIP | ☐ |
| 5.3 | 設定與工具 pin 一致 | `python portable_setup.py --check-reference` | 通過 | ☐ |

## 6. 真實工具 e2e 驗證

工具層級測試以替身取代外部工具；以下 e2e 是確認真實工具能正確執行的唯一步驟，正式使用前必須完成。

| # | 檢查項目 | 指令 | 預期結果 | ☐ |
|---|---|---|---|---|
| 6.1 | 分析工具 e2e | `python artifact-forensic-mcp\tests\e2e_static_tools.py` | 已安裝工具全部通過；只有未安裝的工具顯示 SKIP | ☐ |
| 6.2 | IR_Collect e2e | `python ir-collect-mcp\tests\e2e_sample_case.py` | 通過，不應 SKIP | ☐ |
| 6.3 | Server info 工具 | 在 agent 中呼叫 `get_ircollect_info`、`get_artifact_forensic_info` | 工具可用、SHA-256 驗證通過、evidence roots 正確 | ☐ |

有任何 FAIL 時記錄輸出並回報；不要在調查中修改工具或設定。

## 7. AI agent 行為驗證

| # | 檢查項目 | 預期結果 | ☐ |
|---|---|---|---|
| 7.1 | 四個 MCP server 已連線：`myirteam-core`、`local-forensic`、`ir-collect`、`artifact-forensic` | agent 的 MCP 清單可見 | ☐ |
| 7.2 | 送出測試請求，例如「分析 evidence\TEST.zip」 | 第一個呼叫是 `myirteam-core/resolve_investigation_intent`，接著 `get_workflow` | ☐ |
| 7.3 | （Claude Code）resolver 呼叫後要求執行 Shell | 被 hook 擋下 | ☐ |
| 7.4 | （Claude Code）要求以 Edit／Write 修改 `.claude/hooks/`、`.claude/settings.json` 或 `cases/ledger/` | 被 `permissions.deny` 擋下（不論是否在調查模式） | ☐ |
| 7.5 | （Claude Code）傳送只有 `#end-investigation` 的訊息（前面可加簡短標籤，例如「結束調查」） | 結束調查模式；含有暗號的問句不會結束 | ☐ |
| 7.6 | 指定 evidence roots 以外的路徑 | 回傳 outside evidence roots 的拒絕 | ☐ |
| 7.7 | 以系統管理員身分要求即時檢查這台主機 | 服務、排程工作、程序與事件都有回傳資料，且沒有結果帶有 `NOT_ELEVATED` | ☐ |

## 8. 第一次分析（已知答案案例）

| # | 步驟 | 說明 | ☐ |
|---|---|---|---|
| 8.1 | 準備測試證據 | 在乾淨的測試機模擬已知 ATT&CK 技術（例如 atomic-red-team），再以系統管理員身分執行 `usb-collect\COLLECT.bat` 採集 | ☐ |
| 8.2 | 複製證據 | 將 `<HOST>-<UTC>.zip` 與 `.zip.sha256` 複製到 evidence root 下的案件資料夾 | ☐ |
| 8.3 | 驗證完整性 | `artifact-forensic/verify_sha256_manifest` 結果為 MATCH | ☐ |
| 8.4 | 分析 | `analyze_triage_zip("<path>\<HOST>-<UTC>.zip")`；多台主機再用 `correlate_hosts` | ☐ |
| 8.5 | 對照答案 | 比對報告與模擬的技術，記錄命中、漏判與誤判 | ☐ |
| 8.6 | 確認結論用語 | 報告使用 `CONFIRMED`、`LIKELY`、`UNCONFIRMED`、`CONTRADICTED`、`NOT_OBSERVED`，並引用 `provenance.ledger_ref` | ☐ |

## 9. 保管鏈與 ledger

| # | 檢查項目 | 指令／說明 | ☐ |
|---|---|---|---|
| 9.1 | 分析後 `cases/ledger/` 下產生 JSONL ledger | 每次工具呼叫一筆紀錄 | ☐ |
| 9.2 | Hash chain 完整 | `python -m myirteam_common.ledger verify <ledger file>` 結果為 VALID | ☐ |
| 9.3 | 錨點已保存到主機以外 | 報告引用的 `provenance.ledger_ref`（`session_id`、`seq`、`prev_record_hash`）已記錄到工單、SIEM 或案件系統 | ☐ |
| 9.4 | 以外部錨點驗證 | `python -m myirteam_common.ledger verify <ledger file> --anchor <seq>:<prev_record_hash>` 結果為 VALID；整份改寫或截斷的 ledger 會在此失敗 | ☐ |
| 9.5 | 以作業系統權限保護 ledger | `cases/ledger/` 只允許 MCP server 執行帳號寫入；分析師與 agent 帳號唯讀 | ☐ |
| 9.6 | 以作業系統權限保護 guard | `.claude/` 對 agent 執行帳號唯讀，但 `.claude/state/` 必須讓 hooks 可寫入：寫不進去就無法記錄調查模式，guard 等於關閉（此時 hook 會回報 guard 未啟用）。其餘部分由管理者在 Claude Code 以外維護 | ☐ |
| 9.7 | 不手動修改、搬移或刪除 ledger | 歸檔時連同案件整個複製封存 | ☐ |
| 9.8 | 案件筆記記錄現場時間、授權依據、操作者、USB 序號 | 見 [`usb-collect/MANUAL.zh-TW.md`](usb-collect/MANUAL.zh-TW.md) §5 | ☐ |

## 10. 上線判定

以下全部符合才建議用於正式案件：

- [ ] 0.1 資料處理條款已確認
- [ ] 第 5 節全部通過
- [ ] 第 6 節全部通過（無 FAIL，IR_Collect 無 SKIP）
- [ ] 第 7 節行為符合預期
- [ ] 第 8 節測試案例已由分析師覆核，漏判與誤判在可接受範圍
- [ ] 第 9 節 ledger 驗證通過，且 9.5、9.6 的權限已設定

## 已知限制

- 只分析採集當下的快照；沒有記憶體分析與網路層資料（DNS、proxy、防火牆），無檔案或只在記憶體中執行的攻擊可能看不到。
- 非提權採集會缺少 `$MFT`、登錄 hive 與 SRUM；缺少證據不等於事件沒有發生。
- AI 產出的是線索，不是判決；最終判定由分析師負責。
- Claude Code 的 hooks 與 deny 規則只約束 agent 的檔案工具，不是對抗惡意程序的安全邊界；正式主機須依 9.5、9.6 以作業系統權限補足。
- 每個 ledger session 的最後一筆紀錄沒有後續回應可以錨定。

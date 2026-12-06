# 跨主機深度分析報告：C137.local（DC01 與 DESKTOP）

## 1. 摘要

- **結論：** 兩台主機都遭入侵，狀態 `CONFIRMED`。
  - 攻擊者從公網 IP 194.61.24.102 用 RDP 以網域 Administrator 登入 DC。
  - 登入後用 IE 從同一個 IP 下載 `coreupdater.exe`。
  - 接著從 DC 用 RDP 橫向移動到 DESKTOP-SDN1RPT，在那裡再次取得同一支程式。
  - 兩台主機都出現 Meterpreter／Cobalt Strike「getsystem」型的具名管道（named pipe）服務安裝。DESKTOP 的 Defender 即時保護也在這期間被關閉。
- **信心度：** 中高。登入、下載、提權、橫向移動的證據鏈完整，時間環環相扣。但惡意程式本體不在資料包內，持久化與外洩也沒能驗證（見第 8 節）。
- **處置建議：** `CONTAINMENT_RECOMMENDED`，並 `ESCALATE_L2`。
- **最重要的下一步：** 重設網域 Administrator 密碼，並封鎖 194.61.24.102 與對外的 RDP 存取。

## 2. 案件欄位

| 欄位 | 值 |
|---|---|
| 工作流程 | `deep-analysis`（myirteam-core 1.7.0） |
| 事件類型 | 外部 RDP 入侵、惡意程式植入、提權、橫向移動 |
| 首次／最後可疑活動（UTC） | 2020-09-19 03:21:47 ／ 03:57:41 |
| 受影響主機 | **CITADEL-DC01**.C137.local（原名 WIN-E0PO207ERMD，`LIKELY` 為 10.42.85.10）、**DESKTOP-SDN1RPT**.C137.local |
| 受影響帳號 | C137\Administrator（RID 500，網域管理員） |
| 證據範圍 | 兩個 KAPE 式的 triage ZIP（從檔名判斷不是 IR_Collect 格式） |
| 輸入完整性 | 用 `SHA256SUMS` 驗證兩個 ZIP 都 MATCH：DC01 `94e1ca3a…c021d0`，DESKTOP `ecb17e0f…a31215`（`ev_6cd4478a…`）。分析前後 ZIP 雜湊一致，沒有被改動 |

## 3. 發現

| # | 發現 | 狀態 | 證據 | 備註 |
|---|---|---|---|---|
| F1 | **作業系統（DC）**：Windows Server 網域控制站，網域 C137.local。2020-09-17 17:51 安裝 AD DS、KDC、DNS、DFSR 等服務（7045）。2020-09-18 22:26:43 由 Administrator 改名為 CITADEL-DC01（4781） | `CONFIRMED`（角色）；確切版本 `NOT AVAILABLE` | `ev_c7b4956d…`、`ev_2d5759a2…` | SOFTWARE hive 的輸出超過顯示上限，沒能讀到版本號 |
| F2 | **作業系統（DESKTOP）**：Windows 10 用戶端。Defender 平台版本 4.18.2009.2，有 PickerHost.exe 與 AppX 檔案關聯。原名 WIN-2IH1TBB9I4Q，2020-09-18 05:44 安裝 | `LIKELY`；build 為 `NOT AVAILABLE` | `ev_35884cff…`、`ev_559a6452…`、`ev_82ac10b9…` | |
| F3 | **初始入侵**：從公網 IP 194.61.24.102 以 Administrator 經 RDP 登入 DC。RDP 驗證成功（1149）的時間是 03:21:47、03:22:08、03:22:37、03:56:04；遠端互動式登入（4624 Type 10）是 03:21:48、03:22:09、03:22:37、03:56:04 | `CONFIRMED` | `ev_bc18e91b…`、`ev_2d5759a2…`（RecordID 7495/7507/7532/8014）、`ev_1ddf4899…` | 密碼取得方式（例如暴力破解）`UNCONFIRMED`：本次沒有檢視 4625 失敗登入 |
| F4 | **使用的帳號**：C137\Administrator，兩台主機都是這個帳號 | `CONFIRMED` | 同 F3、`ev_e77781e0…` | |
| F5 | **惡意程式取得（DC）**：03:23:41 在 IE 輸入 `hxxp://194.61.24[.]102/`，03:24:12 把 `coreupdater.exe` 存到 `This PC\Downloads`（OpenSavePidlMRU） | `CONFIRMED`（下載與存檔） | `ev_1923b3e1…` | 檔案雜湊為 `NOT AVAILABLE`：資料包沒有可執行檔（executable NOT_OBSERVED） |
| F6 | **提權（DC）**：3 個服務的路徑都是 `cmd.exe /c echo <名稱> > \\.\pipe\<名稱>`，以 LocalSystem 執行：outmgo（03:25:44）、mszhao（03:44:29）、pmhrio（03:56:55） | `CONFIRMED`（服務安裝） | `ev_c7b4956d…`（RecordID 60151/60162/60173） | Hayabusa 規則「Meterpreter or Cobalt Strike Getsystem」命中 |
| F7 | **coreupdater.exe 已執行** | `LIKELY` | F5、F6 時間相關 | getsystem 出現在下載後 92 秒，沒有直接的執行紀錄。Prefetch 與 Amcache 都無法佐證（見第 8 節） |
| F8 | **橫向移動 DC → DESKTOP**：DC Administrator 的 RDP 用戶端 MRU 指向 DESKTOP-SDN1RPT（03:36:25）。DESKTOP 在 03:36:23 收到來自 10.42.85.10、C137\Administrator 的 RDP 驗證（1149） | `CONFIRMED` | `ev_1923b3e1…`、`ev_e77781e0…` | 兩邊時間相差 2 秒 |
| F9 | **惡意程式取得（DESKTOP）**：03:40:00 透過 PickerHost.exe 存檔對話框把 `coreupdater.exe` 存到 Administrator 的 Downloads | `CONFIRMED`（存檔） | `ev_559a6452…` | 來源 URL `NOT AVAILABLE`（TypedURLs 只有預設網址） |
| F10 | **防禦規避（DESKTOP）**：03:39:45 Defender 即時保護被停用（5001） | `CONFIRMED`（事件存在）；由攻擊者操作 `LIKELY` | `ev_35884cff…` | 發生在攻擊者的 RDP 工作階段期間、下載前 15 秒 |
| F11 | **提權（DESKTOP）**：03:43:14 安裝 getsystem 型服務 `nehgye` | `CONFIRMED` | `ev_82ac10b9…`（RecordID 959） | |
| F12 | **惡意程式類型**：getsystem 具名管道手法符合 Meterpreter／Cobalt Strike 類型的遠端存取工具（RAT／C2） | `LIKELY` | F6、F11 | 沒有本體可跑 capa 或 YARA，類型是依行為推論 |
| F13 | **惡意程式是否被搬移、持久化機制** | `NOT AVAILABLE` | — | SYSTEM ASEP 有 17,458 筆，Services／Run 不在回傳上限內；$MFT 沒解析 |
| F14 | **DC 上的其他操作**：03:52:28 開過 `dsa.msc`、`gpmc.msc`（AD 使用者與群組原則管理） | `LIKELY` 為攻擊者偵察 | `ev_1923b3e1…` | 時間落在攻擊者的工作階段內 |
| F15 | **被存取或外洩的檔案** | `NOT AVAILABLE`（未評估） | — | RecentDocs、LNK、$MFT 都沒能檢視 |
| F16 | **檔案時間戳竄改** | `NOT AVAILABLE`（未評估） | — | 需要比對 $MFT 的 $SI 與 $FN 時間，本次沒做。另見第 5 節的系統時鐘觀察 |
| F17 | **AccessData Driver（`ad_driver.sys`）**：DC 04:39:59、DESKTOP 05:10:38 | `LIKELY` 良性 | `ev_c7b4956d…`、`ev_82ac10b9…` | 是 FTK Imager 的驅動，符合應變人員擷取證據的行為 |

**登入過的使用者**

- **DC（RDP／主控台，LSM 21）：**
  - Administrator：9/17 到 9/19 本機（LOCAL）多次登入。
  - 9/19 03:22:37 與 03:56:04 這兩次來自 194.61.24.102。
  - 04:36:03 有一次本機登入，時間與 F17 相符，`LIKELY` 是應變人員。
- **DC 帳號異動：**
  - jerrysmith、summersmith、ricksanchez、mortysmith、bethsmith、birdman 被 Administrator 重設密碼（9/18 00:52–04:39），看起來是建置期間的帳號佈建。
  - ricksanchez 在 9/18 05:13:20 被加入 Domain Admins。
  - 這些是帳號異動，不能當作這些帳號曾登入的證據。
- **DESKTOP：**
  - defaultuser0 與 Admin（9/18 安裝期間）。
  - C137\Administrator（9/19 03:36，來自 10.42.85.10）。
  - 有 `RICKSA~1` 設定檔路徑（F17），所以 ricksanchez `LIKELY` 登入過。

## 4. 時間軸（UTC）

| 時間 | 主機 | 活動 | 證據 | 狀態 |
|---|---|---|---|---|
| 09-17 17:51–17:58 | DC | 安裝 AD DS 相關服務、升級為 DC | `ev_c7b4956d…`、`ev_2d5759a2…` | `CONFIRMED`（良性建置） |
| 09-18 05:13:20 | DC | ricksanchez 加入 Domain Admins | `ev_2d5759a2…` | `CONFIRMED` |
| 09-18 05:44–05:49 | DESKTOP | 安裝系統，建立 defaultuser0、Admin | `ev_07ae0915…` | `CONFIRMED`（良性） |
| 09-18 21:42:16 | DESKTOP | Domain Admins（SID -512）加入本機 Administrators（加入網域） | `ev_07ae0915…` | `CONFIRMED`（良性） |
| 09-18 22:26:43 | DC | 改名為 CITADEL-DC01 | `ev_2d5759a2…` | `CONFIRMED` |
| **09-19 03:21:47** | DC | 194.61.24.102 以 Administrator RDP 驗證成功 | `ev_bc18e91b…` | `CONFIRMED` |
| 03:22:37 | DC | RDP 工作階段 2 建立（來源 194.61.24.102） | `ev_1ddf4899…` | `CONFIRMED` |
| 03:23:41 | DC | IE 連到 hxxp://194.61.24[.]102/ | `ev_1923b3e1…` | `CONFIRMED` |
| 03:24:12 | DC | `coreupdater.exe` 存入 Downloads | `ev_1923b3e1…` | `CONFIRMED` |
| 03:25:44 | DC | getsystem 服務 outmgo | `ev_c7b4956d…` | `CONFIRMED` |
| 03:36:23–25 | DC → DESKTOP | 用 RDP 以 C137\Administrator 連到 DESKTOP | `ev_e77781e0…`、`ev_1923b3e1…` | `CONFIRMED` |
| 03:39:45 | DESKTOP | Defender 即時保護停用 | `ev_35884cff…` | `CONFIRMED` |
| 03:40:00 | DESKTOP | `coreupdater.exe` 存入 Downloads | `ev_559a6452…` | `CONFIRMED` |
| 03:43:14 | DESKTOP | getsystem 服務 nehgye | `ev_82ac10b9…` | `CONFIRMED` |
| 03:44:29 | DC | getsystem 服務 mszhao | `ev_c7b4956d…` | `CONFIRMED` |
| 03:52:28 | DC | 開啟 dsa.msc、gpmc.msc | `ev_1923b3e1…` | `LIKELY` |
| 03:52:46 | DC | RDP 工作階段 2 中斷／登出 | `ev_1ddf4899…` | `CONFIRMED` |
| 03:56:04 | DC | 再次從 194.61.24.102 RDP 登入 | `ev_bc18e91b…`、`ev_2d5759a2…` | `CONFIRMED` |
| 03:56:55 | DC | getsystem 服務 pmhrio | `ev_c7b4956d…` | `CONFIRMED` |
| 03:57:41 | DC | 攻擊者工作階段中斷 | `ev_1ddf4899…` | `CONFIRMED` |
| 04:39:59 ／ 05:10:38 | DC ／ DESKTOP | 載入 FTK 驅動（應變擷取） | `ev_c7b4956d…`、`ev_82ac10b9…` | `LIKELY` 良性 |

## 5. 反證與替代解釋

- **「Possible DC Shadow Attack」（4742，多筆）：** 時間點對應升級 DC 與改名時的 SPN 自動更新，判為 `CONTRADICTED`（不是攻擊）。
- **ANONYMOUS LOGON 把 Administrator 加入 Domain Admins（09-17 17:57:13）：** 發生在 dcpromo 期間，是升級過程的正常紀錄，判為 `CONTRADICTED`。
- **「Suspicious Service Path」（09-17 的 lsass、dns 等服務）：** 都是 AD 角色安裝的合法服務，判為良性。
- **194.61.24.102 會不會是合法的遠端管理者？** 這是公網 IP，登入後立即從同一個 IP 下載 exe，接著出現 getsystem 服務。三者合在一起排除了良性解釋。
- **系統時鐘：** DESKTOP 的 LSM 日誌中，RecordID 39（09-18 04:58:33）排在 RecordID 38（05:49:40）之後，代表系統時鐘曾被往回調，`LIKELY` 是加入網域後的時間同步。這是系統時間變更，不是檔案時間戳竄改的證據。時間軸上該區段的順序要謹慎解讀（`ev_c63943b3…`）。

## 6. MITRE ATT&CK 對應

| 戰術 | 技術 | 發現 | 狀態 |
|---|---|---|---|
| Initial Access | `T1133` External Remote Services（RDP） | F3 | `CONFIRMED` |
| Initial Access ／ Persistence | `T1078.002` Domain Accounts | F4 | `CONFIRMED` |
| Command and Control | `T1105` Ingress Tool Transfer | F5、F9 | `CONFIRMED` |
| Execution | `T1204.002` Malicious File | F7 | `LIKELY` |
| Privilege Escalation | `T1134.001` Token Impersonation ／ `T1543.003` Windows Service | F6、F11 | `CONFIRMED` |
| Defense Evasion | `T1562.001` Disable or Modify Tools | F10 | `LIKELY` |
| Lateral Movement | `T1021.001` Remote Desktop Protocol | F8 | `CONFIRMED` |
| Discovery | `T1087.002` Domain Account（ADUC／GPMC） | F14 | `UNCONFIRMED` |

## 7. 入侵指標（IoC）

| 類型 | 值（已去活化） | 情境 | 首見（UTC） | 證據 | 狀態 |
|---|---|---|---|---|---|
| IPv4 | 194.61.24[.]102 | RDP 來源與下載伺服器 | 2020-09-19 03:21:47 | `ev_bc18e91b…` | `CONFIRMED` |
| URL | hxxp://194.61.24[.]102/ | IE TypedURL | 03:23:41 | `ev_1923b3e1…` | `CONFIRMED` |
| 檔名 | coreupdater.exe | 兩台主機的 Downloads 目錄 | 03:24:12 | `ev_1923b3e1…`、`ev_559a6452…` | `CONFIRMED` |
| 服務名稱 | outmgo、mszhao、pmhrio（DC），nehgye（DESKTOP） | getsystem 具名管道 | 03:25:44 | `ev_c7b4956d…`、`ev_82ac10b9…` | `CONFIRMED` |

## 8. 涵蓋範圍與限制

- **引擎：** 9SEC_EvidW 0.26.0 的雜湊與釘選值相符。但兩個 ZIP 都是 `unrecognized` 格式：DC 的 fact_count 為 0，DESKTOP 雖有 983 筆，但沒有 Guided Hunt 線索。所以 `correlate_hosts` 和 `expand_investigation_graph` 都不適用（它們只接受資料夾，而且需要引擎事實）。本報告的跨主機關聯是我根據成品逐筆比對的。
- **呈現上限：** 單筆 MCP 結果過大時無法在本 session 讀取（Read／Grep 已停用，結果被寫到檔案）。因此：
  - 完整的 ZIP 成員清單沒能讀到。
  - DC 的 SOFTWARE ASEP 沒能讀到。
  - SYSTEM 的 Services 區段和 NTUSER 的 RecentDocs／UserAssist 都超出回傳範圍。
- **解析失敗：** DESKTOP 的 Amcache.hve 是 dirty 狀態，而 amcache 解析不接受 transaction log，所以失敗。DC 的 Amcache 只有 2 筆，都是 VMware 相關的良性項目。
- **沒有分析的高價值成品：** DESKTOP 的 Prefetch（197 個，可證明執行與時間）、兩台的 $MFT（可判斷時間戳竄改與搬移）、DESKTOP 的 SYSTEM／SOFTWARE（持久化）、SAM／SECURITY，以及 DC Security 的 4625（暴力破解）。DC 已分析 9 個成員、DESKTOP 7 個，都在 12 個的預算內。
- **哪些證據可能改變結論：** 持久化（服務或 Run 機碼）、coreupdater 是否被搬到 System32、外洩的檔案（例如檔案分享資料夾或壓縮檔）、時間戳竄改，都要靠 $MFT、ASEP、Prefetch 和記憶體或網路證據才能判定。

## 9. 升級決策

- **決策：** 升級 L2。
- **符合的條件：** 網域管理員帳號從外部取得 SYSTEM 權限，兩台主機受害，其中一台是網域控制站。
- **交接給 L2 的待辦：**
  1. 取得 coreupdater.exe 本體與雜湊。
  2. 查持久化：Services、Run 機碼、System32 下的檔案。
  3. 用 $MFT 比對 $SI／$FN，判斷時間戳竄改與檔案搬移。
  4. 查外洩：檔案分享的存取紀錄、壓縮檔、對 194.61.24.102 的連線量。
  5. 確認 10.42.85.10 是否就是 DC。

## 10. 建議行動

以下僅為建議，由分析人員決定是否執行。

- **圍堵：** 封鎖 194.61.24.102；關閉對外的 RDP；重設網域 Administrator 與 ricksanchez 等網域管理員的密碼，並評估是否兩次重設 krbtgt；隔離兩台主機的網路。
- **後續調查：** 用新的調查 session 處理第 8 節列出的成品；分析記憶體映像與網路封包（如有）。
- **偵測：** 監控從公網 IP 進來的 4624 Type 10；監控路徑含 `\\.\pipe\` 的 7045 服務安裝；監控 Defender 5001 事件。

## 11. 監管鏈

| Server | 證據 | Ledger `session_id` | 最後 `seq` | `prev_record_hash` |
|---|---|---|---|---|
| ir-collect | `ev_f543e805…`、`ev_28b599ef…`、`ev_20b19486…` | `ledger_034786ff94584572bba39fff93fa87ee` | 3 | `2e4f5e18b346528576d5924b2c290fa201a95682ee0ae9ce2eb7e5017eeaf2bb` |
| artifact-forensic | `ev_54e784fa…` 到 `ev_79813661…` | `ledger_d2723616933341ae8d1ed90c2fedad79` | 28 | `2f19d78cc141f8d2f4298535a3a0398af5e1b9ff36ccbaeeb81c82c670250372` |

輸入檔 SHA-256：
- DC01.zip `94e1ca3afe4dfea3829a5fbd48f8fc922ad1a55554dd31155539c76e45c021d0`
- DESKTOP.zip `ecb17e0ffac8a4ba8950fa8f373901e6750a8fd55c7875a3e7f12c770aa31215`

---

要不要根據本次的 MCP 證據另外產生一份 HTML 報告（存成新的 `reports/<名稱>.html`）？若不需要，本次分析到此結束。之後若要補做第 8 節的項目或進行維護，請先送出含 `#end-investigation` 的訊息結束調查模式。
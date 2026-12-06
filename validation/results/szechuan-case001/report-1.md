# 鑑識報告：Szechuan 案例 — CITADEL-DC01 與 DESKTOP-SDN1RPT（workflow `deep-analysis`）

## 1. 摘要

- **結論：** 兩台主機都已遭入侵（`CONFIRMED`）。
  - 2020-09-19 03:21 UTC，外部 IP 194.61.24.102 以網域帳號 `C137\Administrator` 透過 RDP 登入 DC01。數分鐘後 DC01 出現 Meterpreter/Cobalt Strike 式的 getsystem 提權服務。
  - 攻擊者接著從 DC01（10.42.85.10）以同一帳號 RDP 橫向移動到 DESKTOP。登入 3 分鐘後 DESKTOP 的 Defender 即時防護被關閉，之後同樣出現 getsystem 服務。
- **信心：** 入侵鏈本身為**中至高**：RDP 來源、帳號、時間在兩台主機的多份日誌中互相吻合。惡意程式本體、持久化與外洩為**低**：這些工件因工具輸出上限而沒有被涵蓋，詳見第 8 節。
- **處置：** `CONTAINMENT_RECOMMENDED` + `ESCALATE_L2`
- **最重要的下一步：** 視網域 Administrator 帳密已外洩，立即輪替；同時封鎖 194.61.24.102，以及 DC01 對外開放的 3389 埠。

## 2. 案例欄位

| 欄位 | 值 |
|---|---|
| 報告時間（UTC） | 2026-12-06 |
| Workflow | `deep-analysis` |
| 事件類型 | 外部 RDP 入侵 → 提權 → 橫向移動 |
| 最早／最晚的攻擊活動（UTC） | 2020-09-19 03:21:47 ／ 03:57:41 |
| 受影響主機 | CITADEL-DC01.C137.local（原名 WIN-E0PO207ERMD，可能為 10.42.85.10）、DESKTOP-SDN1RPT.C137.local（原名 WIN-2IH1TBB9I4Q） |
| 受影響帳號 | `C137\Administrator`（SID …-500） |
| 證據範圍 | 2 個 triage ZIP（KAPE 類收集，非 IR_Collect 格式） |

**作業系統**
- DC01：Windows Server 網域控制站，`LIKELY` 為 2012 R2。依據是安裝 AD DS／DNS 服務的事件 [E2]，以及註冊表基礎機碼時間戳 2013-08-22、2014-03-21，與 2012 R2 的建置日期相符 [E11][E12]。ProductName 未讀到。
- DESKTOP：Windows 10 用戶端，`LIKELY`。依據是 Defender 4.18.2009.2、LiveId 與 Autopilot 日誌 [E7]。版本號未讀到。

## 3. 發現

| # | 發現 | 狀態 | 證據 |
|---|---|---|---|
| F1 | **初始入侵：** 194.61.24.102 以 RDP 登入 DC01 的 `C137\Administrator`（4624 Type 10 共 4 次，另有 RCM 1149 與 LSM 21 事件） | `CONFIRMED` | E1、E3、E4 |
| F2 | 初始入侵前是否有暴力破解／密碼噴灑 | `NOT_OBSERVED`（覆蓋不足） | 沒有取得 4625 事件，見第 8 節 |
| F3 | **DC01 提權：** 安裝 3 個服務 `outmgo` 03:25:44、`mszhao` 03:44:29、`pmhrio` 03:56:55，映像路徑皆為 `cmd.exe /c echo <名稱> > \\.\pipe\<名稱>`，屬 getsystem 具名管道模仿手法 | `CONFIRMED`（服務事實）／`LIKELY`（Meterpreter 類框架） | E2 |
| F4 | **橫向移動：** 10.42.85.10 以 `C137\Administrator` RDP 登入 DESKTOP，時間 03:36:23 至 03:52:13 | `CONFIRMED` | E8、E9 |
| F5 | 10.42.85.10 就是 DC01：DESKTOP 的工作階段落在 DC01 攻擊者工作階段之內（03:22:37 至 03:52:46），兩邊幾乎同時結束 | `LIKELY` | E4、E9 |
| F6 | **防禦規避：** DESKTOP 的 Defender 即時防護於 03:39:45 被關閉，事件 5001 | `CONFIRMED`（事件）／`LIKELY`（攻擊者所為） | E7 |
| F7 | **DESKTOP 提權：** 03:43:14 安裝服務 `nehgye`，手法同 F3 | `CONFIRMED` | E6 |
| F8 | **惡意程式：** 兩台主機都已執行可做 getsystem 的植入程式（getsystem 必須先有一個 payload 工作階段） | `LIKELY` | E2、E6 |
| F9 | 惡意程式的名稱、路徑、雜湊、來源、出現時間、是否被搬移 | `NOT AVAILABLE` | Amcache 只有 2 筆無關資料 [E13]；DESKTOP Amcache 解析失敗；Prefetch 未解析 |
| F10 | **持久化：** getsystem 服務是手動啟動的一次性服務，不算持久化。Run 機碼、服務、排程工作因輸出截斷未涵蓋 | `NOT_OBSERVED`（覆蓋不足） | E11、E12 |
| F11 | 被存取或外洩的檔案 | `NOT AVAILABLE` | 沒有 MFT、LNK、ShellBags 結果 |
| F12 | 時間戳竄改（timestomping） | `NOT AVAILABLE` | $MFT 未能有效解析 |
| F13 | AccessData Driver `ad_driver.sys` 分別於 04:39:59（DC01）與 05:10:38（DESKTOP）載入。這是 FTK Imager 的擷取驅動，判斷為應變人員收集證據，與攻擊無關 | `LIKELY`（良性） | E2、E6、E4、E9 |
| F14 | Hayabusa 的「Possible DC Shadow Attack」與 Domain Admins 加入事件 | `CONTRADICTED`（判為非攻擊） | E1 |

F14 的依據：這些事件發生在 09-17 升級網域控制站，以及 09-18 22:26 主機更名期間，屬於升級與建置的正常變更。

**登入過的使用者**
- DC01：`WIN-E0PO207ERMD\Administrator` 與 `C137\Administrator`，以本機主控台為主；另有 2 次來自 194.61.24.102 的遠端登入 [E4]。
- DESKTOP：`defaultuser0`（OOBE 初始設定帳號）、本機 `Admin`、`C137\ricksanchez`、`C137\mortysmith`；另有 `C137\Administrator` 自 10.42.85.10 遠端登入 [E9]。
- 09-18 網域帳號建立期間，DC 重設了以下帳號的密碼：jerrysmith、summersmith、ricksanchez、mortysmith、bethsmith、birdman。ricksanchez 於 05:13 被加入 Domain Admins [E1]。判斷屬環境建置，`LIKELY` 良性。

## 4. 時間軸（UTC）

| 時間 | 主機 | 活動 | 證據 | 狀態 |
|---|---|---|---|---|
| 2020-09-17 17:15:37 | DC01 | Administrator 透過 WMI 新增 RDP 防火牆規則（開放 3389） | E10 | `CONFIRMED`（建置期間） |
| 09-17 17:51 至 17:57 | DC01 | 升級為網域控制站（AD DS、DNS 服務、Domain Admins） | E1、E2 | `CONFIRMED` 良性 |
| 09-18 05:46 至 05:49 | DESKTOP | 作業系統安裝，建立 defaultuser0 與本機 Admin | E5 | `CONFIRMED` 良性 |
| 09-18 21:42:16 | DESKTOP | 加入網域（Domain Admins 加入本機 Administrators） | E5 | `CONFIRMED` 良性 |
| 09-18 22:26:43 | DC01 | 主機由 WIN-E0PO207ERMD 更名為 CITADEL-DC01（4781） | E1 | `CONFIRMED` 良性 |
| **09-19 03:21:47** | DC01 | 194.61.24.102 RDP 驗證成功，帳號 Administrator（1149） | E3 | `CONFIRMED` |
| 03:21:48 / 03:22:09 / 03:22:37 | DC01 | 4624 Type 10 登入；03:22:37 建立工作階段 2 | E1、E4 | `CONFIRMED` |
| **03:25:44** | DC01 | getsystem 服務 `outmgo` | E2 | `CONFIRMED` |
| **03:36:23 至 03:36:25** | DESKTOP | 10.42.85.10 RDP 登入，帳號 `C137\Administrator`，工作階段 3 | E8、E9 | `CONFIRMED` |
| **03:39:45** | DESKTOP | Defender 即時防護被關閉 | E7 | `CONFIRMED` |
| **03:43:14** | DESKTOP | getsystem 服務 `nehgye` | E6 | `CONFIRMED` |
| 03:44:29 | DC01 | getsystem 服務 `mszhao` | E2 | `CONFIRMED` |
| 03:52:13 | DESKTOP | 攻擊者 RDP 工作階段登出／中斷 | E9 | `CONFIRMED` |
| 03:52:46 | DC01 | 攻擊者 RDP 工作階段中斷 | E4 | `CONFIRMED` |
| 03:56:04 | DC01 | 194.61.24.102 再次 RDP 登入 | E1、E3、E4 | `CONFIRMED` |
| 03:56:55 | DC01 | getsystem 服務 `pmhrio` | E2 | `CONFIRMED` |
| 03:57:41 | DC01 | 攻擊者中斷連線（之後沒有再看到外部 RDP） | E4 | `CONFIRMED` |
| 04:36 至 05:10 | 兩台 | 本機登入後載入 FTK `ad_driver.sys`，判斷為應變收集 | E2、E4、E6、E9 | `LIKELY` 良性 |

## 5. 反證與替代解釋

- **外部 RDP 是否是管理員自己連線？** 不太可能。登入後 4 分鐘就出現隨機 6 字母名稱的具名管道服務。這是攻擊框架提權的特徵，一般管理工具不會這樣做。
- **getsystem 服務是否誤判？** 映像路徑是直接觀察到的事實，而且兩台主機用同一種手法，時間也和攻擊者的工作階段吻合，所以判為成立。
- **DC Shadow 與加入群組的警示：** 判為 `CONTRADICTED`。這些事件只出現在升級網域控制站與主機更名時，執行者是機器帳號或 ANONYMOUS LOGON，屬於升級期間的正常現象。
- **ad_driver.sys：** 載入前分別有 Administrator 與 ricksanchez 的本機主控台登入，且發生在攻擊者離開之後，符合應變人員使用 FTK Imager 收集證據。

## 6. MITRE ATT&CK 對照

| 戰術 | 技術 | 發現 | 狀態 |
|---|---|---|---|
| Initial Access | `T1133` External Remote Services／`T1078.002` Domain Accounts | F1 | `CONFIRMED` |
| Privilege Escalation | `T1134.001` Token Impersonation（具名管道 getsystem）、`T1543.003` Windows Service | F3、F7 | `LIKELY` |
| Defense Evasion | `T1562.001` Disable or Modify Tools | F6 | `LIKELY` |
| Lateral Movement | `T1021.001` Remote Desktop Protocol | F4 | `CONFIRMED` |

## 7. 入侵指標（IoC）

| 類型 | 值 | 情境 | 首見（UTC） | 證據 | 狀態 |
|---|---|---|---|---|---|
| IPv4 | 194.61.24[.]102 | 外部 RDP 來源 | 09-19 03:21:47 | E1、E3、E4 | `CONFIRMED` |
| IPv4（內部） | 10.42.85[.]10 | 橫向移動 RDP 來源 | 03:36:23 | E8、E9 | `CONFIRMED` |
| 服務名稱／具名管道 | outmgo、mszhao、pmhrio（DC01）、nehgye（DESKTOP） | getsystem | 03:25:44 起 | E2、E6 | `CONFIRMED` |

惡意程式的雜湊與檔名：`NOT AVAILABLE`。

## 8. 覆蓋範圍與限制

- **完整性：** SHA256SUMS 驗證兩個 ZIP 皆為 MATCH [E14]。工作流程定義的 `<zip>.sha256` 旁置檔不存在。分析前後 ZIP 雜湊不變。
- **IR_Collect 引擎：** v0.26.0，雜湊釘選相符。但兩個 ZIP 的格式都是 `unrecognized`：DC01 沒有產生任何引擎事實；DESKTOP 雖回報 983 筆事實，計數欄位為 UNAVAILABLE，也沒有 Guided Hunt 結果。跨主機關聯（`correlate_hosts`）只接受資料夾，不接受 ZIP，因此未執行，本報告的跨主機關聯是我依兩邊的時間軸人工比對而來。這些都是覆蓋缺口，不代表活動不存在。
- **已分析的成員：** DC01 共 10 個，DESKTOP 共 8 個，皆在每個 ZIP 12 個的上限內。
- **工具限制，這是最大的缺口：** 工具一次只回傳前 N 筆，沒有篩選或位移參數，而這個 client 的單次輸出上限約 50k 字元。後果如下：
  - EvtxECmd 解析 DC01 RCM 日誌兩次都超過輸出上限、無法讀取，最後改用 Hayabusa。
  - RECmd 解析 SYSTEM（17,458 筆）與 SOFTWARE（1,320 筆），只回傳前 50 到 60 筆，看不到服務清單與 Run 機碼。
  - $MFT 只會回傳最前面的系統中繼檔，因此沒有解析。
  - DESKTOP 有 197 個 Prefetch 檔，但成員清單被截斷，拿不到確切檔名，因此沒有解析。
- **失敗的工具：**
  - DESKTOP Amcache：hive 處於 dirty 狀態，而 amcache 類型不支援帶入 .LOG 交易記錄檔。
  - DESKTOP PowerShell Operational：Hayabusa 寫暫存檔時出現 Permission denied。
- **沒有取得的資料：** 4625 失敗登入（Hayabusa 對 Security 只跑了 medium 等級，同一成員不能再分析一次）、使用者 hive、LNK／JumpList、瀏覽器紀錄。
- **可能改變結論的資料：** DESKTOP 的 Prefetch 與 Amcache、兩台的 $MFT（可判斷惡意程式名稱與路徑、時間戳竄改、外洩檔案）、Run 機碼與服務註冊表、DC01 的 4625 事件（可確認是否暴力破解）、網路或記憶體證據。

## 9. 升級決策

- **決策：** 升級到 L2。
- **符合的條件：** 網域控制站遭入侵、使用網域管理員帳號、橫跨兩台主機、有提權行為、有關閉防禦的行為。
- **交接重點：** 先找出 03:21 至 03:43 之間落地的植入程式，以及它是否有持久化（服務、Run 機碼、排程工作）。

## 10. 建議行動（僅為建議，由分析師決定是否執行）

- **圍堵：**
  - 輪替 `C137\Administrator` 及所有網域管理員帳號的密碼，並考慮重設 krbtgt 兩次。
  - 封鎖 194.61.24.102。
  - 移除 DC01 的對外 RDP 暴露。
  - 隔離兩台主機的網路。
- **後續調查：** 在新的調查中使用可篩選的方式（或經過整理的 IR_Collect 資料夾格式）處理以下資料：Prefetch、Amcache（帶 .LOG）、$MFT 與 UsnJrnl、SOFTWARE 和 NTUSER 的 Run 機碼、Security 的 4625／4688。
- **偵測：**
  - 對 7045 事件中映像路徑含 `\\.\pipe\` 的服務建立告警。
  - 對來自外部 IP 的 4624 Type 10 登入建立告警。
  - 對 Defender 5001 事件建立告警。

## 11. 證據鏈

**證據代號對照**

| 代號 | 內容 | evidence_id |
|---|---|---|
| E1 | DC01 Security（Hayabusa） | `ev_1c46d0e5324e494cb55a5395633cd444` |
| E2 | DC01 System（Hayabusa） | `ev_0a9a3dda0c8d4bc8952213c9febcab2d` |
| E3 | DC01 RCM（Hayabusa） | `ev_0fdd8c821b27443f80cffc884d9cc029` |
| E4 | DC01 LSM（Hayabusa） | `ev_64a47c4a09f94759ba86a7ca8a69b399` |
| E5 | DESKTOP Security（Hayabusa） | `ev_17d03ca9fee9410987a76952d19ee947` |
| E6 | DESKTOP System（Hayabusa） | `ev_f3bdfd7c8551440bac0b2729b6848c19` |
| E7 | DESKTOP Defender Operational（Hayabusa） | `ev_61a6b0b30f694a7bbb06f17d1555ab1d` |
| E8 | DESKTOP RCM（Hayabusa） | `ev_b8f69a5ac95e4a54995fcd62c89db9e0` |
| E9 | DESKTOP LSM（Hayabusa） | `ev_a1c21989b7f54df0bdc0fc69efedcfdf` |
| E10 | DC01 Firewall（Hayabusa） | `ev_d5f81a209cb849b29a7466f124ead130` |
| E11 | DC01 SYSTEM hive（RECmd） | `ev_20d139a6bafb4a7bbf23ad542d35a517` |
| E12 | DC01 SOFTWARE hive（RECmd） | `ev_224e824e90314f0db6c2e8b0a82461eb` |
| E13 | DC01 Amcache | `ev_e99e7f0d69194ed3a3d789d2a879f31e` |
| E14 | SHA256SUMS 驗證 | `ev_6e6a6531a535469d882e910062584af5` |
| — | 引擎分析 DC01／DESKTOP | `ev_e4ebeafc83ea40f4853d5ff7466e1598`／`ev_060e09d9672244ec9d953f1bf84a319e` |

**Ledger 錨點**

| 伺服器 | Ledger `session_id` | 最後 `seq` | `prev_record_hash` |
|---|---|---|---|
| ir-collect | `ledger_7dbb9bb374624364af5c6379547f2b5d` | 3 | `c4eff3bab68de8c73785fd7e4c40dab7cab35d1dd99892d6ad59960730f3d009` |
| artifact-forensic | `ledger_127a5fa076624e359d6aa388c6f912eb` | 29 | `00dd0c8a30528153b65218026ec55dcacd84dd2f3823fed90431249f3e60f7c2` |

**輸入檔 SHA-256**
- DC01.zip：`94e1ca3afe4dfea3829a5fbd48f8fc922ad1a55554dd31155539c76e45c021d0`
- DESKTOP.zip：`ecb17e0ffac8a4ba8950fa8f373901e6750a8fd55c7875a3e7f12c770aa31215`

---

需要我依本次 MCP 證據另外產生一份 HTML 報告（`reports/<名稱>.html`）嗎？若不需要，本次調查到此結束。

注意：上面列為「NOT AVAILABLE」的項目不是不存在，而是目前工具的輸出限制沒能涵蓋。要補齊，需要在本次調查以外修正工具（例如加入篩選或分頁參數），然後開新的調查。調查模式下不能修改工具，結束調查請在訊息中加上 `#end-investigation`。
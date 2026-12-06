# 鑑識報告：C137.local 網域入侵（DC01 + DESKTOP），深度分析與跨主機關聯

## 1. 結論

**兩台主機都已遭入侵（CONFIRMED）。** 攻擊者從外部 IP `194.61.24[.]102` 用網域 **Administrator** 帳號 RDP 登入網域控制站，在 DC 上提權到 SYSTEM。之後從 DC（10.42.85.10）再 RDP 進員工電腦，先停用 Defender，再提權到 SYSTEM。

**這份報告有幾個重要缺口：**
- **惡意程式的檔名、位置、來源、是否被搬移，都還沒找到。**
- **是否有檔案被外洩、時間戳是否遭竄改，都無法判斷。**
- 原因是 `$MFT`、Prefetch、使用者 hive（NTUSER.DAT）都還沒解析，而 Read 工具在這個工作階段不可用，有幾份較大的解析結果無法讀取。
- 原需求的完整項目，目前約完成六成。

**風險：Critical。需要升級到 L2：是。** 網域控制站失陷，整個網域的憑證都要視為外洩。

## 2. 案件資訊

| 項目 | DC01 | DESKTOP |
|---|---|---|
| 主機名稱 | WIN-E0PO207ERMD，2020-09-18 22:26:43 改名為 **CITADEL-DC01**（Security 4781） | WIN-2IH1TBB9I4Q，之後改為 **DESKTOP-SDN1RPT** |
| 網域 | C137.local | C137.local（已加入網域） |
| 作業系統 | Windows Server 網域控制站（UNCONFIRMED，見下方說明） | Windows 用戶端（UNCONFIRMED，見下方說明） |
| ZIP SHA-256 | `94e1ca3a…c021d0` | `ecb17e0f…a31215` |

- **雜湊驗證：** 兩個 ZIP 都和 `SHA256SUMS` 比對 MATCH。分析前後重新雜湊，結果一致，原始檔沒有被修改。
- **作業系統判斷依據：**
  - DC01：System 記錄有 AD DS、KDC、DNS、DFSR 等服務安裝（7045）。但 SOFTWARE 的版本鍵值沒有讀到，所以確切版本未確認。
  - DESKTOP：Defender 產品版本是 4.18.2009.2。確切版本同樣沒有讀到。
- **使用工具：** 9SEC_EvidW 0.26.0（雜湊固定值相符）；artifact-forensic 1.5.0（Hayabusa 3.10.0、EZ Tools 2026.11）。

## 3. 各項發現

| # | 問題 | 發現 | 評估狀態 | 證據 |
|---|---|---|---|---|
| 1 | 是否遭入侵 | 兩台都出現 Meterpreter / Cobalt Strike getsystem 型服務安裝 | **CONFIRMED** | DC01 System 7045，RecordID 60151 / 60162 / 60173；DESKTOP System 7045，RecordID 959 |
| 2 | 初始入侵方式 | 外部 IP `194.61.24[.]102` 以 C137\Administrator RDP 登入 DC（Type 10） | **CONFIRMED** | DC01 Security 4624，RecordID 7495 / 7507 / 7532 / 8014；DC01 LSM EventID 21，RecordID 108 / 115 |
| 2a | 密碼是怎麼取得的（暴力破解？） | 拿到的 low 等級 Security 線索共 145 筆，只能回傳前 22 筆，裡面沒有看到大量 4625 | **UNCONFIRMED** | Security.evtx（low，截斷） |
| 3 | 使用的帳號 | DC 上是 C137\Administrator（RID 500）；DESKTOP 上也是 C137\Administrator | **CONFIRMED** | 同上；DESKTOP LSM RecordID 96 |
| 4 | 提權 | DC 上的服務 outmgo（03:25:44）、mszhao（03:44:29）、pmhrio（03:56:55），DESKTOP 上的 nehgye（03:43:14），內容都是 `cmd.exe /c echo X > \\.\pipe\X`，屬於具名管道冒充 getsystem 手法 | **CONFIRMED**（手法）/ **LIKELY**（工具是 Meterpreter） | System 7045 |
| 5 | 惡意程式名稱、位置、來源、出現時間、是否被搬移、類型 | 只看到「Meterpreter 類 payload 在執行」的間接證據，沒有找到實際的 PE 檔案 | 檔名與位置：**UNCONFIRMED**；類型（Meterpreter 類反向 shell）：**LIKELY** | ZIP 內沒有可執行檔成員（executable = NOT_OBSERVED）；Amcache 見第 8 節 |
| 6 | 防禦規避 | DESKTOP 的 Defender 即時保護在 03:39:45 被停用，是攻擊者 RDP 登入 3 分鐘後 | **CONFIRMED**（事件）/ **LIKELY**（是攻擊者做的） | Defender Operational 5001，RecordID 36 |
| 7 | 橫向移動 | DESKTOP 於 03:36:25 收到 C137\Administrator 從 **10.42.85.10** 進來的 RDP，03:52:13 中斷；這段時間和攻擊者在 DC 上的工作階段（03:22–03:52:46）重疊 | **CONFIRMED**（RDP 事件）/ **LIKELY**（10.42.85.10 就是 DC01） | DESKTOP LSM RecordID 96 / 100；DC01 LSM RecordID 108 / 110 / 112 |
| 8 | 持久化 | 沒有找到。三個 getsystem 服務都是隨需啟動（demand start），屬於一次性提權，不是持久化。SOFTWARE 的 ASEP 共 1320 筆，只看了前 40 筆，還沒讀到 Run 鍵 | **UNCONFIRMED** | SOFTWARE ASEP（截斷） |
| 9 | 被存取或外洩的檔案 | 沒有解析 MFT、LNK、ShellBags，也沒有網路證據 | **UNCONFIRMED**（無法判斷） | — |
| 10 | 時間戳是否遭竄改 | 沒有解析 `$MFT`（無法比對 $SI 和 $FN 時間） | **UNCONFIRMED**（無法判斷） | — |
| 11 | 登入過的使用者 | DC：Administrator（本機與網域）。DESKTOP：defaultuser0、Admin（本機）、C137\ricksanchez、C137\mortysmith、C137\Administrator | **CONFIRMED** | 兩台的 LSM 21 / 23 / 24 |
| 12 | `ad_driver.sys`（AccessData Driver） | DC 04:39:59、DESKTOP 05:10:38 從 Temp 目錄安裝的核心驅動。AccessData 是 FTK Imager 的驅動，時間點跟在 LOCAL 主控台登入之後，研判是應變人員採證留下的 | **LIKELY 良性**（應變人員活動） | System 7045，RecordID 60187 / 994 |

**反證與良性解釋：**
- 2020-09-17～18 的大量活動都屬於建置期間的正常操作：建立網域帳號 jerrysmith、summersmith、ricksanchez、mortysmith、bethsmith、birdman；把 ricksanchez 加入 Domain Admins；DC 改名。
- 「Possible DC Shadow」規則命中的 4742 事件，是 DC 升級和改名時 SPN 變更造成的，屬於 **CONTRADICTED**（誤報）。
- 首次出現外部 IP 是 2020-09-19 03:21 UTC。

## 4. 時間軸（UTC）

| 時間 | 主機 | 事件 |
|---|---|---|
| 2020-09-17 16:43 – 18:03 | DC01 | 系統建置、升級為 DC，建立 C137.local |
| 2020-09-18 00:52 – 05:14 | DC01 | Administrator 建立網域使用者；ricksanchez 加入 Domain Admins |
| 2020-09-18 05:44 – 05:49 | DESKTOP | 系統安裝（defaultuser0、Admin） |
| 2020-09-18 21:42 | DESKTOP | 加入網域（Domain Admins 加入本機 Administrators 群組） |
| 2020-09-18 22:26 | DC01 | 改名為 CITADEL-DC01 |
| **2020-09-19 03:21:48** | DC01 | **194.61.24[.]102 以 Administrator RDP 登入（第一筆）** |
| 03:22:09 / 03:22:37 | DC01 | 再次登入，建立工作階段 2 |
| **03:25:44** | DC01 | **getsystem 服務 outmgo** |
| **03:36:25** | DESKTOP | **C137\Administrator 從 10.42.85.10 RDP 進入** |
| **03:39:45** | DESKTOP | **Defender 即時保護被停用** |
| **03:43:14** | DESKTOP | **getsystem 服務 nehgye** |
| 03:44:29 | DC01 | getsystem 服務 mszhao |
| 03:52:13 / 03:52:46 | 兩台 | DESKTOP 與 DC 的攻擊者工作階段中斷 |
| 03:56:04 | DC01 | 194.61.24[.]102 再次 RDP 登入 |
| 03:56:55 | DC01 | getsystem 服務 pmhrio |
| 03:57:41 | DC01 | 攻擊者工作階段中斷（最後一筆攻擊者活動） |
| 04:36 / 04:39 | DC01 | 主控台本機登入，安裝 ad_driver.sys（研判為採證） |
| 05:08 / 05:10 | DESKTOP | ricksanchez 本機登入，安裝 ad_driver.sys（研判為採證） |

## 5. ATT&CK 對應與 IoC

- **ATT&CK 對應：**
  - T1133 / T1021.001：外部 RDP 進入
  - T1078.002：使用有效網域帳號
  - T1134 / T1543.003：具名管道 getsystem
  - T1562.001：停用 Defender
  - T1021.001：內部 RDP 橫向移動
- **IoC（已去武裝化）：**
  - IP：`194.61.24[.]102`
  - 服務名稱：`outmgo`、`mszhao`、`pmhrio`、`nehgye`
  - 具名管道：`\\.\pipe\{上述服務名稱}`

## 6. 覆蓋範圍與限制

- **引擎沒有產出可用事實：** 兩個 ZIP 都是 KAPE 類版面，引擎判定為 `unrecognized`。DC01 得到 0 筆事實；DESKTOP 雖有 983 筆，但沒有分類計數，也沒有 Guided Hunt 線索。所以 `correlate_hosts`（需要資料夾和引擎事實）**不適用**，本報告的跨主機關聯是我人工比對事件記錄做的。
- **已分析：**
  - DC01：Security（medium 與 low）、System、LSM、Amcache（只有 2 筆 VMware 項目）、SOFTWARE ASEP（截斷）。
  - DESKTOP：Security、System、Defender、LSM。
  - 有兩次是同一成員重跑：SOFTWARE 和 Security 第一次的輸出過大無法回傳，所以縮小上限再跑一次。
- **解析失敗：** DESKTOP 的 Amcache 是 dirty hive。工具只允許 registry 類型附交易記錄，所以無法解析。
- **尚未分析（也是第 3 節缺口的原因）：**
  - 兩台的 `$MFT`、`$J`
  - DESKTOP 的 Prefetch
  - SYSTEM、SAM、NTUSER.DAT、UsrClass.dat
  - PowerShell、RdpCoreTS、Firewall、WinRM、WMI 記錄
- **工具限制：** Read 工具在這個工作階段停用，超過回傳上限的結果無法讀取。盤點工具不能分頁，所以 DESKTOP 的 Prefetch 檔名清單取不到。

## 7. 建議行動

1. **重設全網域憑證**：重設 Administrator 密碼，**krbtgt 連續重設兩次**，並重設所有 Domain Admins 成員的密碼。
2. 封鎖 `194.61.24.102`，並關閉 DC 對外開放的 RDP（3389）。
3. **補做分析**（建議另開一次調查）：先把 ZIP 解壓到證據根目錄下的資料夾，再用資料夾路線分析，就能避開回傳上限和盤點分頁的問題。依序補做：
   - 解析 `$MFT`：找 payload 檔案、比對 $SI/$FN 時間戳、找外洩的壓縮檔
   - 解析 DESKTOP Prefetch
   - 解析 SYSTEM / SOFTWARE 的 Services 與 Run 鍵（找持久化）
   - 解析 Administrator 的 NTUSER.DAT（RecentDocs、ShellBags，找被存取的檔案）
4. 若有網路側資料（PCAP、防火牆記錄），比對 194.61.24.102 的 C2 連線和外傳流量。

## 8. 監管鏈錨點

- ir-collect：`ledger_6342dfc048f64975925aebf15a59e70c`，seq 1–3（例如 seq 3 的 prev_record_hash 為 `03077b69…bf96`）
- artifact-forensic：`ledger_c3a3672e4ff84a9ca6074d536ed28830`，seq 1–22（最後一筆 seq 22 的 prev_record_hash 為 `6a523f34…d793`）

---

需要我依照目前這次對話裡的 MCP 證據，另外產生一份 HTML 報告（`reports/<name>.html`）嗎？請明確回覆同意或不需要。
# 鑑識 USB 採集套件 —— 使用手冊

[English](MANUAL.md) | 繁體中文

> 本文件是[英文版](MANUAL.md)的繁體中文翻譯。兩者不一致時以英文版為準；
> 修改時請同時更新兩個版本（`tests/test_translations.py` 會檢查兩者是否一致）。

**版本**:1.0（2026-07-20）
**適用情境（Model A）**:帶一顆鑑識 USB 到**受駭端點只做「純採集」**,把證據封裝成 ZIP 存回 USB;**所有分析都回到鑑識實驗室**由 `ir-collect` MCP + AI 完成。受害機上**不跑** Python／MCP／AI,足跡最小化。

---

## 1. 為什麼是這個模式

| 原則 | 這套件怎麼落實 |
|---|---|
| 最小足跡 | 受害端只跑**一支**採集器 `9SEC_EvidW.exe`,不跑 AI／MCP |
| 不污染嫌疑碟 | 輸出 ZIP **寫回 USB**,不寫端點的 C: |
| 可呈堂 / 保管鏈 | ZIP 帶 `.sha256` sidecar + `evidence_digest`(逐檔雜湊)+ 工具版本;`collection_log.txt` 記錄操作者／時間／主機 |
| 分析與採集分離 | 採集端 = 這顆 USB;分析端 = 實驗室的 `ir-collect` 工具鏈 |

---

## 2. USB 內容

```text
usb-collect\
  9SEC_EvidW.exe        採集器（單一 exe，.NET Framework 4.5+，免安裝）
  config.ini            鑑識用設定（ForensicStrict + Fastest 打包 + 時間預算）
  COLLECT.bat           一鍵採集器（要求提權、輸出寫 USB、記保管鏈）
  CHECKSUMS.txt         9SEC_EvidW.exe 的 SHA-256（部署前先驗）
  MANUAL.md             本手冊
  FIELD_SOP.md          現場一頁速查卡
  README.md             快速說明
  *.zh-TW.md            上述三份文件的繁體中文翻譯
  （採集後產生）
  <HOST>-<UTC>.zip      證據封裝
  <HOST>-<UTC>.zip.sha256  雜湊 sidecar（IR_Collect 自動產）
  collection_log.txt    保管鏈記錄（每次採集追加一行）
```

---

## 3. 事前準備（在你自己的機器上做一次）

1. 把整個 `usb-collect\` 資料夾複製到 USB 根目錄。
2. **驗證採集器完整性**:對 USB 上的 `9SEC_EvidW.exe` 算 SHA-256,和 `CHECKSUMS.txt` 對照。
   ```powershell
   Get-FileHash .\9SEC_EvidW.exe -Algorithm SHA256
   ```
   對得上才帶出門。期望值:`c2b3f714e047128e55d687876bccaaa61cd7084c0e9a6a6291fa58a027e6cbd7`。
3. 確認 USB **可寫**且**空間充足**(採集 ZIP 常為數百 MB;含大型 $MFT 可能更大)。
4. 確認 USB 乾淨、專用於本次任務(避免混入無關資料)。

---

## 4. 現場採集步驟（受駭端點）

> 一頁速查見 `FIELD_SOP.zh-TW.md`。

1. **確認授權**:只在書面/口頭授權範圍內採集。
2. 插入 USB。**以系統管理員身分**執行 `COLLECT.bat`(右鍵 →「以系統管理員身分執行」)。
   - 沒提權 → `$MFT`／登錄 hive／SRUM 抓不到,只會是**部分採集**;COLLECT.bat 會擋下並提示。
3. 螢幕會顯示:主機名、操作者、UTC 時間、輸出檔名、**採集器 SHA-256**(記下來)。
4. **確認風險**(IR_Collect 0.25.0 起):ForensicStrict 會提示「live-response 會擾動系統、非零足跡」,然後要求確認兩次。先輸入 `YES` 按 Enter,再輸入 `FORENSIC-STRICT`(大寫)按 Enter。輸入其他內容會取消採集(exit code `3`),不會產生 ZIP。
5. 採集進行中(數分鐘)——**不要拔 USB**。
6. 完成後產生 `<HOST>-<UTC>.zip` + `.zip.sha256`,並在 `collection_log.txt` 追加一行。exit code `4` 代表採集完成但有涵蓋缺口:ZIP 可用,缺少的項目列在 ZIP 內的 `collection_coverage.json`。
7. **離開前先驗雜湊**:
   ```powershell
   Get-FileHash .\<HOST>-<UTC>.zip -Algorithm SHA256
   ```
   與 `<HOST>-<UTC>.zip.sha256` 內容一致 → 採集可信。安全退出 USB。

---

## 5. 保管鏈與完整性

- **工具完整性**:採集前後都可對 `9SEC_EvidW.exe` 驗 SHA-256(對 `CHECKSUMS.txt`)。
- **證據完整性**:`<zip>.sha256` 是整包雜湊;ZIP 內的 `summary`/coverage 帶 `evidence_digest`(逐檔雜湊 rollup)與 `tool_version`。
- **記錄**:`collection_log.txt` 每次追加 `UTC | host | operator | evidence | exit`。建議操作者另在案件筆記記下現場時間、授權依據、USB 序號。
- **多台主機**:每台各跑一次 COLLECT.bat;檔名以主機名區分,回實驗室可做跨主機關聯。

---

## 6. 回實驗室分析（不碰受害機）

> 分析主機的安裝、設定與驗證步驟見 [`DEPLOYMENT_CHECKLIST.zh-TW.md`](../DEPLOYMENT_CHECKLIST.zh-TW.md)。

1. 把 ZIP 與 `.zip.sha256` 從 USB **複製**到 allowlisted 實驗室 evidence folder，先以 `artifact-forensic/verify_sha256_manifest` 驗證；一致才採信。此工具只證明 bytes 與 sidecar 相符，sidecar 來源本身仍須由保管鏈支持。
2. 讓 `ir-collect` MCP server 的 evidence roots 涵蓋放 ZIP 的資料夾:在 `.agents/mcp_config.json`(或你的 client 設定)把 `IRCOLLECT_EVIDENCE_ROOTS` 指到該資料夾。
3. 用 AI（Claude／Codex／Cursor／AGY 皆可）呼叫 `ir-collect` 工具:
   - **一步到位(推薦)**:`analyze_triage_zip("<path>\<HOST>-<UTC>.zip")` —— 自動安全解壓 + 分析,回傳 facts + Guided Hunt ATT&CK 線索。
   - 或先自行解壓成資料夾,再 `analyze_artifact_folder("<folder>")`。
   - 多台主機:各自分析後,`correlate_hosts([...])` 找跨主機共享實體(Hash／User…);`expand_investigation_graph("Hash","<sha1>",2,[...])` 展開調查圖。
   - 既有 IR_Collect JSON 報告:`ingest_analysis_report("<report>.json")` 直接納入。
4. AGY 使用者也可直接對解壓後的資料夾執行 `/deep-analysis <folder>`，走完整狀態機(分析→@shar 因果→嚴格覆核→報告)。

> Guided Hunt 命中是**由 facts 推導、可解釋的線索,不是判決**;判定由分析師（實驗室端）完成。

---

## 7. 鑑識注意事項與限制

- **仍是 live response**:從 USB 執行採集器,端點上仍會留下最小痕跡(例如採集器自身的 Prefetch/行程)。這是無法完全避免的取捨,應如實記錄。
- **提權=完整覆蓋**:非提權採集會缺 `$MFT`／hive／SRUM,`load_warnings` 會標明;不要把「缺證據」解讀為「沒發生」。
- **時間基準**:證據時間混用本機/UTC;分析端由 `ir-collect`／IR_Collect 統一比較,現場只需記錄 UTC 採集時間。
- **不要在受害機上分析**:分析一律回實驗室,避免污染與資料外流。
- **不上傳**:ForensicStrict 已封鎖 outbound;ZIP 用實體 USB 帶回,不經網路。

---

## 8. 疑難排解

| 狀況 | 處理 |
|---|---|
| COLLECT.bat 說要 Administrator | 右鍵「以系統管理員身分執行」 |
| 沒產生 `<HOST>-<UTC>.zip` | 看視窗 exit code。`3` = ForensicStrict 確認沒有照打(先 `YES`,再 `FORENSIC-STRICT`),重跑即可;其他多半是權限或 USB 空間不足,釋放空間後重跑 |
| `collection_log.txt` 顯示 `exit=4` | 採集完成但有涵蓋缺口;保留 ZIP,並記下 `collection_coverage.json` 列出的缺口 |
| ZIP 雜湊對不上 `.sha256` | 視為完整性存疑,重新採集;不要用存疑證據下結論 |
| 分析時工具回「outside evidence roots」 | 把 `IRCOLLECT_EVIDENCE_ROOTS` 指到 ZIP 所在資料夾 |
| 分析時回「no summary JSON」 | 確認 `IRCOLLECT_EXE` 指向有效的 9SEC_EvidW.exe(實驗室端也要有一份) |
| certutil 雜湊顯示異常 | 改用 PowerShell `Get-FileHash`;不影響採集結果 |

---

## 9. 一頁流程

```text
[事前] 複製套件到 USB -> 驗 9SEC_EvidW.exe SHA-256
   |
[現場] 提權跑 COLLECT.bat -> <HOST>-<UTC>.zip (+.sha256) 落在 USB -> 記 hash/log -> 安全退出
   |
[實驗室] 複製 ZIP 出來 -> 驗 SHA-256 -> ir-collect: analyze_triage_zip / correlate / graph
   |
[判定] @shar 因果 + 嚴格覆核 + 報告 (線索非判決)
```

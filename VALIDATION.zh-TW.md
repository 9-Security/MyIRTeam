# 驗證

[English](VALIDATION.md) | 繁體中文

> 本文件是[英文版](VALIDATION.md)的繁體中文翻譯。兩者不一致時以英文版為準；
> 修改時請同時更新兩個版本（`tests/test_translations.py` 會檢查兩者是否一致）。

本文件說明 MyIRTeam 如何以公開的 DFIR 資料驗證、數字代表什麼，以及這些數字不能說明什麼。所有結果都能重現：
測試工具、答案、評分程式、逐檔結果與執行紀錄都在 [`validation/`](validation/README.md)。原始證據從不放進本儲存庫。

## 摘要

| 檢查 | 資料 | 結果 | 測量的對象 |
|---|---|---|---|
| A 階段，有標記 | EVTX-to-MITRE-Attack，291 個攻擊 EVTX 檔 | 290 個檔案中有 146 個（50%）在標記的事件 ID 上產生 medium 以上警示；289 個中有 282 個（98%）解析出所有標記的事件 ID | 工具層：透過 MyIRTeam 執行的 EvtxECmd 與 Hayabusa |
| A 階段，正常日誌 | evtx-baseline v0.8.5，682 個 EVTX 檔，1,026,289 筆事件 | 每 1,000 筆事件有 5.15 個 medium 以上、0.049 個 high 以上警示 | 乾淨 Windows 日誌上的誤報量 |
| B 階段，端對端 | Stolen Szechuan Sauce，2 台主機，19 項評分事實 | 3 次執行平均 19 項中 7.3 項，最差 6 項；沒有任何結論與答案矛盾 | 新的 Claude 工作階段執行 `deep-analysis` 工作流程 |
| C 階段，Linux UAC | CAM-LDS，5 個情境、16 台主機，重新打包成 UAC 收集資料 | 引擎 Linux 規則針對的 15 個攻擊步驟全部產生線索，但這不是偵測率，因為這些規則大多是根據這份資料寫的；有 3 條答案以外的線索，都是管理者停用 Suricata；另有 8 個步驟屬於覆蓋缺口 | 工具層：透過 ir-collect 執行的 IR_Collect 引擎 Linux Guided Hunt |

請把這些數字當成流程與檢出能力的檢查，而不是準確率：
- 攻擊資料集同時也是 Hayabusa 的測試資料（見下方「限制」）；
- B 階段只有一個公開案例；
- C 階段評分的 Linux 規則，是在看得到這份資料的情況下調整的，其中許多條也是根據它寫的。

## A 階段：工具層

A 階段不使用模型。[`validation/run_tool_level.py`](validation/run_tool_level.py) 對兩個資料集的每個 EVTX 檔，
呼叫代理程式透過 MCP 使用的同一組伺服器函式，再由
[`validation/score_tool_level.py`](validation/score_tool_level.py) 評分。

### 有標記的攻擊日誌

Michel de Crevoisier 的 [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack)
（CC0-1.0，commit `474856008f037ccd42753f02a631b42690195829`）依 ATT&CK 戰術與技術分類每個樣本，
並在檔名寫出其中的事件 ID，這就是答案來源
（[`validation/answer_keys/evtx-to-mitre-attack.json`](validation/answer_keys/evtx-to-mitre-attack.json)）。

於 commit `f0df7276fd034dd5ae0e99552629fa9c8a495a7c`（乾淨的工作樹）以 Hayabusa 3.10.0 與 EvtxECmd 2026.11.0 執行；
方括號內為 Wilson 95% 信賴區間：

| 指標 | 結果 |
|---|---|
| 成功解析 | 291 / 291（100%）[99%, 100%] |
| 解析結果包含所有標記的事件 ID | 282 / 289（98%）[95%, 99%] |
| 在標記的事件 ID 上產生 medium 以上警示 | 146 / 290（50%）[45%, 56%] |
| 檔案有任何 medium 以上警示 | 160 / 291（55%）[49%, 61%] |
| 檔案有任何 high 以上警示 | 113 / 291（39%）[33%, 45%] |
| 檔案有任何 low 以上警示 | 189 / 291（65%）[59%, 70%] |

資料集共有 293 個檔案：2 個 `Antivirus/` 樣本另外統計，1 個攻擊檔案的檔名沒有列出事件 ID（所以是 290），1 個檔案的 EvtxECmd 輸出被截斷（所以是 289）。

「在標記的事件 ID 上」這一列最接近檢出率：警示落在標記所列的事件上，但不比對技術本身（透過 MyIRTeam
輸出的 Hayabusa 結果不帶 ATT&CK 標籤）。各戰術的細分、沒有 medium 以上警示的 131 個檔案，以及指標定義都在
[`validation/results/evtx-to-mitre-attack/summary.json`](validation/results/evtx-to-mitre-attack/summary.json)。

這項檢查找到一個產品錯誤。不加 `-A` 時，Hayabusa 只載入每個檔案第一筆紀錄所屬 channel 的規則，
也會略過兩條沒有 `Channel` 的規則，因此 13 個混合多個 channel 或符合那兩條規則的檔案漏掉了
medium 以上的偵測。我們回報後，Hayabusa 已在
[`dfir-timeline` 文件](https://github.com/Yamato-Security/hayabusa/blob/main/website/docs/commands/dfir-timeline.md)中加入混合 channel 檔案的警告（[#1989](https://github.com/Yamato-Security/hayabusa/issues/1989)）。
MyIRTeam 現在會傳入 `-A` 載入全部規則。修正前：
- 147 個檔案有 medium 以上警示；
- 134 個在標記的事件 ID 上有警示。

修正前的執行結果保留在
[`before-hayabusa-all-rules/`](validation/results/evtx-to-mitre-attack/before-hayabusa-all-rules/README.md)。

### 正常日誌基準

Nextron Systems 的 [evtx-baseline](https://github.com/NextronSystems/evtx-baseline)（Apache-2.0，
release v0.8.5，`win10-client` 與 `win2022-evtx`）收錄乾淨 Windows 系統的日誌。這次執行使用與上面相同的
commit 和工具，並把 `--max-file-bytes` 從預設的 256 MiB 提高到 1 GiB，因此納入了 win10-client 的 Sysmon 日誌（762 MiB）；
它占 73% 的事件與 92% 的 medium 以上警示。用預設值執行會跳過這個檔案，得到不同的數字。

| 來源 | 檔案數 | 事件數 | Medium 以上警示 | High 以上警示 |
|---|---|---|---|---|
| win10-client | 352 | 784,156 | 5,016 | 43 |
| win2022-evtx | 330 | 242,133 | 271 | 7 |
| 合計 | 682 | 1,026,289 | 5,287 | 50 |

`-A` 修正沒有改變這些總數與比率。依規則名稱的警示統計只涵蓋測試工具保留下來的列：5,287 個中的 1,431 個，因為 win10-client 的 Sysmon 日誌達到 1,000 列上限。
在這 1,431 個警示中，排在前面的是少數幾條會在正常管理操作時觸發的規則，第一名是「Raw Access Read」（853 個）。每個警示都只是給分析人員的線索，不是判決。細節在
[`validation/results/evtx-baseline/summary.json`](validation/results/evtx-baseline/summary.json)。

## B 階段：端對端

DFIR Madness 的 [The Stolen Szechuan Sauce](https://dfirmadness.com/the-stolen-szechuan-sauce/)
（免費供教學與學習使用，須註明出處；沒有正式授權條款）是一起橫跨兩台主機的入侵：一台網域控制站、一台員工電腦。先從磁碟映像擷取出鑑識資料包，
再由三個新的 Claude 工作階段各自執行 `deep-analysis` 工作流程並撰寫報告。答案
（[`validation/answer_keys/szechuan-case001.json`](validation/answer_keys/szechuan-case001.json)）
包含 19 項能從鑑識資料包看出的事實，改寫自[發布者公布的解答](https://dfirmadness.com/answers-to-szechuan-case-001/)；發布者表示這份解答可用，但不是最終版本。

| 執行 | 確認的事實（共 19 項） | 時間 | 費用（美元） |
|---|---|---|---|
| 1 | 8 | 6 分鐘 | 2.99 |
| 2 | 8 | 6 分鐘 | 2.63 |
| 3 | 6 | 5 分鐘 | 1.92 |

沒有任何報告提出與答案矛盾的事實；找不到的部分都標為 `NOT AVAILABLE`、`NOT_OBSERVED` 或 `UNCONFIRMED` 並說明原因。

每次執行都找到：
- 入侵事實，以及來自 194.61.24.102 的 RDP 入侵；
- Administrator 帳號；
- RDP 橫向移動；
- 兩台主機上的使用者。

都沒有找到：
- 暴力破解；
- 惡意程式在 System32 的路徑與搬移；
- 持久化機制；
- `secret.zip` 與 `loot.zip` 壓縮檔、對 `Szechuan Sauce.txt` 的存取，以及 Beth 的檔案替換；
- 時間戳竄改。

這些執行使用 commit `ec3d83bdd10872147a20c95e975e977c54a32fef`（`claude-opus-5-5`，Claude Code 2.1.337）。
報告把漏掉的項目歸因於工具層的限制，而不是證據不存在。這些限制已在後續提交中修正，但尚未發布（見
[`CHANGELOG.md`](CHANGELOG.md) 的 Unreleased 段落）：
- 解析器可以篩選與分頁；
- 大型結果會縮到客戶端能直接讀取的大小；
- Hayabusa 會統計 low 等級規則；
- ZIP 與資料夾盤點可以分頁；
- 沒有交易日誌的 Amcache 也能解析。

用目前程式碼重跑的結果還沒評分；在那之前，上面的數字代表的是較早的版本。完整的閱讀說明、報告與逐項判定在
[`validation/results/szechuan-case001/`](validation/results/szechuan-case001/README.md)。

## C 階段：Linux UAC 收集資料

C 階段不使用模型。它檢查 1.9.0 新增的 Linux 路徑：UAC 收集資料經由 `ir-collect` 的
`analyze_artifact_folder`，交給 IR_Collect 引擎 v0.28.0 分析，也就是代理在 `deep-analysis` 工作流程中會做的呼叫。

[CAM-LDS](https://zenodo.org/records/18861762) 由奧地利 AIT 研究院發布（CC BY 4.0），
記錄了針對一個小型 Linux 網路的五個攻擊情境。每台主機公開 `/var/log` 下的日誌與 `/etc` 下的設定，
每個情境另附攻擊者自己帶時間戳記的指令紀錄。
[`validation/cam_lds_to_uac.py`](validation/cam_lds_to_uac.py) 先核對每個封存檔的 SHA-256，
再把每台主機重新打包成 UAC 收集資料。SIEM 主機與攻擊者主機不納入，因此共 16 台主機。

答案（[`validation/answer_keys/cam-lds-uac.json`](validation/answer_keys/cam-lds-uac.json)）
把每個攻擊步驟對應到應該留下證據的主機與 ATT&CK 技術。只有引擎有針對該行為的規則、
而且規則需要的證據在收集資料裡，這個步驟才列入評分；其他步驟都記為覆蓋缺口並註明原因。

在 commit `0f5c86c` 以引擎 v0.28.0（`9SEC_EvidW.exe` SHA-256 `b2639874…c739ad`）執行：

| 指標 | 結果 |
|---|---|
| 分析的主機 | 16 / 16，全部辨識為 UAC |
| 有線索的評分攻擊步驟 | 15 / 15 |
| 答案沒有列出的主機或步驟上的 Unix 線索 | 3（Medium） |
| 未評分步驟：沒有對應規則 | 5 |
| 未評分步驟：證據不在公開資料中 | 2 |
| 未評分步驟：沒有執行紀錄 | 1 |

**15 / 15 不是偵測率。** v0.28.0 的指令規則，就是針對 v0.27.0 在這份資料上漏掉的攻擊步驟寫的，
所以在這裡一定要找得到。這次執行只證明規則在整個流程中能運作；在其他資料上的表現還沒有量測。

有線索的評分步驟：
- 影像伺服器：建立帳號（`GH-UNIX-ACCT-003`）、兩台主機上的 `linpeas.sh`（`GH-UNIX-RECON-001`）、
  兩台主機上讀取 `/etc/shadow`（`GH-UNIX-CRED-001`）、sudo 分頁程式跳脫（`GH-UNIX-PRIVESC-001`）、
  root 的 SSH 金鑰（`GH-UNIX-SSHKEY-002`）、寫入 `/etc/ld.so.preload`（`GH-UNIX-PRELOAD-001`），
  以及啟動植入程式的 systemd unit（`GH-UNIX-PERSIST-004`）；
- 套件庫伺服器：SSH 密碼猜測後成功登入（`GH-UNIX-SSHBRUTE-001`），以及讀取 `/etc/shadow`（`GH-UNIX-CRED-001`）；
- 檔案伺服器：下載並執行腳本的 cron 排程，同時以設定（`GH-UNIX-PERSIST-001`）與稽核到的執行紀錄
  （`GH-UNIX-SHELL-001`）出現；以動態載入器啟動的勒索程式（`GH-UNIX-EXEC-001`）；刪除備份（`GH-UNIX-IMPACT-001`）。

答案以外的三條線索，都是三個情境中防火牆主機上的 `GH-UNIX-IMPACT-002`。那是管理者帳號停止 Suricata 服務，
攻擊者的指令紀錄沒有這個步驟。指令確實執行過，但不屬於攻擊，所以應視為誤報。

這些缺口顯示 Linux 路徑目前還沒涵蓋的部分：
- 沒有對應規則：網頁漏洞利用、放在系統路徑的植入程式、勒索加密、停止不屬於記錄或安全類的服務。
- 不在公開資料中：兩個情境修改了 `/usr/share` 下的腳本，而 CAM-LDS 沒有附上。使用涵蓋該檔案的設定檔收集的
  UAC 資料會包含它。其中一個情境的稽核日誌記下了 `sed` 指令，但沒有規則會讀取。
- 沒有執行紀錄：攻擊者的指令紀錄列有 `userdel -f john`，但該主機的稽核日誌與 `auth.log` 都沒有記錄。

和第一次執行的差異：以引擎 v0.27.0 在 commit `7022179` 執行時，4 / 4 個評分步驟有線索，17 個步驟未評分，
答案以外沒有線索。那 17 個步驟中有 9 個現在列入評分。2026-12-13 在答案中加入兩個步驟：第一版漏列了套件庫
伺服器上讀取 `/etc/shadow`；勒索程式的啟動也與加密分開計算，加密仍然沒有對應規則。

逐台主機的結果與執行清單在
[`validation/results/cam-lds-uac/`](validation/results/cam-lds-uac/summary.json)。

## 限制

- **循環性。** EVTX-to-MITRE-Attack 被收錄進 Yamato-Security 的 hayabusa-sample-evtx，而 Hayabusa 自己的測試會用到它。
  SigmaHQ 也會把在 evtx-baseline 上發現的已知誤報列入白名單。因此 A 階段顯示的是流程能運作、規則能找出多少，
  而不是獨立的偵測率。
- **只有一個公開案例。** Szechuan 與其解答都已公開，也有許多解題文章，模型可能看過。
  這些執行只引用工具傳回的內容，但要得到獨立的數字，仍需要一組未公開的測試資料。
- **由模型判定。** B 階段的判定由負責協調的 Claude 工作階段做出，再由第二個模型（AGY `gemini-4-neon-xhigh`）
  檢查，而不是由人類鑑識人員判定。每項判定都在 `review-N.json`。
- **不是 IR_Collect 資料包。** Szechuan 的資料包是用 dissect.target 擷取的，所以 IR_Collect 引擎把它們分類為
  `unrecognized`。這些執行使用 `artifact-forensic`，也就是當時第三方收集資料的支援路徑。
  從 1.11.0 起，引擎也能讀取保留原始路徑的 Windows 檔案。上面的 B 階段數字描述的是較舊的版本。
- **即時調查尚未量測。** 所有階段都使用離線證據，因此沒有發現 1.11.0 之前的每個版本，即時清單都會傳回空白
  （見 [`CHANGELOG.md`](CHANGELOG.md)）。現在的測試會執行真正的採集指令碼，但即時調查的準確度還沒有分數。
- **C 階段不是保留測試集。** 到引擎 v0.28.0 為止的 Linux 規則都是在看得到 CAM-LDS 的情況下調整的，
  v0.28.0 的指令規則更是針對這裡漏掉的步驟寫的。答案由維護者根據攻擊者的指令紀錄寫成。請把它當成路徑能運作的證明，以及缺口的清單。
- **重新打包的資料。** CAM-LDS 不是 UAC 收集資料。C 階段用它從 `/etc` 與 `/var/log`
  附上的檔案重建 UAC 結構，所以無法測試它沒有附上的跡證。
- **範圍。** 時間、網路封包與記憶體不列入評分。

## 重現

[`validation/README.md`](validation/README.md) 列出資料集版本、下載雜湊值、安全的解壓方式、A 與 C 階段的指令與 B 階段的步驟。

開始之前：
- Szechuan 映像含有真正的惡意程式，攻擊日誌裡也有會觸發防毒特徵碼的字串。請把資料集與 `--work-dir`
  資料夾放在儲存庫之外，並讓防毒軟體的即時掃描排除這些資料夾。
- 否則防毒軟體可能隔離 `--work-dir` 下 Hayabusa 產生的輸出檔，測試工具會把該檔記為工具錯誤，而不是漏報。

每個結果資料夾都有一份 `run_manifest.json`（A 與 C 階段自動寫出，B 階段為手動記錄），內容包括：
- commit，A 與 C 階段另記錄工作樹是否乾淨；
- A 階段另記錄工具版本、雜湊值與所有非預設設定；C 階段記錄引擎版本與雜湊值；
- A 與 C 階段記錄資料集版本釘選或封存檔雜湊值，B 階段記錄映像與資料包的雜湊值；
- B 階段另記錄模型、客戶端版本與提示詞。

## 下一步

- 用目前的程式碼重跑 B 階段，並把新分數和上面的結果並列公布。
- 自行產生一組 Atomic Red Team 測試資料，評分前不公開，以得到不具循環性的數字。
- 加入更多有公開解答的案例。
- 用 UAC 實際收集、附公開解答的 Linux 與 macOS 資料，評分 CAM-LDS 沒有附上的跡證。

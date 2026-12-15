# artifact-forensic MCP

[English](README.md) | 繁體中文

> 本文件是[英文版說明](README.md)的繁體中文翻譯。兩者不一致時以英文版為準；
> 修改時請同時更新兩個版本（`tests/test_translations.py` 會檢查兩者是否一致）。

`artifact-forensic` 是 agent-neutral、唯讀的離線 Windows artifact 分析伺服器（僅含 Windows 解析器，不解析 Linux／macOS UAC 收集結果）。它封裝 Hayabusa、capa、YARA-X 與五個 EZ Tools parser；只接受 allowlisted 證據與規則路徑，不執行樣本、不提供 live-analysis，也不更新規則或 parser maps。

## 工具

- `get_artifact_forensic_info`：檢查執行檔版本、SHA-256、規則封裝檔與安全限制。
- `inventory_evidence_path`：以檔案數與雜湊位元組預算盤點 allowlisted 檔案／資料夾，並依檔名標示每個檔案的候選 artifact 類型。各類型 `PRESENT`／`NOT_OBSERVED`／`NOT_DETERMINED` 覆蓋狀態涵蓋所有找到的檔案，有上限的清單會先列出 artifact 候選，再列執行檔。
- `inventory_archive_members`：不解壓內容地盤點 allowlisted ZIP member、大小、CRC、壓縮比、候選 artifact 類型，以及 `PRESENT`／`NOT_OBSERVED`、可解析與被阻擋數量。
- `verify_sha256_manifest`：驗證 `.sha256` sidecar 或 sha256sum manifest；所有 target 必須留在 evidence roots。
- `inspect_binary_file`：不執行檔案，回傳格式、MD5／SHA-1／SHA-256、entropy、PE header／sections／overlay 與 bounded ASCII／UTF-16 strings。
- `parse_windows_artifact_with_eztools`：依 `artifact_type` 選用 EvtxECmd（EVTX）、PECmd（Prefetch）、AmcacheParser、RECmd（Registry）或 MFTECmd（MFT／USN），回傳 bounded CSV facts。Registry hive 與 `Amcache.hve` 會以僅內部使用的私有副本（固定中性檔名）解析，並一併複製同目錄中通過檢核的 `.LOG1/.LOG2`（檔名不分大小寫；須為非空、非連結、非硬連結且未超過檔案大小上限的一般檔案，複製前後以 SHA-256 核對；空的 log 靜默略過不警告）。有複製到通過檢核的 log 時，RECmd 與 AmcacheParser 不帶 `--nl` 執行（`registry_transaction_logs_requested` 為 true），僅當第一次執行在錨定的前導輸出區段印出完整 bad-signature 列或未產出 CSV，則退回只對 hive 副本加上 `--nl` 解析（`DEGRADED`），但第一次執行逾時、達輸出上限或輸出遭阻擋時不重試。`registry_transaction_logs_applied` 僅依解析器錨定前導區段內完整的已複製 log 名稱摘要及正數套用筆數確認重播，`registry_hive_dirty` 表示 hive header 的兩個 sequence number 是否不同，`provenance.analyzed_copy_sha256` 記錄私有 hive 副本的 SHA-256，`input.transaction_logs`／`provenance.transaction_logs` 記錄各 log 的路徑、大小與 SHA-256。dirty hive 若未確認完成重播，結果為 `DEGRADED` 並附警告，因為資料列可能缺少最近的寫入。
- `parse_archive_member_with_eztools`：只將一個明確 ZIP member 串流到內部暫存副本，經 Zip-Slip／symlink／加密／重名／大小／壓縮比檢查後交給同一組 EZ Tools；Registry 與 `Amcache.hve` 可透過 `companion_member_paths` 明確加帶同目錄、同 hive 名稱的 `.LOG1/.LOG2`，非空且通過檢核的 companions 會不帶 `--nl` 執行（空的 companion 直接略過），僅當第一次執行的前導區段出現 bad-signature 列或未產出 CSV 時退回只對 hive 副本加上 `--nl`（`DEGRADED`），但第一次執行逾時、達輸出上限或輸出遭阻擋時不重試。`registry_transaction_logs_applied` 回報解析器輸出是否確認重播，`input.transaction_logs`／`provenance.transaction_logs` 只列出實際交給解析器的 log，`provenance.analyzed_copy_sha256` 記錄私有 hive 副本的 SHA-256，dirty hive 若未確認重播則為 `DEGRADED` 並附警告；所有副本回傳前嘗試刪除（若無法完成清理會附警告）並核對來源 ZIP 前後 SHA-256。
- `inspect_archive_member_binary`：對單一安全 ZIP member 暫存副本執行 bounded binary／PE／strings 檢查。
- `analyze_evtx_archive_member_with_hayabusa`：對單一安全 EVTX member 暫存副本產生 bounded Hayabusa leads（與 `analyze_evtx_with_hayabusa` 相同，使用 Hayabusa `-A` / `--enable-all-rules`）。
- `analyze_archive_member_with_capa`、`scan_archive_member_with_yara`：對單一安全檔案 member 暫存副本執行 capa 或 allowlisted YARA 靜態補證。
- `analyze_evtx_with_hayabusa`：輸出有上限的 JSONL timeline/rule matches；不論 Hayabusa 在檔案中偵測到哪些 channel，皆載入全部規則（`-A`），但 noisy、deprecated 與 unsupported 規則仍維持停用；結果是調查 leads，不是惡意判決。`rule_title_counts` 依規則名稱與等級統計所有符合的列，所以即使只回傳少數幾列，也看得到大量 low 等級的登入失敗。它在大小上限內列出最常見的 50 個規則名稱，以及 high 與 critical 等級的規則；有規則名稱未列出時，`rule_title_count_complete` 與 `severe_rule_titles_complete` 為 false。
- 每個解析與盤點工具都能用 `contains_any`／`fields`（ZIP 盤點為 `name_contains_any`／`candidate_type`；資料夾盤點為 `name_contains_any`）縮小範圍，並以 `record_offset`／`member_offset`／`file_offset` 翻頁。回應中的列也會截到約 40,000 字元（`max_response_list_chars`），列中過長的字串也會縮短，讓客戶端能直接讀取；此時 `next_record_offset`／`next_member_offset`／`next_file_offset` 指向第一筆被略過的列。
- `analyze_file_with_capa`：辨識單一檔案的靜態 capabilities，省略巨大 match tree，保留 ATT&CK／MBC／namespace 與 provenance。
- `scan_file_with_yara`：使用 allowlisted YARA rules 掃描單一檔案；`backend="auto"` 優先選已驗證 YARA-X，否則使用已 pin 的傳統 YARA。

所有工具預設使用 `response_format="evidence_v1"`。`response_format="legacy"`
已預設關閉，僅在 operator 設定 `MYIRTEAM_LEGACY_RESPONSE_FORMAT=on` 時作舊 client
暫時相容。

獨立 EZ Tools 與 ZIP-member 工具在建立私有目錄後，會於回傳資料提供 `private_cleanup_complete`。此欄位涵蓋該次呼叫使用的 hive 副本、解析器輸出及 ZIP 解壓目錄。`false` 表示私有副本可能仍留存；警告會指出副本，但不揭露其路徑。若驗證錯誤發生於建立任何私有目錄之前，則不提供此欄位。只有清理成功時，才表示副本已刪除。

## 必要設定

```text
ARTIFACT_EVIDENCE_ROOTS=evidence
YARA_RULE_ROOTS=yara-rules
```

所有 locally installed analyzer 都以 project-root 的 stable path 載入並內建 SHA-256 pin；公開 source repository 不包含這些第三方執行檔。`portable_setup.py` 產生的設定會帶入 pin，形成額外的部署檢查。安裝方式見 [`../External Tools/README.md`](../External%20Tools/README.md)。只有刻意替換已 pin 工具時，才同時設定對應的 `*_EXE` 與 `*_EXPECTED_SHA256` override。

`parse_windows_artifact_with_eztools` 的 `artifact_type`：

- `evtx`：單一 `.evtx`，輸出正規化事件 rows。
- `prefetch`：單一 `.pf`，輸出執行次數、最近執行時間與 referenced files 等欄位。
- `amcache`：單一 `Amcache.hve`。
- `registry`：單一 hive，只能選固定且已驗證的 RECmd profile。
- `ntfs`：MFTECmd 支援的 `$MFT`、`$J`、`$Boot`、`$SDS` 或 `$I30` artifact。

`ARTIFACT_EVIDENCE_ROOTS` 與 `YARA_RULE_ROOTS` 可用作業系統 path separator 設定多個根目錄。未設定對應 allowlist 時分析一律拒絕。另可用 `ARTIFACT_WORK_DIR`、`HAYABUSA_TIMEOUT`、`STATIC_ANALYSIS_TIMEOUT`、`ARTIFACT_MAX_FILE_BYTES`、`ARTIFACT_MAX_ARCHIVE_BYTES` 與 `ARTIFACT_MAX_ARCHIVE_MEMBER_BYTES` 控制暫存、逾時與檔案上限；每次執行的 member 副本與衍生輸出會在回傳前嘗試刪除。

`ARTIFACT_WORK_DIR` 會存放每次執行的暫存副本與衍生輸出，因此須保留足夠的可用暫存空間，以容納一份 Registry hive 或 `Amcache.hve` 加上最多兩個 transaction log（若是 ZIP member，另須先容納解壓後的 member 與所選 companions，再建立私有 hive 副本）以及衍生的 CSV 輸出。在 POSIX 系統上，每次執行的私有資料夾與複製檔案會以僅限擁有者存取的權限（`0o700` 與 `0o600`）建立；在 Windows 上則沿用 `ARTIFACT_WORK_DIR` 繼承的 ACL，因此應將 `ARTIFACT_WORK_DIR` 設為其他使用者不可讀取。

**分析主機上的防毒軟體。** EZ Tools 與 Hayabusa 會把攻擊者留在日誌中的內容（例如 PowerShell
腳本）寫進工作資料夾的檔案，防毒軟體可能把該檔案移除。此時結果會有 `output_blocked`，列出每個檔案與狀態
（`locked` 或 `removed`），且不會把受影響的檔案回報為完整讀取。請把這份證物視為優先線索：它很可能含有惡意文字。
原始證據不受影響。若要讀取，請在專用的分析主機上，把 `ARTIFACT_WORK_DIR` 設為沒有其他用途的空資料夾，
並只將該資料夾排除於即時掃描。伺服器絕不會變更防毒設定。

若預期輸出從未在磁碟上被觀察到，狀態為 `missing`：原因不明，防毒只是其中一種可能，
操作人員應檢查其歷程。僅有零退出碼無法證明防毒介入。結果不完整，絕不代表活動未發生；
即使另一個 CSV 消失，仍會保留可讀的 CSV 輸出。

目前 pinned `yr.exe` 版本是 YARA-X 1.19.0。若日後更新，請從 [VirusTotal/yara-x releases](https://github.com/VirusTotal/yara-x/releases) 下載 Windows x64 ZIP，更新 `External Tools/external_tools_manifest.json` 的版本／雜湊（唯一來源）與 `server.py` 的 `BUNDLED_*` 備援常數，再執行 `python portable_setup.py --write-reference` 重產 MCP 設定。傳統 YARA 可透過 `YARA_EXE` 與 `YARA_EXPECTED_SHA256` 選用為 fallback；未 pin 雜湊的 backend 不會被選用。

Hayabusa、capa、YARA 與 YARA-X 由各自原專案授權；此目錄只提供受限的 MCP 整合層。

Windows 開啟的檔案 handle 最終路徑必須位於證據根目錄內，交易日誌也必須與 hive 同目錄。POSIX 會比對檔案描述元與 `lstat` 的 device/inode；尚無法完全防止執行期間上層目錄遭替換。

## 程式結構

| 位置 | 內容 |
|---|---|
| `server.py` | MCP tool 層、`load_config`／`CONFIG`、內建 SHA-256 pin（`BUNDLED_*`）、RECmd profile，以及所有執行外部分析器的函式（`run_hayabusa`、`run_static_tool` 與其呼叫者） |
| `artifact_forensic/limits.py` | 大小、數量、逾時上限與共用 regex |
| `artifact_forensic/config.py` | `Config`、預設工具位置、以專案根目錄解析路徑 |
| `artifact_forensic/common.py` | 時間、輸出解碼、有界文字與 JSONL／CSV 讀取 |
| `artifact_forensic/paths.py` | evidence root allowlist、ZIP member 與參數驗證 |
| `artifact_forensic/binary.py` | 雜湊、entropy、格式判斷、PE 結構、字串 |
| `artifact_forensic/hash_manifest.py` | SHA-256 sidecar／manifest 驗證 |
| `artifact_forensic/integrity.py` | 分析器完整性、版本探測、YARA backend 選擇 |
| `artifact_forensic/inventory.py` | 證據資料夾與 ZIP 盤點 |
| `artifact_forensic/archive.py` | ZIP member 受限抽取與隔離副本分析 |
| `artifact_forensic/hive_text.py` | 診斷中私有路徑的遮蔽與文字長度限制 |
| `artifact_forensic/eztools.py` | EZ Tools 描述器、CLI 參數、CSV 來源路徑改寫、警告、回應組裝與私有路徑清理 |
| `artifact_forensic/hive_copy.py` | Hive 私有副本、POSIX 權限、final-path 檢查、transaction log 檢核、可驗證清理、重播確認與 dirty hive 警告 |
| `artifact_forensic/shaping.py` | capa／YARA-X 輸出整形 |

`server.py` 會重新匯出子模組名稱以維持相容；測試或維運若需替換執行期狀態（例如 `CONFIG`、`run_static_tool`），這些名稱刻意保留在 `server.py`。新增會執行外部程式或讀取 `CONFIG` 的函式時，請放在 `server.py`。

## 驗證

```powershell
python -B tests\test_artifact_helpers.py
python -B tests\e2e_static_tools.py
```

第二個測試會以 locally installed、已 pin 的 `yr.exe` 掃描 `tests/fixtures` 的無害固定字串與 ZIP member，並動態建立一個匿名、最小 NTFS FILE record ZIP，驗證 `MFT_Dump.bin` 經安全 member 副本交給 MFTECmd；工具未安裝時會 `SKIP`，且不讀取使用者證據或執行樣本。

Windows final-path 驗證對沒有磁碟機代號的磁碟區，或 `GetFinalPathNameByHandleW` 失敗的 provider，一律拒絕。工作目錄不得讓其他使用者讀取；Windows ACL 採繼承方式。私有副本雜湊與複製前來源雜湊不符時拒絕解析。清理狀態涵蓋內層 hive 與 CSV 目錄。

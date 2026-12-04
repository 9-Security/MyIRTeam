# 鑑識 USB 採集套件

[English](README.md) | 繁體中文

> 本文件是[英文版](README.md)的繁體中文翻譯。兩者不一致時以英文版為準；
> 修改時請同時更新兩個版本（`tests/test_translations.py` 會檢查兩者是否一致）。

> 公開 source repository 不包含 `IR_Collect.exe`。建立現場 USB 前，請從你有權使用與散布的 build／release 取得採集器，放入本目錄，並依 `CHECKSUMS.txt` 驗證 SHA-256。

帶到**受駭端點只做純採集**、回**鑑識實驗室**用 `ir-collect` MCP + AI 分析(Model A)。
受害機上不跑 AI／MCP,足跡最小化。

## 快速開始

- **現場(端點)**:提權執行 `COLLECT.bat` → 依提示輸入 `YES`、再輸入 `FORENSIC-STRICT` → 產生 `<HOST>-<UTC>.zip`(+ `.sha256`)於 USB → 驗雜湊 → 安全退出。速查卡見 [`FIELD_SOP.zh-TW.md`](FIELD_SOP.zh-TW.md)。
- **實驗室**:複製 ZIP 出來 → 驗 SHA-256 → 讓 `ir-collect` 的 `IRCOLLECT_EVIDENCE_ROOTS` 涵蓋該資料夾 → AI 呼叫 `analyze_triage_zip("<...>.zip")`(一步解壓+分析)。

完整說明:[`MANUAL.zh-TW.md`](MANUAL.zh-TW.md)。

## 內容

| 檔案 | 用途 |
|---|---|
| `IR_Collect.exe` | 採集器(單一 exe,免安裝) |
| `config.ini` | 鑑識設定(ForensicStrict + Fastest 打包) |
| `COLLECT.bat` | 一鍵採集(提權、輸出寫 USB、記保管鏈) |
| `CHECKSUMS.txt` | 採集器 SHA-256(部署前驗) |
| `MANUAL.md` / `FIELD_SOP.md` | 使用手冊 / 現場速查卡 |

## 原則

純採集、寫 USB 不寫嫌疑碟、記保管鏈(`.sha256` + `collection_log.txt`)、分析回實驗室。
Guided Hunt 命中是**線索,不是判決**。

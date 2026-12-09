---
name: forensic-preflight
description: 在正式蒐證前確認目前 Windows 主機、權限、時區與 bundled forensic tools 是否可用。
---

# 鑑識環境預檢

[English](../../../../.agents/skills/forensic-preflight.md) | 繁體中文

## 目標

在蒐集 Autoruns 前建立本次調查的主機與工具基準，避免把工具缺失、權限不足或錯誤目標誤解成沒有證據。

## 工具

只調用：

`local-forensic/get_forensic_context`

## 必須確認

- MCP 回傳的 `schema_version`
- `collected_at_utc`
- Hostname、OS、Build、Architecture
- Current User、Domain、Administrator 狀態
- Timezone
- `autorunsc64.exe`、`sigcheck64.exe`、`tcpvcon64.exe`、`handle64.exe` 是否存在且符合 SHA-256 釘選（`pin_verified`）
- 工具 SHA-256、大小與版本欄位是否成功取得

## 失敗處理

- MCP Tool 無法找到：停止受影響流程並回報 client/server 未載入；不得在調查中自行修改設定或工具。重新載入屬獨立維護工作，完成後開始新的調查。
- Bundled EXE 不存在：停止依賴該工具並回報部署缺口；不得在調查中自行下載、修復或建立替代腳本。工具部署完成後開始新的調查。
- 非系統管理員：可繼續取得可見證據，但必須標示程序路徑、命令列、DLL 或系統級 Autoruns 可能不完整。
- Hostname 或 OS 不是預期目標：停止並說明目標不一致。

## 輸出契約

輸出一段簡短預檢摘要，並設定：

- `PREFLIGHT_OK`：必要 MCP 與 Autorunsc 可用。
- `PREFLIGHT_DEGRADED`：可繼續，但存在權限或非核心工具限制。
- `PREFLIGHT_FAILED`：無法取得 Autoruns 基準，停止調查。

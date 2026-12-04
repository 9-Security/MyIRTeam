---
name: event-triage
description: 使用受限的 Windows Event Log MCP 工具蒐集登入、程序、PowerShell、服務、排程、RDP、Defender 與 WMI 事件，建立事件時間線。
---

# Windows 事件分流調查

[English](../../../../.agents/skills/event-triage.md) | 繁體中文

## 目標

針對明確時間範圍蒐集高價值 Windows Event Log，建立可追溯的事件時間線與證據缺口。

## 工具

- `local-forensic/collect_ir_event_bundle`
- `local-forensic/collect_event_log_events`

## 規則

1. 未提供時間範圍時使用最近 24 小時。
2. 不得預設蒐集全部 Channel 的全部歷史事件。
3. Channel 不存在、Access Denied 或工具失敗均屬證據限制，不等同沒有事件。
4. 每筆事件保留 `RecordId`、UTC 時間、Provider、Event ID、MachineName 與 Message。
5. Event ID 命中只是行為證據，不是最終惡意判定。
6. 事件需與帳號、程序、檔案、網路或持久化證據交叉驗證。
7. 時間線必須區分已確認、合理推論、尚未確認與證據矛盾。

## 高價值事件

- 登入：4624、4625、4672
- 程序：4688
- 服務：4697、7045
- 排程：4698、4702
- 帳號／群組：4720、4722、4728、4732、4756
- Log 清除：1102、104
- PowerShell：4103、4104
- Defender：1116、1117、5007
- RDP：1149、21、24、25
- WMI：5857–5861

## 輸出

- 調查時間範圍
- 成功／失敗 Channel
- 事件時間線
- 高優先事件
- 合法解釋
- 證據缺口
- 後續 MCP 蒐證

---
name: endpoint-context
description: 蒐集 Defender、Local Users／Administrators 與目前網路環境，作為事件調查的端點背景證據。
---

# 端點安全背景

[English](../../../../.agents/skills/endpoint-context.md) | 繁體中文

## 工具

- `local-forensic/collect_defender_context`
- `local-forensic/list_local_users_and_admins`
- `local-forensic/collect_network_context`

## 原則

- Defender Exclusion 不等同惡意，需與程序、檔案及事件時間線交叉驗證。
- Defender Cmdlet 不可用不代表端點沒有防毒。
- Administrators 成員須與帳號建立／群組變更事件交叉驗證。
- DNS Cache、ARP、Route 與 Proxy 是目前狀態，不代表歷史活動。
- 不得修改 Defender、帳號、群組或網路設定。

## 輸出

- Defender 狀態、Exclusions 與最近偵測
- 本機使用者與管理員
- 目前網路背景
- 與主事件的關聯
- 限制與下一步

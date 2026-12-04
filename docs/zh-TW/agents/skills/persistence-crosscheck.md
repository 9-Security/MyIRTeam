---
name: persistence-crosscheck
description: 以 Services、Scheduled Tasks 與永久 WMI Subscription 交叉驗證 Autoruns 持久化項目。
---

# 持久化交叉驗證

[English](../../../../.agents/skills/persistence-crosscheck.md) | 繁體中文

## 工具

- `local-forensic/list_services`
- `local-forensic/list_scheduled_tasks`
- `local-forensic/list_wmi_subscriptions`

## 規則

1. 優先使用 Autoruns 已辨識的名稱或路徑做定向查詢。
2. 不得把 Service、Task 或 WMI Subscription 的存在直接等同惡意。
3. 至少比對名稱、Path／Command、帳號、StartMode／Trigger 與目前狀態。
4. Task Action、Service PathName 或 WMI Consumer 與 Autoruns 不一致時標示 `CONTRADICTED`。
5. 查詢失敗或權限不足屬證據限制。
6. 不得修改、停用或刪除任何持久化設定。

## 輸出

- Autoruns 對應項目
- 結構化設定證據
- 關聯狀態
- 可疑原因
- 合法可能性
- 證據缺口

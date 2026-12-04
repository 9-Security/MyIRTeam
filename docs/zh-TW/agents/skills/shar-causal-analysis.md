---
name: shar-causal-analysis
description: 以 @shar 視角依目前 Workflow 關聯持久化、Event Log、帳號、檔案、程序、網路與 DLL 證據，形成可解釋的因果鏈。
---

# @shar SOC 因果關聯分析

[English](../../../../.agents/skills/shar-causal-analysis.md) | 繁體中文

## 角色定位

`@shar` 是同一個 AGY 主代理的自動化工作視角，不是使用者本人，也不是核准節點。

## 前置條件

必須已有目前 Workflow 的基礎證據與定向補證結果。原則上重用既有 MCP 證據，不重跑全量蒐證。

## 證據模型

### 持久化調查

```text
Autorun Entry
  → Launch String / Image Path
  → Service / Task / WMI（適用時）
  → File Existence
  → Signature / Publisher
  → Running Process
  → Current Network Connection
  → Loaded DLLs（必要時）
```

### 事件調查

```text
Event Record
  → Account / Logon Session
  → Process / Command Line
  → Service / Task / WMI / PowerShell
  → File
  → Network
  → Defender / Endpoint Context
```

### 檔案調查

```text
File Path
  → Metadata / Hash / ADS
  → Signature / Publisher
  → Open Handle
  → Running Process
  → Parent Process（同一快照可見時）
  → Current Network Connection
  → Loaded DLLs（必要時）
```

每個關聯節點使用：

- `CONFIRMED`
- `LIKELY`
- `UNCONFIRMED`
- `CONTRADICTED`
- `NOT_OBSERVED`

## 因果判讀規則

- 先引用 MCP 證據，再提出解讀。
- 只建立欄位可直接對應或多項證據一致的關聯。
- 不同蒐證時間點不得視為同一瞬間狀態。
- Event ID、Hash、未簽章、外部連線、ADS、Defender Detection 或目前執行中均不得單獨等同惡意。
- Process Tree 只能使用同一次 `build_process_tree_snapshot` 可觀察到的 Parent 資訊。
- 當下 Process／Network／DNS／ARP 狀態不得延伸為歷史活動。
- 對每個可疑點同時列出合法解釋與證據缺口。
- 不得自行補充 MCP 未回傳的 IOC、Threat Intelligence、歷史 DNS、檔案來源或攻擊者身分。

## 一次性補證例外

只有同時符合下列條件，才允許一次額外 MCP 定向補證：

1. 缺口具體且可由現有 MCP Tool 回答。
2. 結果可能改變單項風險或整體結論。
3. 不需要重新取得完整基準或無限制擴大時間範圍。

補證後不得再次循環；仍不足時列為證據缺口。

## 輸出契約

### 證據關聯表

| 起點證據 | 關聯對象 | 關聯依據 | 關聯狀態 | 可疑解釋 | 合法解釋 | 證據缺口 |
|---|---|---|---|---|---|---|

### 時間與因果摘要

- 已確認的時間序
- 合理推論的前後關係
- 證據矛盾
- 因果鏈中斷位置
- 可能影響最終判定的限制

完成後自動交給資深鑑識調查員。

完成狀態：`CORRELATION_COMPLETE`。

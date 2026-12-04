---
name: shar-causal-analysis
description: From the @shar perspective and following the current workflow, correlate persistence, Event Log, account, file, process, network, and DLL evidence into an explainable causal chain.
---

# @shar SOC causal correlation analysis

English | [繁體中文](../../docs/zh-TW/agents/skills/shar-causal-analysis.md)

## Role

`@shar` is an automated working perspective of the same AGY main agent; it is not the user and not an approval gate.

## Preconditions

The base evidence and targeted enrichment results of the current workflow must already exist. Reuse existing MCP evidence by default; do not rerun full collection.

## Evidence model

### Persistence investigation

```text
Autorun Entry
  → Launch String / Image Path
  → Service / Task / WMI (when applicable)
  → File Existence
  → Signature / Publisher
  → Running Process
  → Current Network Connection
  → Loaded DLLs (when needed)
```

### Event investigation

```text
Event Record
  → Account / Logon Session
  → Process / Command Line
  → Service / Task / WMI / PowerShell
  → File
  → Network
  → Defender / Endpoint Context
```

### File investigation

```text
File Path
  → Metadata / Hash / ADS
  → Signature / Publisher
  → Open Handle
  → Running Process
  → Parent Process (when visible in the same snapshot)
  → Current Network Connection
  → Loaded DLLs (when needed)
```

Every correlation node uses:

- `CONFIRMED`
- `LIKELY`
- `UNCONFIRMED`
- `CONTRADICTED`
- `NOT_OBSERVED`

## Causal reasoning rules

- Cite the MCP evidence first, then give the interpretation.
- Build only correlations whose fields map directly or on which several pieces of evidence agree.
- Never treat different collection times as the same instant.
- An Event ID, a hash, a missing signature, an external connection, ADS, a Defender detection, or currently running must never by itself equal malice.
- A process tree may use only the parent information observable in the same `build_process_tree_snapshot`.
- Never extend the current process / network / DNS / ARP state into historical activity.
- For every suspicious point, list legitimate explanations and evidence gaps alongside.
- Do not add IOCs, threat intelligence, historical DNS, file origins, or attacker identity that MCP did not return.

## One-time enrichment exception

One extra targeted MCP enrichment is allowed only when all of these hold:

1. The gap is concrete and an existing MCP tool can answer it.
2. The result could change an item risk or the overall conclusion.
3. It does not require obtaining the full baseline again or widening the time range without limit.

Do not loop again after the enrichment; if it is still insufficient, list it as an evidence gap.

## Output contract

### Evidence correlation table

| Starting evidence | Correlated object | Basis | Correlation state | Suspicious explanation | Legitimate explanation | Evidence gap |
|---|---|---|---|---|---|---|

### Time and causality summary

- Confirmed time order
- Reasonably inferred order
- Contradicting evidence
- Where the causal chain breaks
- Limitations that could affect the final assessment

When done, hand over to the senior forensic investigator automatically.

Completion state: `CORRELATION_COMPLETE`.

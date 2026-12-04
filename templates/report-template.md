<!-- myirteam-report-template: 1.0 -->
# MyIRTeam Investigation Report Template

Use this structure for the dialog report at the end of every workflow. It keeps
reports from different agents and analysts comparable, makes L1 to L2 handoff
predictable, and keeps every claim traceable to MCP evidence.

## Rules for the reporting agent

1. **Evidence only.** Every finding, timeline entry, ATT&CK mapping, and IoC must
   cite MCP evidence from the current chat (`evidence_id`, and `snapshot_id` or
   the tool name when there is no snapshot). Do not add facts that no tool
   returned.
2. **Assessment states.** Label every finding and mapping with exactly one state:

   | State | Meaning |
   |---|---|
   | `CONFIRMED` | Directly shown by evidence, and the evidence was checked for benign explanations. |
   | `LIKELY` | Supported by several consistent observations, but not directly shown. |
   | `UNCONFIRMED` | A lead (for example a Guided Hunt, Hayabusa, YARA, or capa match) that has not been corroborated. |
   | `CONTRADICTED` | Evidence argues against the hypothesis. |
   | `NOT_OBSERVED` | Looked for in available evidence and not found. Not proof of absence when coverage is incomplete. |

3. **Leads are not verdicts.** A single rule match, event ID, hash, unsigned
   binary, unusual path, or network connection never proves malicious activity
   on its own.
4. **Limitations are findings.** Tool failures, access denied, missing
   channels, truncation, `UNAVAILABLE` counts, and a missing analysis engine go
   in section 8; they do not mean the activity did not happen.
5. **Missing data.** Write `NOT AVAILABLE` for a field the evidence does not
   provide. Never guess hosts, users, times, or hashes.
6. **IoCs are defanged** (`hxxp://`, `example[.]com`, `198.51.100[.]7`) and
   listed only when the value appears in the evidence.
7. **Language.** Write in the user's language. Keep assessment states, ATT&CK
   IDs, evidence IDs, hashes, and tool names verbatim.
8. **Chat only.** Return the report in the current chat. Create a file only when
   the user explicitly asks for one.
9. **Omit, do not pad.** Leave out a section that does not apply to the
   workflow and say in one line why it was omitted.

---

## 1. Summary

- **Conclusion:** one or two sentences, with an assessment state.
- **Confidence:** High / Medium / Low, and the main reason.
- **Disposition:** `ESCALATE_L2` / `CLOSE_FALSE_POSITIVE` / `CLOSE_BENIGN` /
  `NEEDS_MORE_DATA` / `CONTAINMENT_RECOMMENDED`.
- **Most important next step:** one action.

## 2. Case fields

| Field | Value |
|---|---|
| Case / ticket ID | |
| Report time (UTC) | |
| Workflow | `<workflow_id>` |
| Event type | e.g. suspected malware execution, persistence, lateral movement |
| Detection source and time (UTC) | |
| First / last observed activity (UTC) | |
| Affected hosts | hostname, IP |
| Affected accounts | |
| Evidence scope | live host, artifact folder, triage ZIP, report, file |

## 3. Findings

| # | Finding | State | Evidence | Notes |
|---|---|---|---|---|
| F1 | | | `evidence_id` / tool | |

## 4. Timeline (UTC)

| Time | Host | Activity | Evidence | State |
|---|---|---|---|---|

## 5. Counter-evidence and alternative explanations

For each significant finding: the benign explanation considered, what was
checked, and the result.

## 6. MITRE ATT&CK mapping

| Tactic | Technique | Finding | State |
|---|---|---|---|
| | `T0000.000` Name | F1 | |

## 7. Indicators of compromise

| Type | Value (defanged) | Context | First seen (UTC) | Evidence | State |
|---|---|---|---|---|---|

If the user wants these indicators for a SIEM or threat intelligence platform,
pass the same rows to `myirteam-core/export_iocs` (STIX 2.1 or CSV, with TLP).
Only `CONFIRMED` and `LIKELY` rows are exported by default.

## 8. Coverage and limitations

- Artifacts covered, missing, or unavailable.
- Degraded or failed tools, truncation, privilege limits, engine status.
- What could change the conclusion if more evidence were collected.

## 9. Escalation decision (SOC L1 to L2)

- **Decision:** escalate / do not escalate.
- **Criteria met:** for example a `CONFIRMED` or `LIKELY` persistence or
  execution finding, multiple hosts, privileged accounts, or an unresolved high
  severity lead.
- **Handoff notes for L2:** open questions and the evidence to start from.

## 10. Recommended actions

Recommendations only; the analyst decides and performs them.

- **Containment** (non-destructive, human-approved):
- **Further investigation:**
- **Detection and tuning:**

## 11. Chain of custody

| Server | Evidence IDs | Ledger `session_id` | `seq` | `prev_record_hash` |
|---|---|---|---|---|

Copy `seq` and `prev_record_hash` into the ticket or case system: kept outside
the analysis host, they let anyone verify later that the ledger was not
rewritten (`python -m myirteam_common.ledger verify <file> --anchor
SEQ:PREV_RECORD_HASH`). Also list the SHA-256 of every input file or ZIP that
was verified.

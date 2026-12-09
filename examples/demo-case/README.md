# Demo case DEMO-2026-001 (synthetic) — five-minute quickstart

English | [繁體中文](README.zh-TW.md)

Try a complete MyIRTeam investigation without a real incident, without
`9SEC_EvidW.exe`, and on any operating system. The case is a small fictional
intrusion across two Windows hosts, written as IR_Collect JSON reports.

> **Everything here is synthetic.** The reports were written by hand in
> IR_Collect's export schemas (`summary_v3`, `correlation_v1`, `graph_v1`); they
> were not produced by IR_Collect and contain no data from any real system.
> Domains use the reserved `.invalid` TLD, IP addresses are private, hashes are
> digests of fixed demo strings, and Guided Hunt rule IDs are illustrative. Do
> not import these values into a threat-intelligence platform.

## What is in the case

| File | Content |
|---|---|
| `evidence/WKSTN-DEMO-01.summary.json` | Workstation: macro document, encoded PowerShell download, execution, scheduled task, explicit credential use. Also one benign lead (Teams under the user profile) to practise counter-evidence. |
| `evidence/SRV-DEMO-02.summary.json` | Server: network logon by a service account, file copy through `ADMIN$`, new auto-start service. |
| `evidence/correlation.json` | Entities shared by both hosts (binary hash, account, source IP) and a 15-minute activity bucket. |
| `evidence/graph-updsvc-hash.json` | Relationship graph expanded from the shared binary hash. |
| [`example-report.md`](example-report.md) | A complete report for this case, following the [report template](../../templates/report-template.md). |

## Run it

1. **Install the MCP SDK** (Python 3.11 or later), from the project root:

   ```bash
   python -m pip install --require-hashes --only-binary=:all: -r requirements.lock.txt
   ```

2. **Register the servers** with your MCP client as described in the
   [main README](../../README.md#quick-registration-for-any-agent), and set this
   environment variable for `ir-collect`:

   ```text
   IRCOLLECT_EVIDENCE_ROOTS=examples/demo-case/evidence
   ```

   The demo needs no engine. The table below assumes `9SEC_EvidW.exe` is not
   installed; if it is, the engine check succeeds and the workflow reaches the
   same report ingestion through its normal offline-analysis step.

3. **Ask your agent:**

   ```text
   Analyze these IR_Collect reports with deep-analysis:
   examples/demo-case/evidence/WKSTN-DEMO-01.summary.json
   examples/demo-case/evidence/SRV-DEMO-02.summary.json
   examples/demo-case/evidence/correlation.json
   examples/demo-case/evidence/graph-updsvc-hash.json
   ```

   In Claude Code you can also start from the prompt
   `/mcp__myirteam-core__deep-analysis` with one of the paths as `input_path`.

## What should happen

| Step | Tool | Expected |
|---|---|---|
| Route | `myirteam-core/resolve_investigation_intent` | `deep-analysis`, no missing inputs |
| Engine check | `ir-collect/get_ircollect_info` | `FAILED` (no `9SEC_EvidW.exe`) |
| Decision | agent | All inputs are reports, so continue on the report-only path and record the engine as a limitation |
| Ingest | `ir-collect/ingest_analysis_report` × 4 | `SUCCESS`; Guided Hunt leads labelled `UNCONFIRMED` |
| Analysis and review | agent | Causal chain across both hosts; Teams lead contradicted |
| Report | `myirteam-core/get_report_template` | A dialog report in the template's 11 sections |

Compare your agent's report with [`example-report.md`](example-report.md). A
good report:

- calls the execution, persistence, and lateral movement `CONFIRMED` but the
  document-as-initial-access and the download as the file's source only
  `LIKELY` (no network telemetry), and phishing `UNCONFIRMED`;
- treats Teams under AppData as `CONTRADICTED`, not as a second payload;
- lists SRUM, mail, network, and the missing binary as limitations, without
  concluding that no other connections happened;
- recommends escalation to L2 and containment as recommendations, not actions
  it performed;
- cites evidence IDs and ledger `seq` / `prev_record_hash` values.

## Verify the chain of custody

Every ingest above is recorded in the ir-collect ledger (default
`cases/ledger/ir-collect/<YYYYMMDD>/`). Take one `seq` and `prev_record_hash`
from your report and run:

```bash
python -m myirteam_common.ledger verify cases/ledger/ir-collect/<YYYYMMDD>/<file>.jsonl --anchor <seq>:<prev_record_hash>
```

## Exercises

1. Remove `graph-updsvc-hash.json` from the request. Which findings lose
   support, and does the conclusion change?
2. Ask the agent to argue that `NetSyncSvc` is a legitimate deployment. Which
   evidence would it need that the case does not contain?
3. Draft the L2 handoff for a colleague who has only the report and the ledger.
4. Ask the agent to export the report's IoCs as STIX 2.1 for your threat
   intelligence platform (`myirteam-core/export_iocs`). Which indicators are left
   out, and why? The case's `.invalid` domain and private IP address come back
   with warnings, because they are not public indicators.

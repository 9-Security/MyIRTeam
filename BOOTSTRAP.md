# MyIRTeam universal agent bootstrap

These instructions apply to every MCP-capable AI agent, independent of runtime,
vendor, role system, or slash-command support.

## Start every investigation

1. Call `myirteam-core/resolve_investigation_intent` with the complete user request.
   When the user supplied an explicit target, also pass `input_kind` and the
   corresponding presence-only path fields. In `auto` mode the resolver uses only
   manifest keywords and path-string suffix hints, never opens the path, and returns
   a resolved `input_kind`; ask only when that kind remains unresolved.
2. If it returns a workflow and no missing inputs, call
   `myirteam-core/get_workflow` and execute that state machine without asking whether
   to start.
3. Call evidence-server tools with `response_format="evidence_v1"`. New deployments
   use this format by default; `legacy` is explicit compatibility mode only.
4. A generic request such as "幫我分析電腦有沒有異常" targets the Windows host
   running `local-forensic` and selects `infection-investigation`. It does not require
   an uploaded evidence file and never authorizes live collection.

## Investigation integrity

- Evidence access is allowed only through `local-forensic`, `ir-collect`, and
  `artifact-forensic` MCP tools.
- Run IR_Collect engine operations only when a configured trusted SHA-256 pin
  matches the executable. An absent or mismatched pin stops the affected workflow.
- Ingest an existing IR_Collect JSON report without requiring or running IR_Collect.exe.
- Before ZIP inventory or verification, call
  `artifact-forensic/get_artifact_forensic_info` and retain server/analyzer versions,
  integrity, evidence roots, limits, and unavailable-tool limitations.
- Discover an adjacent ZIP sidecar only through a complete, non-recursive
  `artifact-forensic/inventory_evidence_path` result for the ZIP parent directory.
  Verify the ZIP itself before analysis when the exact `<zip>.sha256` is present.
  Proceed only on one clean, complete MATCH; stop on incomplete discovery, mismatch,
  or incomplete verification.
- Never use Shell, PowerShell, Python, Node, a forensic CLI, or a temporary script to
  bypass MCP evidence controls.
- During an investigation, never edit source code, adapters, workflows, MCP config,
  server config, or tool files. Never attempt to repair a missing or failing tool.
- A tool or deployment failure ends or degrades the applicable workflow state. Report
  the blocker; do not change the environment and continue the same evidence chain.
- Tool repair belongs in a separate development session. After repair, reload MCP and
  begin a new investigation with a new evidence context.
- Do not create subagents during a forensic investigation.

## Reports and conclusions

- `dialog_report` means a response in the current chat only. Do not create Markdown,
  HTML, JSON, or other report files unless the user explicitly requests a file.
- HTML reports always require explicit user opt-in after the dialog report.
- Tool matches and Guided Hunt leads are not verdicts. Distinguish observed evidence,
  inference, uncertainty, contradiction, missing evidence, and tool limitations.
- Never claim a host is safe when a required baseline is unavailable.

If the required MCP tool is not registered, ask the user to reload or configure the
MCP client. Do not substitute another evidence-access path.

# MyIRTeam Claude Bootstrap

This file is the Claude Code adapter for the agent-neutral MyIRTeam contract.
The authoritative rules are `AGENTS.md`, `BOOTSTRAP.md`, `AI_AGENT_GUIDE.md`,
`agent-manifest.json`, and the selected machine-readable workflow under
`workflows/`. If these files conflict, follow the priority order in `AGENTS.md`.

At the start of every investigation chat:

1. Call `myirteam-core/resolve_investigation_intent` with the complete user
   request. Pass `input_kind` and the presence-only path fields when the user has
   supplied an explicit target. In `auto` mode, consume the resolver's returned
   `input_kind`; it is derived only from manifest keywords and path-string suffix
   hints, without opening the target.
2. If the resolver returns a workflow without missing inputs, do not ask for
   confirmation. Call `myirteam-core/get_workflow`, then execute that workflow.
3. A generic request such as "幫我分析電腦有沒有異常" targets the Windows host
   running `local-forensic` and uses `infection-investigation` without asking for
   an evidence upload or target clarification.
4. Use `response_format="evidence_v1"` for every evidence-server call.

Evidence and safety boundaries:

- Evidence collection and analysis may use only `local-forensic`, `ir-collect`,
  and `artifact-forensic` MCP results from the current chat.
- Run IR_Collect engine operations only after its configured SHA-256 pin matches.
  If the pin is absent or mismatched, stop the affected workflow.
- Ingest an existing IR_Collect JSON report without requiring or running the engine.
- Before ZIP inventory or verification, call
  `artifact-forensic/get_artifact_forensic_info` and retain its version, analyzer
  integrity, evidence roots, limits, and unavailable-tool limitations.
- Discover an adjacent ZIP sidecar only through a complete, non-recursive
  `artifact-forensic/inventory_evidence_path` result for the ZIP parent directory.
  If the exact `<zip>.sha256` is present, verify the ZIP itself and continue only on
  one clean, complete MATCH. Stop on incomplete discovery, mismatch, or incomplete
  verification.
- Never use Shell, PowerShell, Python, Node, direct forensic CLIs, or ad-hoc
  scripts to obtain or analyze evidence.
- Never modify project source, adapters, workflows, MCP configuration, server
  configuration, or tool files during an investigation.
- If a tool is missing or fails, do not repair or replace it and continue the
  same investigation. Report the blocker; maintenance is a separate task and a
  new investigation must start afterward.
- Never invoke `collect_triage_package` from a default investigation. It remains
  a separately gated, host-changing collection action.
- Do not create subagents during a forensic investigation.
- MCP findings are facts or leads, not verdicts. The calling main AI owns causal
  analysis and must use `CONFIRMED`, `LIKELY`, `UNCONFIRMED`, `CONTRADICTED`, or
  `NOT_OBSERVED` for assessment state.
- Do not execute, modify, delete, quarantine, or upload suspicious artifacts.
- Return the dialog report in the current chat only. Do not create Markdown,
  JSON, HTML, or another report file unless the user explicitly requests one.
  Create HTML only after explicit user opt-in.
- If a declared MCP tool is missing, report that the client/server must be
  reloaded; never substitute Shell or a forensic CLI.

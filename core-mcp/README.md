# MyIRTeam Core MCP

Cross-platform, read-only stdio MCP server for agent-neutral capability discovery
and deterministic investigation-intent routing.
It does not inspect a live host, open evidence paths, or run forensic executables.

## Tools

- `get_project_capabilities`
- `get_bootstrap_instructions`
- `resolve_investigation_intent`
- `get_workflow`
- `get_evidence_schema`
- `get_report_template`
- `export_iocs`: converts the report's assessed IoCs into STIX 2.1 or CSV (returned, not written)

## Run

```powershell
python -m pip install --require-hashes --only-binary=:all: -r requirements.lock.txt
python core-mcp\server.py
```

Register it with any MCP client using the `myirteam-core` entry in
[`../mcp-config.example.json`](../mcp-config.example.json).

If the runtime did not load project instructions, call
`get_bootstrap_instructions` once. Every new investigation chat should then call
`resolve_investigation_intent` first.
For example, `幫我分析電腦有沒有異常` resolves to
`infection-investigation` on the `local-forensic` host without clarification and
without authorizing the gated live-collection tool. The resolver never opens a
path or reads evidence; it only checks whether required path fields were supplied.
When routing with `input_kind="auto"`, any route-local `ignore_phrases` in
`agent-manifest.json` are masked out (longest phrase first, replaced with a
separator that no keyword can span) only before matching that route's `keywords`, leaving other
keywords in the same request, other routes, and explicit `input_kind` routing
unaffected.

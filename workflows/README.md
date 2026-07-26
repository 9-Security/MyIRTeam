# Machine-readable Workflows

These JSON documents are the runtime-neutral equivalents of the AGY adapter's
Markdown workflows. `myirteam-core/get_workflow` exposes them to any MCP client.

State ownership is explicit:

- `mcp_server`: deterministic evidence collection or offline analysis.
- `calling_ai_agent`: triage, causal reasoning, counter-evidence review, and report.
- `user`: the optional decision to create an additional HTML report.

The normal dialog report is returned in the current chat only. Report files require
an explicit user request, and tool repair or project/config mutation must never be
performed inside an active investigation.

Tool references use `server-id/tool-name`. Static validation rejects unknown tools,
unknown transitions, undeclared servers, unsafe definition paths, and any gated tool
included in an automatic workflow.

Every workflow declares `response_contract="evidence-envelope-v1"`, and every MCP
state explicitly sets `response_format="evidence_v1"` for `local-forensic`,
`ir-collect`, or `artifact-forensic` calls. Executors preserve the server-returned
snapshot, errors, limitations, and provenance.

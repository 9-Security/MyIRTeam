# MyIRTeam Schemas

Versioned, agent-neutral JSON contracts shared by all capability servers.

- `evidence-envelope-v1.schema.json` defines evidence identity, target, snapshot,
  status, data, errors, limitations, and provenance. It intentionally has no
  malicious-verdict field; assessment belongs to the calling AI agent.
- `workflow-v1.schema.json` defines machine-readable investigation states,
  transitions, owners, tool references, completion criteria, and prohibited actions.

Evidence tools default to `response_format="evidence_v1"`. Existing integrations
can explicitly request `response_format="legacy"`, which is deprecated:

1. **deprecated** (current): legacy is available; operators can disable it with
   `MYIRTEAM_LEGACY_RESPONSE_FORMAT=off`, after which legacy requests fail with an
   envelope carrying `LEGACY_RESPONSE_FORMAT_DISABLED`.
2. **default off**: legacy is rejected unless the switch is explicitly `on`.
3. **removed**: only `evidence_v1` is accepted, and evidence tools declare the
   envelope as their MCP `outputSchema`.

The current phase is `policy.legacy_response_retirement` in `agent-manifest.json`.

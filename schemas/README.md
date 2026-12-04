# MyIRTeam Schemas

Versioned, agent-neutral JSON contracts shared by all capability servers.

- `evidence-envelope-v1.schema.json` defines evidence identity, target, snapshot,
  status, data, errors, limitations, and provenance. It intentionally has no
  malicious-verdict field; assessment belongs to the calling AI agent.
- `workflow-v1.schema.json` defines machine-readable investigation states,
  transitions, owners, tool references, completion criteria, and prohibited actions.

Evidence tools default to `response_format="evidence_v1"`. The historical
`response_format="legacy"` is being retired:

1. **deprecated** (done): legacy was available; operators could disable it with
   `MYIRTEAM_LEGACY_RESPONSE_FORMAT=off`.
2. **default off** (current): legacy requests are refused before the tool runs,
   with an envelope carrying `LEGACY_RESPONSE_FORMAT_DISABLED`, unless the
   operator sets `MYIRTEAM_LEGACY_RESPONSE_FORMAT=on`. Unset or unrecognised
   values keep legacy off.
3. **removed**: only `evidence_v1` is accepted, and evidence tools declare the
   envelope as their MCP `outputSchema`.

The current phase is `policy.legacy_response_retirement` in `agent-manifest.json`.

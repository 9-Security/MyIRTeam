# MyIRTeam Schemas

Versioned, agent-neutral JSON contracts shared by all capability servers.

- `evidence-envelope-v1.schema.json` defines evidence identity, target, snapshot,
  status, data, errors, limitations, and provenance. It intentionally has no
  malicious-verdict field; assessment belongs to the calling AI agent.
- `workflow-v1.schema.json` defines machine-readable investigation states,
  transitions, owners, tool references, completion criteria, and prohibited actions.

All `local-forensic` and `ir-collect` tools retain their current response shapes by
default. Callers opt into the shared contract with `response_format="evidence_v1"`;
`response_format="evidence_v1"` is the default. Existing integrations can
explicitly request `response_format="legacy"` as a compatibility mode.

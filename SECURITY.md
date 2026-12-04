# Security policy

## Reporting a vulnerability

Please use GitHub private vulnerability reporting or a private security advisory for
security issues in MyIRTeam. Do not attach endpoint evidence, event logs, memory images,
credentials, hostnames, user identifiers, or forensic reports to a public issue.

Public issues are appropriate for documentation and reproducible bugs that use only the
anonymous fixtures included in this repository.

## Evidence safety

For what bounded tool output may reach a language model, client-side file-access
caveats, air-gapped deployment, and local models, see [`PRIVACY.md`](PRIVACY.md).

The repository intentionally excludes `evidence/`, collected archives, reports,
machine-specific MCP configuration, and third-party executables. Contributors must use
synthetic or explicitly anonymized fixtures and stable assertions. Never commit real
incident evidence, even when the repository is private.

The MCP evidence allowlists, SHA-256 checks, read-only analysis contract, and gated live
collection controls are security boundaries. Changes to those controls require focused
tests and explicit review.

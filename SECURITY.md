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

`collect_triage_package` evaluates deployment gates on every call, asks the operator
through MCP elicitation when required, and works on both legacy mid-call elicitation and
2026-07-28 `InputRequiredResult` retries. On 2026-07-28 the server returns the question
with a `request_state` token, and the client retries the call with that token and the
operator's answer in `input_responses`.

- The token is sealed with AES-256-GCM under a per-process key, bound to the ir-collect
  server, the tool name, and a digest of its arguments, and expires after 10 minutes.
  Forged, tampered, expired, or foreign tokens are rejected before collection starts. On
  stdio there is no authenticated caller, so the token is not bound to one; one server
  process serves one client.
- Each token is accepted once (`myirteam_common/mcp_server.py`). A client that retries
  the final round, for example after a timeout during a long collection, gets an error
  instead of a second collection; one operator approval starts at most one collection.
- The answer itself (`input_responses`) is not sealed. As in v1, the approval gate trusts
  the MCP client to relay the operator's answer.
- An `evidence_id` that already has a ZIP or `.sha256` sidecar in the collection
  directory is refused before the operator is asked, so a collection never overwrites
  earlier evidence.
- Ledger coverage: every call that reaches the tool body is sealed, including refusals.
  A call that ends before the body is not: the first round that only asks the question,
  and an answer the SDK rejects as not matching the approval form.

## EZ Tools trust model

EZ Tools installers trust Authenticode signatures from a pinned ZimTech LLC subject,
issuer, and certificate thumbprint, because upstream serves only the newest build.
`Get-AuthenticodeSignature` may contact online revocation or chain-building services;
MyIRTeam does not rely on revocation status for install decisions. If a signing
certificate is compromised or mis-issued, remove it from `signer_thumbprints` and add
it to `revoked_thumbprints` in `external_tools_manifest.json`. Users may add a reviewed
thumbprint with `--trust-thumbprint`; the installer stores those in
`local_pins.json` under `user_trusted_thumbprints` (the recorded `signer_thumbprint` is
informational only).

A **tested build** is the whole tool folder whose digest matches the manifest
`tested_tree_sha256` value maintainers recorded after review. The artifact-forensic MCP
server still checks only the configured executable SHA-256 pin (`tested_build` in server
info means that exe pin matches the tested build's main executable). Run
`python bootstrap_tools.py --verify` to hash the entire installed tree and compare it to
the local pin or manifest `tested_tree_sha256`.

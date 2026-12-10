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

Every workflow declares `response_contract="evidence-envelope-v1"`. A workflow
executor should pass `response_format="evidence_v1"` to every `local-forensic`,
`ir-collect`, or `artifact-forensic` call while preserving the server-returned
snapshot, errors, limitations, and provenance.

## `deep-analysis` UAC branch

Requests that name a Linux, macOS, or other Unix host or UAC collection
(folders, `.tar`, `.tar.gz`, `.tgz`, or ZIP; explicit
`input_kind="unix_collection"`) route to `deep-analysis` and always require
`input_path`. If the user's request is about a Linux, macOS, or other
non-Windows host, never run live triage or collection on this Windows host: if
the resolver returns a live-host workflow (`infection-investigation`,
`event-investigation`, or `file-investigation`), do not execute it; ask for the
collection path and call `myirteam-core/resolve_investigation_intent` again with
`input_kind="unix_collection"`.

- When `input_layout.kind` is `uac` and the IR_Collect engine returns facts, keep
  the engine result: facts, cross-host correlation, the attack-path investigation
  graph, and Guided Hunt apply as for an IR_Collect case.
- Report the `uac` block (operating system, host name, and collection time from
  `collection_claims` as unverified claims from `uac.log`, plus `parse_coverage`)
  and list `not_parsed_by_engine` as a coverage limitation, never as evidence
  that activity did not occur.
- `artifact-forensic` has only Windows parsers and reads only ZIP archives:
  never send a UAC collection (or any input whose layout is `uac`) to the
  raw-artifact route or ZIP enrichment. With no engine, or with no engine facts,
  it stays a coverage limitation, never as evidence of absence. When the engine
  is unavailable there is no `input_layout`: a folder or archive with `uac.log`
  at its top level, or one the user calls a UAC, Linux, or macOS collection, is
  treated as a UAC collection (never sent to the Windows raw-folder route;
  recorded as a coverage limitation). A non-UAC TAR, TAR.GZ, or TGZ archive
  without engine facts is likewise recorded as a coverage limitation, never as
  evidence of absence, and is not sent to the raw route or the ZIP-only
  `artifact-forensic` archive tools. In `mixed` layouts, the UAC part follows
  this branch while `unmarked_subtrees` go to `artifact-forensic`. Every triage
  archive (ZIP, TAR, TAR.GZ, or TGZ, including a `unix_collection` input) must
  pass the same `<archive>.sha256` sidecar check before analysis.
- Correlate Unix fact sources (`UacAuth`, `UacJournalEvent`, account, shell
  history, persistence, process, and network). In auth rows, `Origin` is
  `verified`, `unverified`, or empty (text `auth.log`/`syslog` rows); read
  `Origin` from its column, never from `Details`. Any row whose `Origin` is not
  `verified`, and any row flagged `user_suspicious` or `remote_ambiguous`, is a
  lead only: any local user can forge such rows with `logger`, and a remote
  client can forge a user name. Even `verified` rows are facts to corroborate,
  not verdicts.

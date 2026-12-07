# Changelog

All notable changes to this package are documented here. The ledger record
format has its own version (`ledger_schema_version`, see SPEC.md section 10).

## 0.1.0 — unreleased

First standalone release, extracted from MyIRTeam's evidence ledger.

- A value with a lone surrogate (legal in an NTFS file name) is encoded with
  `ensure_ascii=True` instead of failing, so such a call is still sealed.
  Other values keep their encoding, and existing ledgers verify unchanged.
- `verify` requires `seq` to be an integer: a record whose `seq` is JSON
  `true` or `false` (equal to 1 or 0 in Python) no longer verifies.
- Ledger format `1.0`: hash-chained JSONL session files, `session_start`,
  `tool_call`, and `tool_exception` records. Ledgers written by MyIRTeam
  before the extraction verify unchanged.
- Ledger reference with `prev_record_hash` for external anchors;
  `verify --anchor SEQ:PREV_RECORD_HASH`.
- `audited` decorator for sync and async tools with `before_call` and
  `wrap_result` hooks; an exception from `before_call` is recorded.
  Framework-injected values (an MCP `Context`, or a parameter annotated
  `Annotated[T, Resolve(...)]` for MCP Python SDK v2 resolvers) are not
  recorded as tool arguments. Appends are safe from concurrent threads.
- `ResponseAdapter` protocol and `PlainResponseAdapter`.
- `mcp-ledger` console script and `python -m mcp_evidence_ledger`.

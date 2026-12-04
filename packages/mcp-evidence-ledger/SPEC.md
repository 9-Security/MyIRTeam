# mcp-evidence-ledger — Ledger Format and Verification Specification

Status: format version `1.0` (package version 0.1.0).

This document specifies the on-disk record format, the hash chain, the ledger
reference returned to callers, external anchors, verification, and the threat
model. The key words MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119.

## 1. Purpose and scope

The ledger records that a tool call happened and what the caller received:
tool name, bounded arguments, timing, a status, optional identifiers, and the
SHA-256 of the exact response. It does not store response payloads. Records are
chained by hash so that editing, deleting, or reordering records is detectable,
and responses carry an anchor so that a ledger rewritten with recomputed hashes
is also detectable when the anchor is kept outside the host.

The ledger is chain-of-custody metadata. It does not prove that a tool's output
is correct, that the host was trustworthy, or who operated the tool.

## 2. Files and sessions

- A ledger is a sequence of **session files**. One `Ledger` object owns at most
  one open session file at a time; concurrent processes MUST NOT share a file.
- Path: `<root>/<server_id>/<YYYYMMDD>/<YYYYMMDDTHHMMSSZ>-<pid>-<session suffix>.jsonl`
  (UTC). The file is created with exclusive-create semantics.
- Encoding: one record per line, UTF-8, `\n` line endings, each line the
  canonical JSON of the record (section 3).
- A session file is append-only. Each record is written and `fsync`ed before
  the call returns.

## 3. Canonical JSON and digests

- **Canonical JSON**: `json.dumps(value, sort_keys=True, separators=(",", ":"),
  ensure_ascii=False, default=str)` encoded as UTF-8.
- **`record_hash`**: lowercase hex SHA-256 of the canonical JSON of the record
  with the `record_hash` key removed.
- **`result_sha256`**: lowercase hex SHA-256 of the canonical JSON of the
  response *after* the ledger reference (section 5) was attached, i.e. exactly
  the object returned to the caller before any transport wrapping.

## 4. Records

Every record has:

| Field | Type | Meaning |
|---|---|---|
| `ledger_schema_version` | string | `"1.0"` |
| `type` | string | `session_start`, `tool_call`, or `tool_exception` |
| `session_id` | string | `ledger_<32 hex>`; constant within a file |
| `seq` | integer | 0 for `session_start`, then +1 per record |
| `recorded_at_utc` | string | ISO 8601 UTC time the record was written |
| `prev_hash` | string | `record_hash` of the previous record; 64 zeros for `seq` 0 |
| `record_hash` | string | Section 3 |

`session_start` (seq 0) adds `server_id`, `server_version`, `host`, `pid`,
`platform`, `python_version`, and `rotated_from` (null, or the previous file's
name, session ID, last seq, last record hash, and the reason it was abandoned).

`tool_call` adds `server_id`, `tool` (`<server_id>/<tool name>`), `arguments`
(bounded: strings over 4096 characters are truncated with their length and
SHA-256, lists and objects over 100 items are truncated, nesting over 4 levels
is cut), `started_at_utc`, `duration_ms`, `status`, `evidence_id`,
`snapshot_id`, `result_sha256`, and `result_bytes`.

`tool_exception` adds `server_id`, `tool`, `arguments`, `started_at_utc`,
`duration_ms`, `status` (`"EXCEPTION"`), `exception_type`, and
`exception_message` (at most 2048 characters). It is written when the tool, or
a `before_call` hook, raises; the exception is then re-raised.

## 5. Ledger reference

When the response adapter accepts it, the ledger attaches this object to the
response before hashing:

```json
{"session_id": "...", "seq": 7, "ledger_file": "<file name>", "prev_record_hash": "<64 hex>"}
```

`prev_record_hash` is the `record_hash` of record `seq - 1`: the chain head
before this response's own record. Where it is attached is the adapter's
choice (MyIRTeam uses `provenance.ledger_ref`).

## 6. External anchors

An **anchor** is the pair `(seq, prev_record_hash)` copied from a response's
ledger reference and stored somewhere the ledger host cannot rewrite (a ticket,
a SIEM, a case management system). It commits to record `seq - 1` and,
through the chain, to every record before it.

A chat transcript or report stored only on the same host is not an external
anchor.

## 7. Verification

`verify_ledger_file(path, anchors)` reports `VALID` only if all hold:

1. The file is non-empty and every line is a JSON object; no empty lines.
2. Record `n` (0-based line order) has `seq == n`.
3. Record 0 has `type == "session_start"`; all records share its `session_id`.
4. `prev_hash` of record 0 is 64 zeros; of record `n` it equals the
   `record_hash` of record `n - 1`.
5. Every `record_hash` equals the digest of its record (section 3).
6. For each anchor `(s, h)`: record `s - 1` exists and its `record_hash == h`.

Command line (exit 0 = all VALID, 1 = any INVALID, 2 = usage error):

```text
mcp-ledger verify <ledger.jsonl> [...]
mcp-ledger verify <ledger.jsonl> --anchor SEQ:PREV_RECORD_HASH [--anchor ...]
```

Anchors apply to exactly one file per invocation.

## 8. Failure behaviour

- A ledger write failure MUST NOT block the tool call. The response is returned
  with the adapter's failure marker (`mark_failure`), and any ledger reference
  already attached is removed first.
- A failed append is truncated back to the previous file size. If that
  truncation fails, the session file is abandoned; the next record starts a
  new session file whose `rotated_from` names the abandoned one.
- If the genesis record cannot be written, the empty session file is removed.

## 9. Threat model

Detected:

- Editing, deleting, inserting, or reordering records by a writer that does
  not recompute the chain.
- Rewriting or truncating a ledger **with** a recomputed chain, for every
  record covered by an external anchor.
- A response that does not match its record (`result_sha256`).

Not detected / residual risk:

- Any process that can write the ledger file can rewrite it with a recomputed
  chain; only records covered by an external anchor are protected.
- The last record of a session has no later response to anchor it.
- Records never written (a call that bypassed the decorator, or a disabled
  ledger) leave no trace in the ledger itself.
- Clock values are taken from the host and are not trusted time stamps.

Deployments SHOULD restrict write access to the ledger root to the account that
runs the server and SHOULD copy anchors off the host as part of their reporting.

## 10. Versioning

- `ledger_schema_version` changes only when existing fields change meaning or
  the digest rules change. Adding a field to a record type is a minor change;
  verifiers MUST ignore unknown fields.
- Verifiers of this package version accept format `1.0`.

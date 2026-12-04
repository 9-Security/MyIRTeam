"""mcp-evidence-ledger: a hash-chained audit ledger for tool calls.

Every audited tool call is recorded as one JSON line: tool, bounded arguments,
UTC timing, response status, identifiers, and the SHA-256 of the exact response
returned to the caller. Each record carries the SHA-256 of the previous record,
so deleting, reordering, or editing a record is detectable with
``verify_ledger_file``. A response can carry ``prev_record_hash`` (the chain
head before its own record); kept outside the host, it also detects a ledger
rewritten with recomputed hashes.

This package is self-contained: it imports only the Python standard library
and its own modules (relative imports). The record format and the anchor
semantics are specified in SPEC.md. Response formats and transports are plugged in through
``ResponseAdapter``, ``before_call``, and ``wrap_result``.

Known limits: any process that can write a ledger file can rewrite it with a
recomputed chain, which only an external anchor detects; the last record of a
session has no later response to anchor it. Protect the ledger directory with
operating-system permissions.
"""

from __future__ import annotations

__version__ = "0.1.0"

from .adapters import PlainResponseAdapter, ResponseAdapter, infer_status
from .canonical import (
    GENESIS_PREV_HASH,
    LEDGER_SCHEMA_VERSION,
    MAX_ARGUMENT_ITEMS,
    MAX_ARGUMENT_STRING,
    MAX_ERROR_MESSAGE,
    bound_value,
    canonical_json_bytes,
    record_digest,
    sha256_hex,
    utc_now,
)
from .decorator import audited, bind_arguments
from .ledger import Ledger
from .verify import find_ledger_record, parse_anchor, verify_ledger_file

__all__ = [
    "__version__",
    "GENESIS_PREV_HASH",
    "LEDGER_SCHEMA_VERSION",
    "MAX_ARGUMENT_ITEMS",
    "MAX_ARGUMENT_STRING",
    "MAX_ERROR_MESSAGE",
    "Ledger",
    "PlainResponseAdapter",
    "ResponseAdapter",
    "audited",
    "bind_arguments",
    "bound_value",
    "canonical_json_bytes",
    "find_ledger_record",
    "infer_status",
    "parse_anchor",
    "record_digest",
    "sha256_hex",
    "utc_now",
    "verify_ledger_file",
]

"""Transport helpers: return Evidence Envelopes as MCP structured content.

An Evidence Envelope is returned as a ``CallToolResult`` whose
``structuredContent`` is the envelope object and whose text content is the
same object serialised as JSON (for clients that only read text content).

Tools deliberately do NOT declare an ``outputSchema``: while legacy can still
be re-enabled by the operator, the same tools may serve
``response_format="legacy"`` (plain strings or historical dict shapes), which
could not conform to the envelope schema, and MCP clients reject
structured results that violate a declared schema. The envelope schema is
published as the resource ``myirteam://schemas/evidence-envelope-v1`` instead.
Declaring ``outputSchema`` is planned once the legacy format is retired.

Legacy responses are returned unchanged, so the MCP server serialises them exactly as
before. When the MCP SDK is stubbed out (source-only tests), envelopes are also
returned unchanged.
"""

from __future__ import annotations

import json
from typing import Any


def is_evidence_envelope(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and isinstance(value.get("evidence_id"), str)
        and isinstance(value.get("provenance"), dict)
        and isinstance(value.get("limitations"), list)
        and "status" in value
        and "data" in value
    )


def to_tool_result(response: Any) -> Any:
    """Wrap an Evidence Envelope as CallToolResult with structuredContent."""
    if not is_evidence_envelope(response):
        return response
    try:
        from mcp.types import CallToolResult, TextContent
    except ImportError:
        return response
    # Compact JSON: the same object is also sent as structuredContent.
    text = json.dumps(response, ensure_ascii=False, separators=(",", ":"), default=str)
    # Round-trip through JSON so structuredContent holds only JSON-native values
    # and is byte-for-byte what the ledger digest describes.
    structured = json.loads(json.dumps(response, ensure_ascii=False, default=str))
    return CallToolResult(
        content=[TextContent(type="text", text=text)],
        structured_content=structured,
        is_error=False,
    )

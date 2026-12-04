"""Shared MCP tool annotation profiles.

MCP tool annotations let a client see, before calling a tool, whether it only
reads state or can change the host. The profiles below are the only values the
MyIRTeam servers use. tests/static_validate.py checks that every tool declares
one of them and that the choice agrees with the read_only_tools / gated_tools
classification in agent-manifest.json.

Annotations are hints for MCP clients, not a security boundary. Server-side
gates (deployment flags, explicit acknowledgement, elicitation) remain the
enforcement mechanism for host-changing tools.
"""

from __future__ import annotations

try:
    from mcp.types import ToolAnnotations
except ImportError:  # pragma: no cover - only source-only tests stub the MCP SDK.
    from dataclasses import dataclass

    @dataclass(frozen=True)
    class ToolAnnotations:  # type: ignore[no-redef]
        """Field-compatible stand-in used when the MCP SDK is stubbed out."""

        readOnlyHint: bool | None = None
        destructiveHint: bool | None = None
        idempotentHint: bool | None = None
        openWorldHint: bool | None = None
        title: str | None = None


# Contract/discovery tools: read fixed project files only.
CORE_CONTRACT_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

# Live host triage: read-only, but repeated calls observe changing host state.
LIVE_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=False,
)

# Offline analysis of already-collected, allowlisted evidence. Source evidence
# is never modified; derived output is written only to private work dirs.
OFFLINE_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

# Host-changing live collection. destructiveHint is True on purpose: writing
# output on a suspect host can overwrite unallocated space and slack, which is
# forensically destructive even when no existing file is deleted.
GATED_HOST_CHANGING_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=False,
)

READ_ONLY_PROFILE_NAMES = (
    "CORE_CONTRACT_ANNOTATIONS",
    "LIVE_READ_ONLY_ANNOTATIONS",
    "OFFLINE_READ_ONLY_ANNOTATIONS",
)
GATED_PROFILE_NAMES = ("GATED_HOST_CHANGING_ANNOTATIONS",)

PROFILES = {
    "CORE_CONTRACT_ANNOTATIONS": CORE_CONTRACT_ANNOTATIONS,
    "LIVE_READ_ONLY_ANNOTATIONS": LIVE_READ_ONLY_ANNOTATIONS,
    "OFFLINE_READ_ONLY_ANNOTATIONS": OFFLINE_READ_ONLY_ANNOTATIONS,
    "GATED_HOST_CHANGING_ANNOTATIONS": GATED_HOST_CHANGING_ANNOTATIONS,
}

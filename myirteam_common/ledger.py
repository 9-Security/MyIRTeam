"""MyIRTeam wiring for the hash-chained evidence ledger.

The generic ledger is the ``mcp_evidence_ledger`` package maintained in
``packages/mcp-evidence-ledger`` (standard library only, no MyIRTeam imports;
see its SPEC.md). ``myirteam_common`` puts that in-repository copy on
``sys.path``. This module adds what is specific to MyIRTeam:

- ``EnvelopeAdapter``: Evidence Envelopes carry ``provenance.ledger_ref`` and
  gain a ``LEDGER_WRITE_FAILED`` limitation when a record cannot be written.
- ``EvidenceLedger``: environment configuration (``MYIRTEAM_LEDGER``,
  ``MYIRTEAM_LEDGER_ROOT``) and the default root ``<project>/cases/ledger``.
- ``audited``: refuses a disabled ``response_format="legacy"`` request before
  the tool runs, and returns envelopes as MCP structured content.

Environment:

- ``MYIRTEAM_LEDGER``: ``on`` (default) or ``off``.
- ``MYIRTEAM_LEDGER_ROOT``: ledger directory. Relative paths resolve from the
  project root. Default: ``<project>/cases/ledger``.

The ledger is chain-of-custody metadata written by the server, not a report.

Verification (outside an investigation)::

    python -m myirteam_common.ledger verify <ledger.jsonl> [...]
    python -m myirteam_common.ledger verify <ledger.jsonl> --anchor SEQ:PREV_RECORD_HASH
"""

from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Any, Callable

from myirteam_common.evidence import (
    is_disabled_legacy_request,
    is_unsupported_response_format,
    legacy_disabled_envelope,
    unsupported_response_format_envelope,
)
from mcp_evidence_ledger import (
    GENESIS_PREV_HASH,
    LEDGER_SCHEMA_VERSION,
    MAX_ARGUMENT_ITEMS,
    MAX_ARGUMENT_STRING,
    MAX_ERROR_MESSAGE,
    Ledger,
    bound_value,
    canonical_json_bytes,
    find_ledger_record,
    infer_status,
    parse_anchor,
    record_digest,
    sha256_hex,
    utc_now,
    verify_ledger_file,
)
from mcp_evidence_ledger import audited as _core_audited
from mcp_evidence_ledger.cli import main as _cli_main
from myirteam_common.transport import is_evidence_envelope, to_tool_result


ENV_LEDGER_MODE = "MYIRTEAM_LEDGER"
ENV_LEDGER_ROOT = "MYIRTEAM_LEDGER_ROOT"
DEFAULT_LEDGER_RELATIVE_ROOT = Path("cases") / "ledger"
PROJECT_ROOT = Path(__file__).resolve().parent.parent
CLI_PROGRAM = "python -m myirteam_common.ledger"

__all__ = [
    "DEFAULT_LEDGER_RELATIVE_ROOT",
    "ENV_LEDGER_MODE",
    "ENV_LEDGER_ROOT",
    "GENESIS_PREV_HASH",
    "LEDGER_SCHEMA_VERSION",
    "MAX_ARGUMENT_ITEMS",
    "MAX_ARGUMENT_STRING",
    "MAX_ERROR_MESSAGE",
    "EnvelopeAdapter",
    "EvidenceLedger",
    "audited",
    "bound_value",
    "canonical_json_bytes",
    "find_ledger_record",
    "parse_anchor",
    "record_digest",
    "sha256_hex",
    "utc_now",
    "verify_ledger_file",
]


class EnvelopeAdapter:
    """Ledger adapter for MyIRTeam Evidence Envelopes."""

    def attach_ref(self, response: Any, ref: dict[str, Any]) -> bool:
        if not is_evidence_envelope(response):
            return False
        response["provenance"]["ledger_ref"] = dict(ref)
        return True

    def detach_ref(self, response: Any) -> None:
        if is_evidence_envelope(response):
            response["provenance"].pop("ledger_ref", None)

    def describe(self, response: Any) -> dict[str, Any]:
        if is_evidence_envelope(response):
            return {
                "status": str(response.get("status") or "UNKNOWN"),
                "evidence_id": response.get("evidence_id"),
                "snapshot_id": response.get("snapshot_id"),
            }
        return {"status": infer_status(response), "evidence_id": None, "snapshot_id": None}

    def mark_failure(self, response: Any, message: str) -> Any:
        if is_evidence_envelope(response):
            response["limitations"].append(
                {
                    "code": "LEDGER_WRITE_FAILED",
                    "message": message,
                    "impact": (
                        "This response has no chain-of-custody ledger record; "
                        "record the gap in the investigation report."
                    ),
                }
            )
        return response


def _ledger_enabled_from_env() -> bool:
    raw = os.environ.get(ENV_LEDGER_MODE, "on").strip().lower()
    return raw not in {"0", "off", "false", "no", "disabled"}


def _ledger_root_from_env(project_root: Path) -> Path:
    raw = os.environ.get(ENV_LEDGER_ROOT, "").strip()
    candidate = Path(raw) if raw else DEFAULT_LEDGER_RELATIVE_ROOT
    if not candidate.is_absolute():
        candidate = project_root / candidate
    return candidate.resolve()


class EvidenceLedger(Ledger):
    """Ledger configured from MyIRTeam environment variables, for Evidence Envelopes."""

    def __init__(
        self,
        server_id: str,
        server_version: str | None = None,
        *,
        root: Path | None = None,
        enabled: bool | None = None,
        project_root: Path = PROJECT_ROOT,
    ) -> None:
        super().__init__(
            server_id,
            server_version,
            root=root if root is not None else _ledger_root_from_env(project_root),
            enabled=_ledger_enabled_from_env() if enabled is None else enabled,
            adapter=EnvelopeAdapter(),
        )


def _response_format_refusal(
    ledger: Ledger, tool_name: str, arguments: dict[str, Any]
) -> dict[str, Any] | None:
    """Refuse an unusable response_format before the tool runs.

    An unknown format, or legacy while legacy is disabled, would only be
    rejected after the tool had collected; refusing first means no host or
    evidence access happens for a request whose result would be discarded.
    """
    if "response_format" not in arguments:
        return None
    response_format = arguments["response_format"]
    tool = f"{ledger.server_id}/{tool_name}"
    if is_unsupported_response_format(response_format):
        return unsupported_response_format_envelope(tool=tool, response_format=response_format)
    if is_disabled_legacy_request(response_format):
        return legacy_disabled_envelope(tool=tool)
    return None


def audited(ledger: Ledger) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Seal every call of an MCP tool into ``ledger`` (MyIRTeam policy).

    After sealing, Evidence Envelopes are returned as MCP structured content
    (see ``myirteam_common.transport``); the ledger ``result_sha256`` is the
    SHA-256 of the canonical JSON of that structured content.

    A ``response_format="legacy"`` request is refused before the tool runs
    unless the operator explicitly enabled legacy output
    (``MYIRTEAM_LEGACY_RESPONSE_FORMAT=on``); the refusal is sealed like any
    other call. An unknown ``response_format`` is refused the same way, with
    ``UNSUPPORTED_RESPONSE_FORMAT``.

    Apply it below ``@mcp.tool(...)`` so the MCP server registers the audited wrapper.
    """
    return _core_audited(ledger, before_call=_response_format_refusal, wrap_result=to_tool_result)


def _main(argv: list[str]) -> int:
    return _cli_main(argv, program=CLI_PROGRAM)


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))

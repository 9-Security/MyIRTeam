"""Evidence Envelope v1 helpers.

The helpers are intentionally dependency-free so every MCP server can use the
same response contract. Evidence Envelope v1 is the safe default; callers that
still require the historical shape can explicitly request response_format="legacy".

The legacy format is being retired and is off by default: legacy requests fail
closed with an Evidence Envelope carrying LEGACY_RESPONSE_FORMAT_DISABLED, and
the tool is not run. Operators with an integration that still needs it can
re-enable it temporarily with MYIRTEAM_LEGACY_RESPONSE_FORMAT=on until removal.

An unknown response_format also fails closed before the tool runs, with an
Evidence Envelope carrying UNSUPPORTED_RESPONSE_FORMAT and the allowed values.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import logging
import os
from typing import Any
import uuid


EVIDENCE_SCHEMA_VERSION = "1.0"
LEGACY_RESPONSE_FORMAT = "legacy"
EVIDENCE_RESPONSE_FORMAT = "evidence_v1"
ALLOWED_RESPONSE_FORMATS = (LEGACY_RESPONSE_FORMAT, EVIDENCE_RESPONSE_FORMAT)
MAX_TARGET_IDENTIFIER_LENGTH = 2048
ENV_LEGACY_RESPONSE_FORMAT = "MYIRTEAM_LEGACY_RESPONSE_FORMAT"
LEGACY_DISABLED_CODE = "LEGACY_RESPONSE_FORMAT_DISABLED"
UNSUPPORTED_FORMAT_CODE = "UNSUPPORTED_RESPONSE_FORMAT"
# How much of an unsupported value is echoed back (it is caller-controlled).
MAX_ECHOED_FORMAT_LENGTH = 64
# Envelope messages (errors and limitations) are capped at the schema's maxLength;
# their text can come from evidence (tool stderr, report fields).
MAX_MESSAGE_LENGTH = 4000
MAX_PROVENANCE_TEXT_LENGTH = 512
# Only these producers report on the analyst's own host, so only their 'host'
# field may degrade the envelope. Elsewhere 'host' comes from evidence.
HOST_CONTEXT_PRODUCERS = frozenset({"local-forensic"})
# Retirement phase "default_off": legacy is refused unless explicitly enabled.
# static_validate keeps this in step with policy.legacy_response_retirement.
LEGACY_RESPONSE_FORMAT_DEFAULT = "off"
_LEGACY_ENABLED_VALUES = frozenset({"on", "1", "true", "yes", "enabled"})


_LEGACY_DISABLED_VALUES = frozenset({"off", "0", "false", "no", "disabled"})
_LOGGER = logging.getLogger("myirteam.evidence")
_legacy_enabled_warning_logged = False


def legacy_response_format_enabled() -> bool:
    """True only when the operator explicitly enabled legacy output.

    Unset, empty, or unrecognised values keep legacy disabled (fail closed).
    """
    value = os.environ.get(ENV_LEGACY_RESPONSE_FORMAT, LEGACY_RESPONSE_FORMAT_DEFAULT)
    return value.strip().lower() in _LEGACY_ENABLED_VALUES


def _legacy_switch_explanation() -> str:
    """Why legacy is refused, naming an unrecognised switch value if one was set."""
    raw = os.environ.get(ENV_LEGACY_RESPONSE_FORMAT)
    value = "" if raw is None else raw.strip().lower()
    if value and value not in _LEGACY_DISABLED_VALUES:
        accepted = "/".join(sorted(_LEGACY_ENABLED_VALUES))
        return (
            f"{ENV_LEGACY_RESPONSE_FORMAT}={raw!r} is not a recognised value and keeps "
            f"legacy off; accepted enabling values: {accepted}"
        )
    return f"off by default; {ENV_LEGACY_RESPONSE_FORMAT}=on re-enables it until removal"


def _warn_legacy_enabled_once() -> None:
    """Log once per process that the temporary legacy switch is in use (stderr only)."""
    global _legacy_enabled_warning_logged
    if _legacy_enabled_warning_logged:
        return
    _legacy_enabled_warning_logged = True
    _LOGGER.warning(
        'response_format="legacy" is being served because %s is on. Legacy output is '
        "retired and will be removed; migrate integrations to evidence_v1.",
        ENV_LEGACY_RESPONSE_FORMAT,
    )


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_response_format(value: str | None) -> str | None:
    # None, empty, and blank all mean the default format.
    normalized = str(value or "").strip().lower() or EVIDENCE_RESPONSE_FORMAT
    return normalized if normalized in ALLOWED_RESPONSE_FORMATS else None


def _message(code: str, message: Any, impact: str | None = None) -> dict[str, Any]:
    row: dict[str, Any] = {
        "code": str(code or "UNSPECIFIED"),
        "message": _bounded_text(message or "No details were returned.", MAX_MESSAGE_LENGTH),
    }
    if impact:
        row["impact"] = _bounded_text(impact, MAX_MESSAGE_LENGTH)
    return row


def _bounded_text(value: Any, limit: int) -> str:
    """Shorten text past ``limit`` characters, marking the cut and its full length."""
    text = str(value)
    if len(text) <= limit:
        return text
    suffix = f"...[TRUNCATED {len(text)} chars]"
    return text[: max(limit - len(suffix), 0)] + suffix


def _bounded_identifier(value: Any) -> str:
    text = str(value or "unspecified").strip() or "unspecified"
    if len(text) <= MAX_TARGET_IDENTIFIER_LENGTH:
        return text
    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
    suffix = f"...[TRUNCATED sha256={digest}]"
    return text[: MAX_TARGET_IDENTIFIER_LENGTH - len(suffix)] + suffix


def _top_level_note(data: Any) -> list[dict[str, Any]]:
    if not isinstance(data, dict):
        return []
    note = data.get("note")
    if isinstance(note, str) and note.strip():
        return [_message("TOOL_NOTE", note.strip())]
    return []


def is_error_text(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    lowered = value.strip().lower()
    return lowered.startswith("error:") or lowered.startswith("file not found:")


def _nested_failure(value: Any) -> str | None:
    if is_error_text(value):
        return str(value).strip()
    if not isinstance(value, dict):
        return None
    if value.get("error"):
        return str(value.get("error"))
    if str(value.get("status") or "").upper() in {"FAILED", "ERROR"}:
        return str(value.get("error") or value.get("message") or value.get("status"))
    return None


def not_elevated_message() -> dict[str, Any]:
    return _message(
        "NOT_ELEVATED",
        "The server does not run as administrator. Windows can leave out rows or values, such as "
        "scheduled tasks, the DNS cache, and paths and open handles of other accounts' processes, without an error.",
        "Missing rows are not evidence of absence; run the MCP client as administrator for full coverage.",
    )


def no_matching_handles_message() -> dict[str, Any]:
    return _message(
        "NO_MATCHING_HANDLES",
        "Handle found no match. It gives the same answer for a process that does not exist or that it cannot "
        "open. A name without a folder is not compared with short 8.3 names.",
        "This does not prove that no process has the object open.",
    )


def infer_status_and_messages(
    data: Any, tool: str | None = None
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    """Infer transport status without making a security assessment.

    A failure in ``data["host"]`` degrades the result only for a producer in
    HOST_CONTEXT_PRODUCERS (``tool`` is ``producer/tool_name``): in ir-collect
    output, ``host`` is copied from an engine summary or an ingested report.
    """
    errors: list[dict[str, Any]] = []
    limitations = _top_level_note(data)

    if isinstance(data, str):
        stripped = data.strip()
        if is_error_text(stripped):
            errors.append(_message("TOOL_ERROR", stripped))
            return "FAILED", errors, limitations
        return "SUCCESS", errors, limitations

    if not isinstance(data, dict):
        return "SUCCESS", errors, limitations

    if data.get("error"):
        errors.append(_message("TOOL_ERROR", data.get("error")))
        details = data.get("details")
        if details:
            errors.append(_message("TOOL_ERROR_DETAILS", details))
        return "FAILED", errors, limitations

    explicit = str(data.get("status") or "").upper()
    if explicit in {"FAILED", "ERROR"}:
        errors.append(_message("TOOL_STATUS_FAILED", data.get("message") or explicit))
        return "FAILED", errors, limitations
    degraded = explicit in {"DEGRADED", "PARTIAL"}

    nested = data.get("result")
    if isinstance(nested, dict):
        if nested.get("error"):
            errors.append(_message("NESTED_TOOL_ERROR", nested.get("error")))
            degraded = True
        nested_status = str(nested.get("status") or "").upper()
        if nested_status in {"FAILED", "ERROR"}:
            errors.append(_message("NESTED_TOOL_STATUS_FAILED", nested.get("error") or nested_status))
            degraded = True

        nested_limitations = nested.get("errors")
        if isinstance(nested_limitations, list) and nested_limitations:
            limitations.append(
                _message(
                    "NESTED_TOOL_LIMITATION",
                    "; ".join(str(item) for item in nested_limitations[:10]),
                    "One or more bounded evidence sources were unavailable.",
                )
            )
            degraded = True

    producer = (tool or "").split("/", 1)[0]
    if producer == "ir-collect":
        provenance = data.get("provenance")
        exit_code = provenance.get("exit_code") if isinstance(provenance, dict) else None
        if isinstance(exit_code, int) and not isinstance(exit_code, bool) and exit_code != 0:
            errors.append(_message("ENGINE_EXIT_CODE", f"IR_Collect returned exit code {exit_code}."))
            degraded = True
        warnings = data.get("load_warnings")
        if warnings:
            warnings = warnings if isinstance(warnings, list) else [warnings]
            limitations.append(_message("ENGINE_LOAD_WARNINGS", "; ".join(
                _bounded_text(item, 500) for item in warnings[:10]
            ), "Engine evidence coverage may be incomplete; see data.load_warnings."))
            degraded = True
    if producer == "local-forensic":
        if data.get("not_elevated"):
            limitations.append(not_elevated_message())
        for result in (data, nested, data.get("host")):
            if not isinstance(result, dict):
                continue
            if result.get("truncated"):
                limitations.append(_message("LIST_TRUNCATED", "A live evidence list was truncated; see total counts."))
                degraded = True
            if result.get("errors"):
                limitations.append(_message("LIVE_QUERY_ERRORS", str(result["errors"]), "Live evidence coverage is incomplete."))
                degraded = True
    if data.get("shape_warnings") or data.get("shaping_limits"):
        limitations.append(
            _message(
                "INPUT_FIELDS_NOT_USED",
                "Some input fields had unexpected types or were left out while shaping; "
                "see data.shape_warnings and data.shaping_limits.",
                "Returned results may be incomplete.",
            )
        )
        degraded = True
    budget = data.get("response_budget")
    if isinstance(budget, dict):
        limitations.append(
            _message(
                "RESPONSE_BUDGET_TRUNCATED",
                "The response was cut to fit its size budget; see data.response_budget.",
                "Some returned items or values are incomplete.",
            )
        )
        degraded = True
    host_failure = _nested_failure(data.get("host")) if producer in HOST_CONTEXT_PRODUCERS else None
    if host_failure:
        errors.append(_message("HOST_CONTEXT_FAILURE", host_failure))
        degraded = True

    result_rows = data.get("results")
    if isinstance(result_rows, list):
        failed_rows = 0
        limited_rows = 0
        for row in result_rows:
            if not isinstance(row, dict):
                continue
            if _nested_failure(row.get("result")):
                failed_rows += 1
            if row.get("module_error"):
                limited_rows += 1
        if failed_rows:
            errors.append(
                _message(
                    "PARTIAL_RESULT_FAILURE",
                    f"{failed_rows} bounded result row(s) failed.",
                    "Evidence coverage is incomplete.",
                )
            )
            degraded = True
        if limited_rows:
            limitations.append(
                _message(
                    "PARTIAL_MODULE_ENUMERATION",
                    f"{limited_rows} process module result(s) were incomplete.",
                    "Loaded-module coverage is incomplete.",
                )
            )
            degraded = True
    queries = data.get("queries")
    if isinstance(queries, list):
        failed_queries = 0
        for query in queries:
            if not isinstance(query, dict):
                continue
            result = query.get("result")
            if isinstance(result, dict) and (
                result.get("error") or str(result.get("status") or "").upper() in {"FAILED", "ERROR"}
            ):
                failed_queries += 1
        if failed_queries:
            errors.append(
                _message(
                    "PARTIAL_QUERY_FAILURE",
                    f"{failed_queries} bounded sub-query or channel request(s) failed.",
                    "Evidence coverage is incomplete.",
                )
            )
            degraded = True

    return ("DEGRADED" if degraded else "SUCCESS"), errors, limitations


def _provenance_from_data(tool: str, data: Any) -> dict[str, Any]:
    provenance: dict[str, Any] = {"producer": tool.split("/", 1)[0] if "/" in tool else tool}
    if not isinstance(data, dict):
        return provenance

    source_provenance = data.get("provenance")
    if isinstance(source_provenance, dict):
        for key in (
            "tool_name",
            "tool_version",
            "evidence_digest",
            "source_folder",
            "source_folders",
            "source_zip",
            "source_report",
            "analyzed_copy",
            "exit_code",
        ):
            if key in source_provenance:
                provenance[key] = source_provenance[key]
        if source_provenance.get("ingested") is True:
            provenance["ingested"] = True
        claims = source_provenance.get("report_claims")
        if isinstance(claims, dict):
            provenance["report_claims"] = {
                _bounded_text(key, 64): (
                    value
                    if value is None or isinstance(value, (bool, int, float))
                    else _bounded_text(value, MAX_PROVENANCE_TEXT_LENGTH)
                )
                for key, value in list(claims.items())[:10]
            }

    if "tool_version" not in provenance and data.get("tool_version") is not None:
        provenance["tool_version"] = data.get("tool_version")
    if "evidence_digest" not in provenance and data.get("evidence_digest") is not None:
        provenance["evidence_digest"] = data.get("evidence_digest")
    return _schema_safe_provenance(provenance)


def _schema_safe_provenance(provenance: dict[str, Any]) -> dict[str, Any]:
    """Keep provenance within the envelope schema: typed, bounded text."""
    for key in ("tool_name", "tool_version", "evidence_digest", "source_report", "source_zip", "source_folder"):
        value = provenance.get(key)
        if value is not None:
            provenance[key] = _bounded_text(value, MAX_PROVENANCE_TEXT_LENGTH)
    folders = provenance.get("source_folders")
    if folders is not None:
        listed = folders if isinstance(folders, list) else [folders]
        provenance["source_folders"] = [_bounded_text(item, MAX_PROVENANCE_TEXT_LENGTH) for item in listed[:20]]
    if "analyzed_copy" in provenance and not isinstance(provenance["analyzed_copy"], (bool, type(None))):
        provenance["analyzed_copy"] = None
    exit_code = provenance.get("exit_code")
    if exit_code is not None and (isinstance(exit_code, bool) or not isinstance(exit_code, int)):
        provenance["exit_code"] = None
    return provenance


def build_evidence_envelope(
    *,
    tool: str,
    target_type: str,
    target_identifier: Any,
    data: Any,
    snapshot_id: str | None = None,
    collected_at_utc: str | None = None,
    status: str | None = None,
    errors: list[dict[str, Any]] | None = None,
    limitations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    inferred_status, inferred_errors, inferred_limitations = infer_status_and_messages(data, tool)
    effective_status = str(status or inferred_status).upper()
    if effective_status not in {"SUCCESS", "DEGRADED", "FAILED"}:
        effective_status = inferred_status

    if not collected_at_utc and isinstance(data, dict):
        candidate = data.get("collected_at_utc")
        if isinstance(candidate, str) and candidate.strip():
            collected_at_utc = candidate

    return {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "evidence_id": "ev_" + uuid.uuid4().hex,
        "tool": tool,
        "target": {
            "type": target_type,
            "identifier": _bounded_identifier(target_identifier),
        },
        "collected_at_utc": collected_at_utc or utc_now(),
        "snapshot_id": str(snapshot_id or ("snap_" + uuid.uuid4().hex)),
        "status": effective_status,
        "data": data,
        "errors": [*(errors or []), *inferred_errors],
        "limitations": [*(limitations or []), *inferred_limitations],
        "provenance": _provenance_from_data(tool, data),
    }


def is_disabled_legacy_request(response_format: Any) -> bool:
    """True when the caller asked for legacy output and the operator disabled it."""
    return (
        normalize_response_format(None if response_format is None else str(response_format))
        == LEGACY_RESPONSE_FORMAT
        and not legacy_response_format_enabled()
    )


def legacy_disabled_envelope(
    *,
    tool: str,
    target_type: str = "project_contract",
    target_identifier: Any = "response_format=legacy",
    snapshot_id: str | None = None,
) -> dict[str, Any]:
    """Fail-closed refusal for a legacy request while legacy output is disabled."""
    return build_evidence_envelope(
        tool=tool,
        target_type=target_type,
        target_identifier=target_identifier,
        data={
            "error": (
                f'response_format="legacy" is disabled on this server '
                f"({_legacy_switch_explanation()}). "
                'Use response_format="evidence_v1". The tool was not run.'
            ),
            "code": LEGACY_DISABLED_CODE,
        },
        snapshot_id=snapshot_id,
    )


def is_unsupported_response_format(response_format: Any) -> bool:
    """True when response_format names no supported format (None means the default)."""
    return normalize_response_format(None if response_format is None else str(response_format)) is None


def unsupported_response_format_envelope(
    *,
    tool: str,
    response_format: Any,
    target_type: str = "project_contract",
    target_identifier: Any = "response_format",
    snapshot_id: str | None = None,
) -> dict[str, Any]:
    """Fail-closed refusal for a response_format that names no supported format."""
    echoed = repr(response_format)
    if len(echoed) > MAX_ECHOED_FORMAT_LENGTH:
        echoed = echoed[:MAX_ECHOED_FORMAT_LENGTH] + "...[TRUNCATED]"
    return build_evidence_envelope(
        tool=tool,
        target_type=target_type,
        target_identifier=target_identifier,
        data={
            "error": (
                f"Unsupported response_format: {echoed}. "
                'Use response_format="evidence_v1". The tool was not run.'
            ),
            "code": UNSUPPORTED_FORMAT_CODE,
            "allowed_response_formats": list(ALLOWED_RESPONSE_FORMATS),
        },
        snapshot_id=snapshot_id,
    )


def format_tool_response(
    response_format: str | None,
    *,
    tool: str,
    target_type: str,
    target_identifier: Any,
    data: Any,
    snapshot_id: str | None = None,
) -> Any:
    normalized = normalize_response_format(response_format)
    if normalized is None:
        # Defence in depth: audited tools refuse before running (see ledger.audited).
        return unsupported_response_format_envelope(
            tool=tool,
            response_format=response_format,
            target_type=target_type,
            target_identifier=target_identifier,
            snapshot_id=snapshot_id,
        )
    if normalized == LEGACY_RESPONSE_FORMAT:
        if legacy_response_format_enabled():
            _warn_legacy_enabled_once()
            return data
        # Defence in depth: audited tools refuse before running (see ledger.audited).
        return legacy_disabled_envelope(
            tool=tool,
            target_type=target_type,
            target_identifier=target_identifier,
            snapshot_id=snapshot_id,
        )
    return build_evidence_envelope(
        tool=tool,
        target_type=target_type,
        target_identifier=target_identifier,
        data=data,
        snapshot_id=snapshot_id,
    )

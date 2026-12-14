from __future__ import annotations

from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from myirteam_common.evidence import (
    EVIDENCE_RESPONSE_FORMAT,
    MAX_TARGET_IDENTIFIER_LENGTH,
    build_evidence_envelope,
    format_tool_response,
    infer_status_and_messages,
)


def main() -> None:
    import os

    for data, code in (
        ({"provenance": {"exit_code": 2}}, "ENGINE_EXIT_CODE"),
        ({"load_warnings": ["One event log was not read."]}, "ENGINE_LOAD_WARNINGS"),
        ({"load_warnings": ["Notice " * 1000] * 100}, "ENGINE_LOAD_WARNINGS"),
    ):
        status, errors, limitations = infer_status_and_messages(data, "ir-collect/analyze_artifact_folder")
        assert status == "DEGRADED"
        assert any(item["code"] == code for item in errors + limitations)
        assert all(len(item["message"]) <= 4000 for item in errors + limitations)
    assert infer_status_and_messages({"provenance": {"exit_code": 0}}, "ir-collect/analyze_artifact_folder")[0] == "SUCCESS"

    # Legacy is off by default (retirement phase default_off); with the switch
    # explicitly on, the historical object is returned unchanged.
    legacy = {"value": 1}
    previous_switch = os.environ.get("MYIRTEAM_LEGACY_RESPONSE_FORMAT")
    os.environ["MYIRTEAM_LEGACY_RESPONSE_FORMAT"] = "on"
    try:
        assert format_tool_response(
            "legacy",
            tool="local-forensic/example",
            target_type="live_host",
            target_identifier="HOST1",
            data=legacy,
        ) is legacy
    finally:
        if previous_switch is None:
            os.environ.pop("MYIRTEAM_LEGACY_RESPONSE_FORMAT", None)
        else:
            os.environ["MYIRTEAM_LEGACY_RESPONSE_FORMAT"] = previous_switch

    default_envelope = format_tool_response(
        None,
        tool="local-forensic/example",
        target_type="live_host",
        target_identifier="HOST1",
        data={"value": 1},
    )
    assert default_envelope["status"] == "SUCCESS"
    assert default_envelope["data"] == {"value": 1}

    envelope = format_tool_response(
        EVIDENCE_RESPONSE_FORMAT,
        tool="local-forensic/example",
        target_type="live_host",
        target_identifier="HOST1",
        data={"schema_version": "1.0", "collected_at_utc": "2026-07-21T00:00:00+00:00"},
        snapshot_id="snapshot-1",
    )
    assert envelope["schema_version"] == "1.0"
    assert envelope["status"] == "SUCCESS"
    assert envelope["snapshot_id"] == "snapshot-1"
    assert envelope["target"] == {"type": "live_host", "identifier": "HOST1"}
    assert envelope["provenance"]["producer"] == "local-forensic"

    failed = build_evidence_envelope(
        tool="local-forensic/example",
        target_type="live_file",
        target_identifier="C:/missing.exe",
        data={"error": "file is unavailable", "details": "Access denied"},
    )
    assert failed["status"] == "FAILED"
    assert {item["code"] for item in failed["errors"]} == {"TOOL_ERROR", "TOOL_ERROR_DETAILS"}

    status, errors, _limitations = infer_status_and_messages(
        {"queries": [{"result": {"status": "FAILED", "error": "channel missing"}}]}
    )
    assert status == "DEGRADED"
    assert errors[0]["code"] == "PARTIAL_QUERY_FAILURE"

    batch_status, batch_errors, _ = infer_status_and_messages(
        {
            "results": [
                {"requested_path": "good.exe", "result": "ok"},
                {"requested_path": "missing.exe", "result": "File not found: missing.exe"},
            ]
        }
    )
    assert batch_status == "DEGRADED"
    assert batch_errors[0]["code"] == "PARTIAL_RESULT_FAILURE"

    context_status, context_errors, context_limitations = infer_status_and_messages(
        {"result": {"errors": ["Get-MpComputerStatus: unavailable"]}}
    )
    assert context_status == "DEGRADED"
    assert context_errors == []
    assert context_limitations[0]["code"] == "NESTED_TOOL_LIMITATION"

    offline = build_evidence_envelope(
        tool="ir-collect/analyze_artifact_folder",
        target_type="artifact_folder",
        target_identifier="evidence/HOST1",
        data={
            "provenance": {
                "tool_version": "0.24.2",
                "evidence_digest": "abc",
                "analyzed_copy": True,
            }
        },
    )
    assert offline["provenance"]["tool_version"] == "0.24.2"
    assert offline["provenance"]["evidence_digest"] == "abc"
    assert offline["provenance"]["analyzed_copy"] is True

    long_target = "x" * 3000
    bounded = build_evidence_envelope(
        tool="ir-collect/correlate_hosts",
        target_type="multi_host_artifacts",
        target_identifier=long_target,
        data={},
    )
    assert len(bounded["target"]["identifier"]) <= MAX_TARGET_IDENTIFIER_LENGTH
    assert "TRUNCATED sha256=" in bounded["target"]["identifier"]

    invalid = format_tool_response(
        "xml",
        tool="local-forensic/example",
        target_type="live_host",
        target_identifier="HOST1",
        data={},
    )
    assert invalid["status"] == "FAILED" and invalid["data"]["code"] == "UNSUPPORTED_RESPONSE_FORMAT"
    assert invalid["data"]["allowed_response_formats"] == ["legacy", "evidence_v1"]
    assert "'xml'" in invalid["data"]["error"]
    long_invalid = format_tool_response(
        "x" * 10_000, tool="t/x", target_type="live_host", target_identifier="H", data={}
    )
    assert "[TRUNCATED]" in long_invalid["data"]["error"] and len(long_invalid["data"]["error"]) < 300

    previous = os.environ.get("MYIRTEAM_LEGACY_RESPONSE_FORMAT")
    try:
        # Phase default_off: unset, empty, and unrecognised values refuse legacy.
        for value in (None, "", "maybe"):
            if value is None:
                os.environ.pop("MYIRTEAM_LEGACY_RESPONSE_FORMAT", None)
            else:
                os.environ["MYIRTEAM_LEGACY_RESPONSE_FORMAT"] = value
            default_refused = format_tool_response(
                "legacy", tool="t/x", target_type="live_host", target_identifier="H", data="raw"
            )
            assert default_refused["data"]["code"] == "LEGACY_RESPONSE_FORMAT_DISABLED", value
            error_text = default_refused["data"]["error"]
            if value == "maybe":
                assert "'maybe' is not a recognised value" in error_text, error_text
                assert "on/" in error_text or "/on" in error_text, error_text
            else:
                assert "MYIRTEAM_LEGACY_RESPONSE_FORMAT=on" in error_text, error_text

        # Serving legacy logs a one-time retirement warning (stderr via logging).
        import logging

        import myirteam_common.evidence as evidence_module

        records: list[logging.LogRecord] = []
        handler = logging.Handler()
        handler.emit = records.append  # type: ignore[method-assign]
        logger = logging.getLogger("myirteam.evidence")
        logger.addHandler(handler)
        evidence_module._legacy_enabled_warning_logged = False
        try:
            os.environ["MYIRTEAM_LEGACY_RESPONSE_FORMAT"] = "on"
            for _ in range(2):
                format_tool_response(
                    "legacy", tool="t/x", target_type="live_host", target_identifier="H", data="raw"
                )
        finally:
            logger.removeHandler(handler)
        assert len(records) == 1 and records[0].levelno == logging.WARNING, records
        assert "migrate integrations to evidence_v1" in records[0].getMessage()

        os.environ["MYIRTEAM_LEGACY_RESPONSE_FORMAT"] = " ON "
        assert format_tool_response(
            "legacy", tool="t/x", target_type="live_host", target_identifier="H", data="raw"
        ) == "raw"
        os.environ["MYIRTEAM_LEGACY_RESPONSE_FORMAT"] = "off"
        refused = format_tool_response(
            "legacy", tool="t/x", target_type="live_host", target_identifier="H", data="raw"
        )
        assert refused["status"] == "FAILED", refused
        assert refused["data"]["code"] == "LEGACY_RESPONSE_FORMAT_DISABLED"
        assert format_tool_response(
            "evidence_v1", tool="t/x", target_type="live_host", target_identifier="H", data="raw"
        )["status"] == "SUCCESS", "evidence_v1 is unaffected by the legacy switch"
    finally:
        if previous is None:
            os.environ.pop("MYIRTEAM_LEGACY_RESPONSE_FORMAT", None)
        else:
            os.environ["MYIRTEAM_LEGACY_RESPONSE_FORMAT"] = previous

    check_static_retirement_guard()
    print("Evidence Envelope helper tests passed.")


def check_static_retirement_guard() -> None:
    """static_validate must reject a manifest phase that disagrees with the code default."""
    import importlib.util
    import json

    spec = importlib.util.spec_from_file_location(
        "static_validate_for_test", ROOT / "tests" / "static_validate.py"
    )
    assert spec and spec.loader
    validator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(validator)
    policy = json.loads((ROOT / "agent-manifest.json").read_text(encoding="utf-8"))["policy"]
    constants = validator.string_constants(ROOT / "myirteam_common" / "evidence.py")
    validator.check_legacy_retirement(policy, constants)  # the shipped pair agrees

    for status, default in (("deprecated", "off"), ("default_off", "on"), ("removed", "on")):
        drifted_policy = json.loads(json.dumps(policy))
        drifted_policy["legacy_response_retirement"]["status"] = status
        drifted_policy["legacy_response_available"] = status != "removed"
        try:
            validator.check_legacy_retirement(
                drifted_policy, {**constants, "LEGACY_RESPONSE_FORMAT_DEFAULT": default}
            )
        except AssertionError as exc:
            assert "LEGACY_RESPONSE_FORMAT_DEFAULT" in str(exc), exc
        else:
            raise AssertionError(f"phase {status!r} with default {default!r} was accepted")


if __name__ == "__main__":
    main()

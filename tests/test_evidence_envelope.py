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
    assert "error" in invalid and invalid["allowed_response_formats"] == ["legacy", "evidence_v1"]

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
            assert "MYIRTEAM_LEGACY_RESPONSE_FORMAT=on" in default_refused["data"]["error"]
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

    print("Evidence Envelope helper tests passed.")


if __name__ == "__main__":
    main()

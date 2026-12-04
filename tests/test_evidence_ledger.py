"""Source-only tests for the hash-chained evidence ledger (no MCP SDK needed)."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from myirteam_common.evidence import build_evidence_envelope  # noqa: E402
from myirteam_common.ledger import (  # noqa: E402
    GENESIS_PREV_HASH,
    MAX_ARGUMENT_STRING,
    EvidenceLedger,
    audited,
    canonical_json_bytes,
    _main,
    find_ledger_record,
    parse_anchor,
    record_digest,
    verify_ledger_file,
)


def envelope(tool: str = "test-server/sample") -> dict:
    return build_evidence_envelope(
        tool=tool,
        target_type="artifact_file",
        target_identifier="C:\\evidence\\sample.bin",
        data={"rows": [1, 2, 3]},
    )


def unwrap(result):
    """Return the envelope from a tool result (dict, or CallToolResult with the SDK)."""
    if isinstance(result, (dict, str)):
        return result
    # SDK v1 uses camelCase attributes; tolerate snake_case for forward compatibility.
    structured = getattr(result, "structuredContent", None)
    if structured is None:
        structured = getattr(result, "structured_content", None)
    assert structured is not None, f"unexpected tool result type: {type(result)!r}"
    text = json.loads(result.content[0].text)
    assert text == structured, "text content must mirror structuredContent"
    is_error = getattr(result, "isError", getattr(result, "is_error", None))
    assert is_error is False
    return structured


def read_records(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_chain_and_response_digest(root: Path) -> None:
    ledger = EvidenceLedger("test-server", "9.9.9", root=root, enabled=True)
    assert ledger.path is None, "the ledger file must be created lazily"

    first = ledger.seal(
        tool="sample",
        arguments={"path": "C:\\evidence\\sample.bin"},
        started_at_utc="2026-01-01T00:00:00+00:00",
        duration_ms=5,
        response=envelope(),
    )
    second = ledger.seal(
        tool="sample",
        arguments={"path": "C:\\evidence\\other.bin"},
        started_at_utc="2026-01-01T00:00:01+00:00",
        duration_ms=7,
        response=envelope(),
    )
    path = ledger.path
    assert path is not None and path.is_file()
    assert path.is_relative_to(root / "test-server")

    records = read_records(path)
    assert [record["seq"] for record in records] == [0, 1, 2]
    assert records[0]["type"] == "session_start"
    assert records[0]["prev_hash"] == GENESIS_PREV_HASH
    assert records[0]["server_version"] == "9.9.9"
    assert records[1]["prev_hash"] == records[0]["record_hash"]
    assert records[2]["prev_hash"] == records[1]["record_hash"]

    # The digest covers exactly the response the agent received, ledger_ref included.
    assert first["provenance"]["ledger_ref"]["seq"] == 1
    # Each response carries the chain head before its own record.
    assert first["provenance"]["ledger_ref"]["prev_record_hash"] == records[0]["record_hash"]
    assert second["provenance"]["ledger_ref"]["prev_record_hash"] == records[1]["record_hash"]
    assert second["provenance"]["ledger_ref"]["session_id"] == ledger.session_id
    assert records[1]["result_sha256"] == hashlib.sha256(canonical_json_bytes(first)).hexdigest()
    assert records[1]["evidence_id"] == first["evidence_id"]
    assert records[1]["tool"] == "test-server/sample"
    assert records[1]["status"] == "SUCCESS"
    assert records[2]["arguments"] == {"path": "C:\\evidence\\other.bin"}

    verdict = verify_ledger_file(path)
    assert verdict["status"] == "VALID", verdict
    assert verdict["records"] == 3

    located = find_ledger_record(path, second["evidence_id"])
    assert located is not None and located["seq"] == 2


def test_tamper_detection(root: Path) -> None:
    ledger = EvidenceLedger("tamper", root=root, enabled=True)
    for index in range(3):
        ledger.seal(
            tool="sample",
            arguments={"index": index},
            started_at_utc="2026-01-01T00:00:00+00:00",
            duration_ms=1,
            response=envelope(),
        )
    path = ledger.path
    assert path is not None
    original = path.read_text(encoding="utf-8").splitlines()

    edited = list(original)
    record = json.loads(edited[2])
    record["arguments"] = {"index": 999}
    edited[2] = json.dumps(record)
    path.write_text("\n".join(edited) + "\n", encoding="utf-8")
    assert verify_ledger_file(path)["status"] == "INVALID"

    removed = original[:2] + original[3:]
    path.write_text("\n".join(removed) + "\n", encoding="utf-8")
    result = verify_ledger_file(path)
    assert result["status"] == "INVALID"
    assert any("seq" in error or "prev_hash" in error for error in result["errors"])

    reordered = [original[0], original[2], original[1], original[3]]
    path.write_text("\n".join(reordered) + "\n", encoding="utf-8")
    assert verify_ledger_file(path)["status"] == "INVALID"


def test_external_anchor_detects_recomputed_rewrite(root: Path) -> None:
    ledger = EvidenceLedger("anchor", root=root, enabled=True)
    responses = [_seal(ledger, index) for index in range(3)]
    path = ledger.path
    assert path is not None
    anchors = [
        (ref["seq"], ref["prev_record_hash"])
        for ref in (response["provenance"]["ledger_ref"] for response in responses)
    ]
    intact = verify_ledger_file(path, anchors)
    assert intact["status"] == "VALID" and intact["anchors_checked"] == 3, intact

    # Rewrite record 1 and recompute every later hash: the chain alone still
    # verifies, but the anchors kept outside the host no longer match.
    records = read_records(path)
    records[1]["arguments"] = {"index": 999}
    previous = records[0]["record_hash"]
    for record in records[1:]:
        record["prev_hash"] = previous
        record["record_hash"] = record_digest(record)
        previous = record["record_hash"]
    path.write_text(
        "".join(canonical_json_bytes(record).decode("utf-8") + "\n" for record in records),
        encoding="utf-8",
    )
    assert verify_ledger_file(path)["status"] == "VALID", "a recomputed chain passes alone"
    rewritten = verify_ledger_file(path, anchors)
    assert rewritten["status"] == "INVALID"
    assert any("external anchor" in error for error in rewritten["errors"]), rewritten
    # The anchor of seq 1 (genesis hash) still holds; later ones fail.
    assert verify_ledger_file(path, anchors[:1])["status"] == "VALID"

    # Truncating the file below an anchor is detected too.
    path.write_text(path.read_text(encoding="utf-8").splitlines()[0] + "\n", encoding="utf-8")
    truncated = verify_ledger_file(path, [anchors[2]])
    assert truncated["status"] == "INVALID"
    assert any("missing" in error for error in truncated["errors"]), truncated

    assert parse_anchor(f" 2:{'A' * 64} ") == (2, "a" * 64)
    for bad in ("2", f"0:{'a' * 64}", "x:" + "a" * 64, "2:abc", f"2:{'g' * 64}"):
        try:
            parse_anchor(bad)
        except ValueError:
            continue
        raise AssertionError(f"anchor {bad!r} must be rejected")

    # CLI: anchors need exactly one ledger file and a well-formed value.
    assert _main(["verify", str(path), "--anchor", "1:" + anchors[0][1]]) == 0
    assert _main(["verify", str(path), "--anchor", f"3:{anchors[2][1]}"]) == 1
    assert _main(["verify", str(path), "--anchor"]) == 2
    assert _main(["verify", str(path), "--anchor", "bad"]) == 2
    assert _main(["verify", str(path), str(path), "--anchor", "1:" + anchors[0][1]]) == 2
    assert _main(["verify"]) == 2


def test_write_failure_is_visible(root: Path) -> None:
    blocker = root / "not-a-directory"
    blocker.write_text("x", encoding="utf-8")
    ledger = EvidenceLedger("broken", root=blocker, enabled=True)
    response = ledger.seal(
        tool="sample",
        arguments={},
        started_at_utc="2026-01-01T00:00:00+00:00",
        duration_ms=1,
        response=envelope(),
    )
    codes = [row["code"] for row in response["limitations"]]
    assert "LEDGER_WRITE_FAILED" in codes
    assert "ledger_ref" not in response["provenance"]
    assert ledger.last_error


def test_disabled_ledger_writes_nothing(root: Path) -> None:
    ledger = EvidenceLedger("disabled", root=root / "off", enabled=False)
    response = ledger.seal(
        tool="sample",
        arguments={},
        started_at_utc="2026-01-01T00:00:00+00:00",
        duration_ms=1,
        response=envelope(),
    )
    assert "ledger_ref" not in response["provenance"]
    assert not (root / "off").exists()


def test_audited_decorator(root: Path) -> None:
    ledger = EvidenceLedger("decorated", root=root, enabled=True)

    @audited(ledger)
    def sync_tool(path: str, limit: int = 10, response_format: str = "evidence_v1") -> dict:
        """Sync tool docstring."""
        return envelope("decorated/sync_tool")

    @audited(ledger)
    async def async_tool(ctx: object, path: str) -> str:
        return "Error: simulated legacy failure"

    @audited(ledger)
    def failing_tool(path: str) -> dict:
        raise RuntimeError("boom")

    assert sync_tool.__doc__ == "Sync tool docstring."
    assert sync_tool.__wrapped__.__name__ == "sync_tool"

    raw = sync_tool("C:\\x", limit=3)
    result = unwrap(raw)
    assert result["provenance"]["ledger_ref"]["seq"] == 1

    class Context:  # stands in for mcp.server.fastmcp.Context
        pass

    legacy = asyncio.run(async_tool(Context(), path="C:\\y"))
    assert isinstance(legacy, str) and legacy.startswith("Error:"), "legacy output is untouched"

    try:
        failing_tool("C:\\z")
    except RuntimeError:
        pass
    else:
        raise AssertionError("audited must re-raise tool exceptions")

    path = ledger.path
    assert path is not None
    records = read_records(path)
    # The ledger digest covers exactly the structured content the client receives.
    assert records[1]["result_sha256"] == hashlib.sha256(canonical_json_bytes(result)).hexdigest()
    assert records[1]["arguments"] == {
        "path": "C:\\x",
        "limit": 3,
        "response_format": "evidence_v1",
    }
    assert records[2]["arguments"] == {"path": "C:\\y"}, "MCP Context must not be recorded"
    assert records[2]["status"] == "FAILED"
    assert records[2]["evidence_id"] is None
    assert records[3]["type"] == "tool_exception"
    assert records[3]["exception_type"] == "RuntimeError"
    assert verify_ledger_file(path)["status"] == "VALID"


def test_argument_bounds(root: Path) -> None:
    ledger = EvidenceLedger("bounds", root=root, enabled=True)
    huge = "A" * (MAX_ARGUMENT_STRING + 100)
    ledger.seal(
        tool="sample",
        arguments={"blob": huge, "items": list(range(500))},
        started_at_utc="2026-01-01T00:00:00+00:00",
        duration_ms=1,
        response=envelope(),
    )
    path = ledger.path
    assert path is not None
    record = read_records(path)[1]
    assert "TRUNCATED" in record["arguments"]["blob"]
    assert len(record["arguments"]["blob"]) < len(huge) + 200
    assert len(record["arguments"]["items"]) == 101


def test_separate_sessions_never_share_a_file(root: Path) -> None:
    first = EvidenceLedger("shared", root=root, enabled=True)
    second = EvidenceLedger("shared", root=root, enabled=True)
    for ledger in (first, second):
        ledger.seal(
            tool="sample",
            arguments={},
            started_at_utc="2026-01-01T00:00:00+00:00",
            duration_ms=1,
            response=envelope(),
        )
    assert first.path != second.path
    assert verify_ledger_file(first.path)["status"] == "VALID"
    assert verify_ledger_file(second.path)["status"] == "VALID"


def _seal(ledger: EvidenceLedger, index: int = 0) -> dict:
    return ledger.seal(
        tool="sample",
        arguments={"index": index},
        started_at_utc="2026-01-01T00:00:00+00:00",
        duration_ms=1,
        response=envelope(),
    )


def test_partial_write_is_rolled_back(root: Path) -> None:
    ledger = EvidenceLedger("partial", root=root, enabled=True)
    _seal(ledger, 1)
    original_write = EvidenceLedger._write_line

    def half_then_fail(handle, line: bytes) -> None:
        handle.write(line[: len(line) // 2])
        handle.flush()
        raise OSError("simulated disk full")

    ledger._write_line = half_then_fail  # type: ignore[method-assign]
    failed = _seal(ledger, 2)
    assert "LEDGER_WRITE_FAILED" in [row["code"] for row in failed["limitations"]]
    assert "ledger_ref" not in failed["provenance"]
    ledger._write_line = original_write  # type: ignore[method-assign]

    recovered = _seal(ledger, 3)
    assert recovered["provenance"]["ledger_ref"]["seq"] == 2
    path = ledger.path
    assert path is not None
    verdict = verify_ledger_file(path)
    assert verdict["status"] == "VALID", verdict
    assert verdict["records"] == 3


def test_unrecoverable_partial_write_rotates(root: Path) -> None:
    import myirteam_common.ledger as ledger_module

    ledger = EvidenceLedger("rotate", root=root, enabled=True)
    _seal(ledger, 1)
    first_path = ledger.path
    first_session = ledger.session_id

    def half_then_fail(handle, line: bytes) -> None:
        handle.write(line[: len(line) // 2])
        handle.flush()
        raise OSError("simulated I/O error")

    def truncate_fails(*_args, **_kwargs) -> None:
        raise OSError("simulated truncate failure")

    original_truncate = ledger_module.os.truncate
    ledger._write_line = half_then_fail  # type: ignore[method-assign]
    ledger_module.os.truncate = truncate_fails
    try:
        _seal(ledger, 2)
    finally:
        ledger_module.os.truncate = original_truncate
        del ledger._write_line

    _seal(ledger, 3)
    assert ledger.path != first_path and ledger.session_id != first_session
    assert verify_ledger_file(first_path)["status"] == "INVALID"  # damaged tail is visible
    new_records = read_records(ledger.path)
    assert new_records[0]["rotated_from"]["ledger_file"] == first_path.name
    assert new_records[0]["rotated_from"]["last_seq"] == 1
    assert verify_ledger_file(ledger.path)["status"] == "VALID"


def test_failed_genesis_leaves_no_files(root: Path) -> None:
    ledger = EvidenceLedger("genesis", root=root, enabled=True)

    def always_fail(handle, line: bytes) -> None:
        raise OSError("simulated quota")

    ledger._write_line = always_fail  # type: ignore[method-assign]
    for index in range(3):
        _seal(ledger, index)
    assert list((root / "genesis").rglob("*.jsonl")) == []


def test_disabled_legacy_is_refused_before_execution(root: Path) -> None:
    import os

    ledger = EvidenceLedger("decorated", root=root, enabled=True)
    calls: list[str] = []

    @audited(ledger)
    def host_changing_tool(path: str, response_format: str = "evidence_v1") -> str:
        calls.append(path)
        return "collected"

    @audited(ledger)
    async def async_tool(ctx: object, path: str, response_format: str = "evidence_v1") -> str:
        calls.append(path)
        return "collected"

    previous = os.environ.get("MYIRTEAM_LEGACY_RESPONSE_FORMAT")
    try:
        # Phase default_off: an unset switch refuses legacy before the tool runs.
        os.environ.pop("MYIRTEAM_LEGACY_RESPONSE_FORMAT", None)
        refused = unwrap(host_changing_tool("C:\\x", response_format=" LEGACY "))
        assert calls == [], "a disabled legacy request must not run the tool"
        assert refused["status"] == "FAILED"
        assert refused["data"]["code"] == "LEGACY_RESPONSE_FORMAT_DISABLED"
        assert refused["tool"] == "decorated/host_changing_tool"
        assert "MYIRTEAM_LEGACY_RESPONSE_FORMAT" in refused["data"]["error"]
        assert refused["provenance"]["ledger_ref"]["seq"] == 1, "the refusal is sealed"
        async_refused = unwrap(asyncio.run(async_tool(object(), "C:\\y", response_format="legacy")))
        assert calls == [] and async_refused["data"]["code"] == "LEGACY_RESPONSE_FORMAT_DISABLED"
        os.environ["MYIRTEAM_LEGACY_RESPONSE_FORMAT"] = "false"
        assert unwrap(host_changing_tool("C:\\v", response_format="legacy"))["status"] == "FAILED"
        assert calls == []

        # evidence_v1 is unaffected by the switch.
        assert host_changing_tool("C:\\z") == "collected" and calls == ["C:\\z"]

        os.environ["MYIRTEAM_LEGACY_RESPONSE_FORMAT"] = "on"
        assert host_changing_tool("C:\\w", response_format="legacy") == "collected"
    finally:
        if previous is None:
            os.environ.pop("MYIRTEAM_LEGACY_RESPONSE_FORMAT", None)
        else:
            os.environ["MYIRTEAM_LEGACY_RESPONSE_FORMAT"] = previous
    assert ledger.path is not None and verify_ledger_file(ledger.path)["status"] == "VALID"


def test_unsupported_format_is_refused_before_execution(root: Path) -> None:
    ledger = EvidenceLedger("decorated", root=root, enabled=True)
    calls: list[str] = []

    @audited(ledger)
    def host_changing_tool(path: str, response_format: str = "evidence_v1") -> str:
        calls.append(path)
        return "collected"

    @audited(ledger)
    async def async_tool(ctx: object, path: str, response_format: str = "evidence_v1") -> str:
        calls.append(path)
        return "collected"

    for value in ("evidence-v1", "xml", "evidence_v2", 1):
        refused = unwrap(host_changing_tool("C:\\x", response_format=value))  # type: ignore[arg-type]
        assert calls == [], f"an unsupported format {value!r} must not run the tool"
        assert refused["status"] == "FAILED"
        assert refused["data"]["code"] == "UNSUPPORTED_RESPONSE_FORMAT"
        assert refused["data"]["allowed_response_formats"] == ["legacy", "evidence_v1"]
        assert refused["tool"] == "decorated/host_changing_tool"
    async_refused = unwrap(asyncio.run(async_tool(object(), "C:\\y", response_format="json")))
    assert calls == [] and async_refused["data"]["code"] == "UNSUPPORTED_RESPONSE_FORMAT"
    assert async_refused["provenance"]["ledger_ref"]["seq"] == 5, "every refusal is sealed"

    # Case and surrounding space are normalized; None, empty, and blank mean the default.
    assert host_changing_tool("C:\\z", response_format=" Evidence_V1 ") == "collected"
    assert host_changing_tool("C:\\n", response_format=None) == "collected"  # type: ignore[arg-type]
    assert host_changing_tool("C:\\e", response_format="") == "collected"
    assert host_changing_tool("C:\\b", response_format="  ") == "collected"
    assert calls == ["C:\\z", "C:\\n", "C:\\e", "C:\\b"]
    assert ledger.path is not None and verify_ledger_file(ledger.path)["status"] == "VALID"


def main() -> None:
    tests = [
        test_disabled_legacy_is_refused_before_execution,
        test_unsupported_format_is_refused_before_execution,
        test_partial_write_is_rolled_back,
        test_unrecoverable_partial_write_rotates,
        test_failed_genesis_leaves_no_files,
        test_chain_and_response_digest,
        test_tamper_detection,
        test_external_anchor_detects_recomputed_rewrite,
        test_write_failure_is_visible,
        test_disabled_ledger_writes_nothing,
        test_audited_decorator,
        test_argument_bounds,
        test_separate_sessions_never_share_a_file,
    ]
    for test in tests:
        with tempfile.TemporaryDirectory() as temp_dir:
            test(Path(temp_dir).resolve())
    print(f"Evidence ledger tests passed ({len(tests)} cases).")


if __name__ == "__main__":
    main()

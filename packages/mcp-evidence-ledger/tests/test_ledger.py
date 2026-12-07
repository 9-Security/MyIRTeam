"""Tests for mcp-evidence-ledger. Standard library only.

Run as a script (``python -B tests/test_ledger.py``) or with pytest. By default
``../src`` is put first on ``sys.path``, so the source next to these tests is
tested even when another copy is installed. Set ``MCP_LEDGER_EXPECT_INSTALLED=1``
to test the installed package instead (used by the clean-install check).
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import tomllib
from typing import Annotated, Any

PACKAGE_ROOT = Path(__file__).resolve().parent.parent

EXPECT_INSTALLED = os.environ.get("MCP_LEDGER_EXPECT_INSTALLED") == "1"
if not EXPECT_INSTALLED:
    sys.path.insert(0, str(PACKAGE_ROOT / "src"))

import mcp_evidence_ledger as mel  # noqa: E402
from mcp_evidence_ledger.canonical import record_digest  # noqa: E402

if EXPECT_INSTALLED:
    assert not Path(mel.__file__).resolve().is_relative_to(PACKAGE_ROOT / "src"), mel.__file__
else:
    assert Path(mel.__file__).resolve().is_relative_to(PACKAGE_ROOT / "src"), mel.__file__


class DictAdapter:
    def attach_ref(self, response: Any, ref: dict[str, Any]) -> bool:
        if isinstance(response, dict):
            response["ledger_ref"] = dict(ref)
            return True
        return False

    def detach_ref(self, response: Any) -> None:
        if isinstance(response, dict):
            response.pop("ledger_ref", None)

    def describe(self, response: Any) -> dict[str, Any]:
        if isinstance(response, dict):
            return {"status": response.get("status", "UNKNOWN"), "evidence_id": response.get("id"), "snapshot_id": None}
        return {"status": mel.infer_status(response), "evidence_id": None, "snapshot_id": None}

    def mark_failure(self, response: Any, message: str) -> Any:
        if isinstance(response, dict):
            response["ledger_error"] = message
        return response


def read_records(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_metadata() -> None:
    project = tomllib.loads((PACKAGE_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["version"] == mel.__version__
    assert project["dependencies"] == [], "the package must stay dependency-free"
    assert project["scripts"]["mcp-ledger"] == "mcp_evidence_ledger.cli:entry_point"
    changelog = (PACKAGE_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## {mel.__version__} " in changelog, "CHANGELOG.md must have an entry for the package version"


def test_format_v1_fixture() -> None:
    """A format 1.0 ledger written before the package was extracted still verifies."""
    fixture = PACKAGE_ROOT / "tests" / "fixtures" / "ledger-v1.jsonl"
    records = read_records(fixture)
    assert {record["ledger_schema_version"] for record in records} == {mel.LEDGER_SCHEMA_VERSION}
    anchors = [(record["seq"], record["prev_hash"]) for record in records[1:]]
    verdict = mel.verify_ledger_file(fixture, anchors)
    assert verdict["status"] == "VALID", verdict
    assert verdict["records"] == len(records) and verdict["anchors_checked"] == len(anchors)
    assert verdict["last_record_hash"] == records[-1]["record_hash"]


def test_chain_digest_and_anchor(root: Path) -> None:
    ledger = mel.Ledger("srv", "1.0", root=root, adapter=DictAdapter())
    assert ledger.path is None, "the session file is created lazily"
    responses = [
        ledger.seal(tool="t", arguments={"i": i}, started_at_utc="x", duration_ms=i, response={"status": "SUCCESS", "id": f"e{i}"})
        for i in range(3)
    ]
    path = ledger.path
    assert path is not None and path.is_relative_to(root / "srv")
    records = read_records(path)
    assert [r["seq"] for r in records] == [0, 1, 2, 3]
    assert records[0]["type"] == "session_start" and records[0]["prev_hash"] == mel.GENESIS_PREV_HASH
    for record, response in zip(records[1:], responses, strict=True):
        assert record["result_sha256"] == mel.sha256_hex(mel.canonical_json_bytes(response))
        assert record["evidence_id"] == response["id"]
        assert response["ledger_ref"]["prev_record_hash"] == records[record["seq"] - 1]["record_hash"]
    assert mel.find_ledger_record(path, "e2")["seq"] == 3

    anchors = [(r["ledger_ref"]["seq"], r["ledger_ref"]["prev_record_hash"]) for r in responses]
    assert mel.verify_ledger_file(path, anchors)["status"] == "VALID"

    # A rewrite with a recomputed chain passes alone but fails the anchors.
    records[1]["arguments"] = {"i": 999}
    previous = records[0]["record_hash"]
    for record in records[1:]:
        record["prev_hash"] = previous
        record["record_hash"] = mel.record_digest(record)
        previous = record["record_hash"]
    path.write_text("".join(mel.canonical_json_bytes(r).decode("utf-8") + "\n" for r in records), encoding="utf-8")
    assert mel.verify_ledger_file(path)["status"] == "VALID"
    rewritten = mel.verify_ledger_file(path, anchors)
    assert rewritten["status"] == "INVALID" and rewritten["anchors_checked"] == 3

    # Plain edits break the chain itself.
    lines = path.read_text(encoding="utf-8").splitlines()
    edited = json.loads(lines[2])
    edited["duration_ms"] = 42
    path.write_text("\n".join([lines[0], lines[1], json.dumps(edited), lines[3]]) + "\n", encoding="utf-8")
    assert mel.verify_ledger_file(path)["status"] == "INVALID"


def test_audited_hooks(root: Path) -> None:
    ledger = mel.Ledger("hooks", root=root, adapter=DictAdapter())
    wrapped: list[Any] = []

    def policy(ledger_: mel.Ledger, tool_name: str, arguments: dict[str, Any]) -> Any:
        if arguments.get("mode") == "explode":
            raise KeyError("policy failure")
        return {"status": "REFUSED"} if arguments.get("mode") == "blocked" else None

    @mel.audited(ledger, before_call=policy, wrap_result=lambda value: wrapped.append(value) or ("wrapped", value))
    def tool(value: str, mode: str = "ok", ctx: Any = None) -> Any:
        """Tool docstring."""
        if value == "boom":
            raise RuntimeError("tool failure")
        return {"status": "SUCCESS", "value": value}

    @mel.audited(ledger)
    async def async_tool(value: str) -> Any:
        if value == "boom":
            raise ValueError("async failure")
        return f"Error: {value}"

    class Context:  # stands in for an MCP Context argument
        pass

    assert tool.__doc__ == "Tool docstring." and tool.__wrapped__ is not None
    assert tool("a", ctx=Context())[0] == "wrapped"
    assert tool("b", mode="blocked")[1]["status"] == "REFUSED"
    for call, error in ((lambda: tool("boom"), RuntimeError), (lambda: tool("c", mode="explode"), KeyError)):
        try:
            call()
        except error:
            pass
        else:
            raise AssertionError(f"{error.__name__} must be re-raised")
    assert asyncio.run(async_tool("x")) == "Error: x"
    try:
        asyncio.run(async_tool("boom"))
    except ValueError:
        pass
    else:
        raise AssertionError("async exceptions must be re-raised")

    records = read_records(ledger.path)
    summary = [(r["tool"], r["status"]) for r in records[1:]]
    assert summary == [
        ("hooks/tool", "SUCCESS"),
        ("hooks/tool", "REFUSED"),
        ("hooks/tool", "EXCEPTION"),
        ("hooks/tool", "EXCEPTION"),
        ("hooks/async_tool", "FAILED"),
        ("hooks/async_tool", "EXCEPTION"),
    ], summary
    assert records[1]["arguments"] == {"value": "a", "mode": "ok"}, "Context arguments are not recorded"
    assert records[2]["duration_ms"] == 0, "a refusal is sealed before the tool runs"
    assert records[4]["exception_type"] == "KeyError", "a failing before_call is recorded"
    assert len(wrapped) == 2
    assert mel.verify_ledger_file(ledger.path)["status"] == "VALID"


def test_failure_handling(root: Path) -> None:
    blocker = root / "not-a-directory"
    blocker.write_text("x", encoding="utf-8")
    broken = mel.Ledger("broken", root=blocker, adapter=DictAdapter())
    response = broken.seal(tool="t", arguments={}, started_at_utc="x", duration_ms=0, response={"status": "SUCCESS"})
    assert "ledger_ref" not in response and "Unable to open" in response["ledger_error"]
    assert broken.last_error and broken.path is None
    broken.record_exception(tool="t", arguments={}, started_at_utc="x", duration_ms=0, exc=RuntimeError("x"))

    ledger = mel.Ledger("rollback", root=root / "rb", adapter=DictAdapter())
    ledger.seal(tool="t", arguments={}, started_at_utc="x", duration_ms=0, response={"status": "SUCCESS"})
    original_write = ledger._write_line

    def half_then_fail(handle: Any, line: bytes) -> None:
        handle.write(line[: len(line) // 2])
        handle.flush()
        raise OSError("disk full")

    ledger._write_line = half_then_fail  # type: ignore[method-assign]
    failed = ledger.seal(tool="t", arguments={}, started_at_utc="x", duration_ms=0, response={"status": "SUCCESS"})
    assert "ledger_ref" not in failed and "disk full" in failed["ledger_error"]
    ledger._write_line = original_write  # type: ignore[method-assign]
    recovered = ledger.seal(tool="t", arguments={}, started_at_utc="x", duration_ms=0, response={"status": "SUCCESS"})
    assert recovered["ledger_ref"]["seq"] == 2 and ledger.last_error is None
    assert mel.verify_ledger_file(ledger.path)["status"] == "VALID", "the partial line was rolled back"

    rotating = mel.Ledger("rotate", root=root / "rot", adapter=DictAdapter())
    rotating.seal(tool="t", arguments={}, started_at_utc="x", duration_ms=0, response={"status": "SUCCESS"})
    first_path = rotating.path
    rotating._write_line = half_then_fail  # type: ignore[method-assign]
    real_truncate = os.truncate

    def failing_truncate(path: Any, size: int) -> None:
        raise OSError("truncate failed")

    os.truncate = failing_truncate  # type: ignore[assignment]
    try:
        rotating.seal(tool="t", arguments={}, started_at_utc="x", duration_ms=0, response={"status": "SUCCESS"})
    finally:
        os.truncate = real_truncate
        del rotating._write_line
    rotating.seal(tool="t", arguments={}, started_at_utc="x", duration_ms=0, response={"status": "SUCCESS"})
    assert rotating.path != first_path
    genesis = read_records(rotating.path)[0]
    assert genesis["rotated_from"]["ledger_file"] == first_path.name
    assert genesis["rotated_from"]["reason"] == "partial write could not be rolled back"

    def always_fail(handle: Any, line: bytes) -> None:
        raise OSError("no space")

    fresh = mel.Ledger("genesis", root=root / "gen", adapter=DictAdapter())
    fresh._write_line = always_fail  # type: ignore[method-assign]
    marked = fresh.seal(tool="t", arguments={}, started_at_utc="x", duration_ms=0, response={"status": "SUCCESS"})
    assert "no space" in marked["ledger_error"]
    assert not any(path.is_file() for path in (root / "gen").rglob("*")), "no empty session file is left"

    off = mel.Ledger("off", root=root / "off", enabled=False)
    assert off.seal(tool="t", arguments={}, started_at_utc="x", duration_ms=0, response=1) == 1
    off.record_exception(tool="t", arguments={}, started_at_utc="x", duration_ms=0, exc=RuntimeError("x"))
    assert off.path is None and not (root / "off").exists()


def test_plain_adapter_and_bounds(root: Path) -> None:
    plain = mel.Ledger("plain", root=root)
    response = {"status": "ok"}
    assert plain.seal(tool="t", arguments={}, started_at_utc="x", duration_ms=0, response=response) == {"status": "ok"}
    assert read_records(plain.path)[1]["status"] == "OK"
    adapter = mel.PlainResponseAdapter()
    adapter.detach_ref(response)
    assert adapter.mark_failure(response, "x") is response
    assert mel.infer_status({"error": "x"}) == "FAILED"
    assert mel.infer_status("Error: nope") == "FAILED"
    assert mel.infer_status(42) == "UNKNOWN"
    assert mel.bound_value("x" * 5000).startswith("x" * mel.MAX_ARGUMENT_STRING + "...[TRUNCATED len=5000")
    assert mel.bound_value(object()).startswith("<object object")
    assert mel.bound_value([[[[[["deep"]]]]]]) == [[[[["[TRUNCATED depth]"]]]]]
    assert mel.bound_value(list(range(101)))[-1] == "[TRUNCATED 1 more item(s)]"
    assert mel.bound_value({str(i): i for i in range(101)})["__truncated__"] == "1 more key(s)"


def test_verify_errors_and_cli(root: Path) -> None:
    ledger = mel.Ledger("cli", root=root, adapter=DictAdapter())
    response = ledger.seal(tool="t", arguments={}, started_at_utc="x", duration_ms=0, response={"status": "SUCCESS"})
    genesis, call = ledger.path.read_text(encoding="utf-8").splitlines()

    def write(name: str, lines: list[str]) -> Path:
        path = root / name
        path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
        return path

    foreign = json.loads(call)
    foreign["session_id"] = "ledger_other"
    # A rehashed record whose seq is JSON true (== 1 in Python) must not verify.
    boolean = json.loads(call)
    assert boolean["seq"] == 1
    boolean["seq"] = True
    boolean["record_hash"] = record_digest(boolean)
    cases = {
        "missing": (root / "absent.jsonl", "No such file"),
        "empty": (write("empty.jsonl", []), "ledger is empty"),
        "blank": (write("blank.jsonl", [genesis, ""]), "empty line"),
        "json": (write("json.jsonl", [genesis, "{oops"]), "invalid JSON"),
        "object": (write("object.jsonl", [genesis, "[1]"]), "not an object"),
        "first": (write("first.jsonl", [call]), "first record is not session_start"),
        "session": (write("session.jsonl", [genesis, json.dumps(foreign)]), "session_id changed"),
        "boolean": (write("boolean.jsonl", [genesis, json.dumps(boolean)]), "seq True"),
    }
    for name, (path, fragment) in cases.items():
        verdict = mel.verify_ledger_file(path)
        assert verdict["status"] == "INVALID", (name, verdict)
        assert any(fragment in error for error in verdict["errors"]), (name, verdict)
    truncated = mel.verify_ledger_file(write("short.jsonl", [genesis]), [(2, "a" * 64)])
    assert any("missing" in error for error in truncated["errors"])
    assert mel.find_ledger_record(write("noisy.jsonl", ["{oops", call]), "absent") is None

    assert mel.parse_anchor(f" 2:{'A' * 64} ") == (2, "a" * 64)
    for bad in ("2", f"0:{'a' * 64}", "x:" + "a" * 64, "2:abc", f"2:{'g' * 64}"):
        try:
            mel.parse_anchor(bad)
        except ValueError:
            continue
        raise AssertionError(f"anchor {bad!r} must be rejected")

    from mcp_evidence_ledger import cli

    path = str(ledger.path)
    anchor = f"1:{response['ledger_ref']['prev_record_hash']}"
    assert cli.main(["verify", path, "--anchor", anchor]) == 0
    assert cli.main(["verify", path, "--anchor", "1:" + "0" * 64]) == 1
    for usage_error in (["verify"], ["verify", path, "--anchor"], ["verify", path, "--anchor", "bad"],
                        ["verify", path, path, "--anchor", anchor], ["check", path]):
        assert cli.main(usage_error) == 2, usage_error
    original_argv = sys.argv
    sys.argv = ["mcp-ledger", "verify", path]
    try:
        assert cli.entry_point() == 0
    finally:
        sys.argv = original_argv

    environment = {key: value for key, value in os.environ.items() if key not in {"PYTHONPATH", "PYTHONHOME"}}
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PYTHONPATH"] = str(Path(mel.__file__).resolve().parent.parent)
    module_run = subprocess.run(
        [sys.executable, "-B", "-m", "mcp_evidence_ledger", "verify", path, "--anchor", anchor],
        cwd=root,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )
    assert module_run.returncode == 0, module_run.stderr
    assert json.loads(module_run.stdout)["status"] == "VALID"


def test_concurrent_appends(root: Path) -> None:
    ledger = mel.Ledger("threads", root=root, adapter=DictAdapter())

    def append_once(index: int) -> None:
        ledger.seal(
            tool=f"t{index}",
            arguments={"index": index},
            started_at_utc="2026-01-01T00:00:00+00:00",
            duration_ms=1,
            response={"status": "SUCCESS", "index": index},
        )

    threads = [threading.Thread(target=append_once, args=(index,)) for index in range(50)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    path = ledger.path
    assert path is not None
    verdict = mel.verify_ledger_file(path)
    assert verdict["status"] == "VALID", verdict
    assert verdict["records"] == 51, verdict  # genesis + 50 tool calls


class Resolve:
    """Stands in for mcp.server.mcpserver.resolve.Resolve (matched by type name)."""

    def __init__(self, fn: Any) -> None:
        self.fn = fn


def test_injected_parameters_are_not_recorded(root: Path) -> None:
    ledger = mel.Ledger("injected", root=root, adapter=DictAdapter())

    @mel.audited(ledger)
    def tool(
        value: str,
        approval_elicitation: str = "kept",
        *,
        resolved: Annotated[Any, Resolve(lambda: None)] = None,
    ) -> dict[str, Any]:
        return {"status": "SUCCESS", "value": value}

    tool("x", resolved=object())
    path = ledger.path
    assert path is not None
    record = json.loads(path.read_text(encoding="utf-8").splitlines()[-1])
    assert record["arguments"] == {"value": "x", "approval_elicitation": "kept"}, record


def main() -> None:
    test_metadata()
    test_format_v1_fixture()
    cases = [
        test_chain_digest_and_anchor,
        test_audited_hooks,
        test_failure_handling,
        test_plain_adapter_and_bounds,
        test_verify_errors_and_cli,
        test_concurrent_appends,
        test_injected_parameters_are_not_recorded,
    ]
    for case in cases:
        with tempfile.TemporaryDirectory() as temp_dir:
            case(Path(temp_dir).resolve())
    assert "myirteam_common" not in sys.modules, "the package must not import MyIRTeam"
    print(f"mcp-evidence-ledger tests passed ({len(cases) + 2} cases) using {mel.__file__}")


if __name__ == "__main__":
    main()

"""Tests for the standalone ledger core (myirteam_common/mcp_evidence_ledger).

Three properties are checked:

1. Compatibility: a ledger written by the code before the core was split out
   (tests/fixtures/ledger-v1) still verifies, its external anchors hold, and
   the MyIRTeam adapter attaches ledger_ref in the same shape, so
   result_sha256 is computed the same way.
2. Independence: a copy of the package, moved out of the repository as a
   top-level ``mcp_evidence_ledger``, works in a subprocess where MyIRTeam is
   not importable, including its CLI.
3. Boundary guard: static_validate's import check reports non-stdlib imports.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
CORE_DIR = ROOT / "myirteam_common" / "mcp_evidence_ledger"
FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "ledger-v1"
sys.path.insert(0, str(ROOT))

from myirteam_common.ledger import EnvelopeAdapter, canonical_json_bytes  # noqa: E402
from myirteam_common.mcp_evidence_ledger import (  # noqa: E402
    Ledger,
    PlainResponseAdapter,
    audited,
    bound_value,
    find_ledger_record,
    infer_status,
    verify_ledger_file,
)


def test_v1_fixture_compatibility() -> None:
    ledgers = sorted(FIXTURE_DIR.glob("*.jsonl"))
    assert len(ledgers) == 1, ledgers
    ledger_path = ledgers[0]
    responses = json.loads((FIXTURE_DIR / "responses.json").read_text(encoding="utf-8"))
    assert len(responses) == 3

    anchors = [
        (response["provenance"]["ledger_ref"]["seq"], response["provenance"]["ledger_ref"]["prev_record_hash"])
        for response in responses
    ]
    verdict = verify_ledger_file(ledger_path, anchors)
    assert verdict["status"] == "VALID", verdict
    assert verdict["records"] == 6 and verdict["anchors_checked"] == 3

    adapter = EnvelopeAdapter()
    for response in responses:
        ref = response["provenance"]["ledger_ref"]
        record = find_ledger_record(ledger_path, response["evidence_id"])
        assert record is not None and record["seq"] == ref["seq"]
        expected = hashlib.sha256(canonical_json_bytes(response)).hexdigest()
        assert record["result_sha256"] == expected, "the stored response digest must still match"

        # Re-attaching the same reference with the current adapter reproduces
        # the exact bytes the old code hashed.
        stripped = copy.deepcopy(response)
        del stripped["provenance"]["ledger_ref"]
        assert adapter.attach_ref(stripped, dict(ref)) is True
        assert hashlib.sha256(canonical_json_bytes(stripped)).hexdigest() == record["result_sha256"]
        assert adapter.describe(stripped) == {
            "status": record["status"],
            "evidence_id": record["evidence_id"],
            "snapshot_id": record["snapshot_id"],
        }

    records = [json.loads(line) for line in ledger_path.read_text(encoding="utf-8").splitlines()]
    assert [record["type"] for record in records] == [
        "session_start",
        "tool_call",
        "tool_call",
        "tool_call",
        "tool_call",
        "tool_exception",
    ]
    plain = records[4]
    assert plain["status"] == "FAILED" and plain["evidence_id"] is None
    assert "TRUNCATED len=5000" in plain["arguments"]["q"]
    assert adapter.describe("Error: plain failure")["status"] == plain["status"]


STANDALONE_SCRIPT = r'''
import asyncio, json, sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
root = Path(sys.argv[2])
import mcp_evidence_ledger as mel

try:
    import myirteam_common  # noqa: F401
except ImportError:
    pass
else:
    raise AssertionError("MyIRTeam must not be importable in this check")


class DictAdapter:
    def attach_ref(self, response, ref):
        if isinstance(response, dict):
            response["ledger_ref"] = dict(ref)
            return True
        return False

    def detach_ref(self, response):
        if isinstance(response, dict):
            response.pop("ledger_ref", None)

    def describe(self, response):
        status = response.get("status", "UNKNOWN") if isinstance(response, dict) else mel.infer_status(response)
        return {"status": status, "evidence_id": None, "snapshot_id": None}

    def mark_failure(self, response, message):
        if isinstance(response, dict):
            response["ledger_error"] = message
        return response


ledger = mel.Ledger("standalone", "0.1", root=root, adapter=DictAdapter())
wrapped = []


def refuse(ledger_, tool_name, arguments):
    return {"status": "REFUSED"} if arguments.get("blocked") else None


@mel.audited(ledger, before_call=refuse, wrap_result=lambda value: wrapped.append(value) or value)
def tool(value, blocked=False):
    if value == "boom":
        raise RuntimeError("boom")
    return {"status": "SUCCESS", "value": value}


@mel.audited(ledger)
async def async_tool(value):
    return f"Error: {value}"


first = tool("a")
second = tool("b", blocked=True)
third = asyncio.run(async_tool("x"))
try:
    tool("boom")
except RuntimeError:
    pass
else:
    raise AssertionError("tool exceptions must be re-raised")

assert first["status"] == "SUCCESS" and first["ledger_ref"]["seq"] == 1
assert second == {"status": "REFUSED", "ledger_ref": second["ledger_ref"]}
assert second["ledger_ref"]["prev_record_hash"] != first["ledger_ref"]["prev_record_hash"]
assert third == "Error: x", "non-dict responses pass through unchanged"
assert len(wrapped) == 2, "wrap_result applies to the sync tool's results only"

records = [json.loads(line) for line in ledger.path.read_text(encoding="utf-8").splitlines()]
assert [r["status"] for r in records[1:]] == ["SUCCESS", "REFUSED", "FAILED", "EXCEPTION"]
anchors = [(r["ledger_ref"]["seq"], r["ledger_ref"]["prev_record_hash"]) for r in (first, second)]
verdict = mel.verify_ledger_file(ledger.path, anchors)
assert verdict["status"] == "VALID", verdict

plain = mel.Ledger("plain", root=root)
assert plain.seal(tool="t", arguments={}, started_at_utc="x", duration_ms=0, response={"status": "OK"}) == {"status": "OK"}
off = mel.Ledger("off", root=root, enabled=False)
assert off.seal(tool="t", arguments={}, started_at_utc="x", duration_ms=0, response=1) == 1 and off.path is None
assert "myirteam_common" not in sys.modules
print(json.dumps({"ledger": str(ledger.path), "anchor": f"{anchors[1][0]}:{anchors[1][1]}"}))
'''


def test_standalone_copy() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        temp = Path(temp_dir).resolve()
        site = temp / "site"
        shutil.copytree(CORE_DIR, site / "mcp_evidence_ledger", ignore=shutil.ignore_patterns("__pycache__"))
        workdir = temp / "work"
        workdir.mkdir()
        environment = {
            key: value for key, value in os.environ.items() if key not in {"PYTHONPATH", "PYTHONHOME"}
        }
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [sys.executable, "-B", "-c", STANDALONE_SCRIPT, str(site), str(temp / "ledger")],
            cwd=workdir,
            env=environment,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
            check=False,
        )
        assert result.returncode == 0, result.stderr or result.stdout
        output = json.loads(result.stdout.strip().splitlines()[-1])

        cli_environment = dict(environment)
        cli_environment["PYTHONPATH"] = str(site)
        for arguments, expected in (
            (["verify", output["ledger"], "--anchor", output["anchor"]], 0),
            (["verify", output["ledger"], "--anchor", "2:" + "0" * 64], 1),
            (["verify"], 2),
        ):
            cli = subprocess.run(
                [sys.executable, "-B", "-m", "mcp_evidence_ledger", *arguments],
                cwd=workdir,
                env=cli_environment,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
                check=False,
            )
            assert cli.returncode == expected, (arguments, cli.returncode, cli.stdout, cli.stderr)
        assert "python -m mcp_evidence_ledger" in cli.stderr


def test_import_boundary_guard() -> None:
    spec = importlib.util.spec_from_file_location(
        "static_validate_for_ledger_core", ROOT / "tests" / "static_validate.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.standalone_import_violations(CORE_DIR) == []
    with tempfile.TemporaryDirectory() as temp_dir:
        package = Path(temp_dir) / "pkg"
        package.mkdir()
        (package / "good.py").write_text(
            "from __future__ import annotations\nimport json\nfrom . import other\n"
            "from .canonical import utc_now\n",
            encoding="utf-8",
        )
        (package / "bad.py").write_text(
            "import os\nimport mcp.types\nfrom myirteam_common.evidence import x\n",
            encoding="utf-8",
        )
        violations = module.standalone_import_violations(package)
        assert violations == ["bad.py:2: mcp.types", "bad.py:3: myirteam_common.evidence"], violations


def test_core_in_process() -> None:
    plain = PlainResponseAdapter()
    response = {"status": "ok"}
    assert plain.attach_ref(response, {"seq": 1}) is False and response == {"status": "ok"}
    plain.detach_ref(response)
    assert plain.mark_failure(response, "x") is response
    assert plain.describe(response) == {"status": "OK", "evidence_id": None, "snapshot_id": None}
    assert infer_status({"error": "x"}) == "FAILED"
    assert infer_status("Error: nope") == "FAILED"
    assert infer_status(42) == "UNKNOWN"
    assert bound_value(object()).startswith("<object object")
    assert bound_value([[[[[["deep"]]]]]]) == [[[[["[TRUNCATED depth]"]]]]]
    assert bound_value(list(range(101)))[-1] == "[TRUNCATED 1 more item(s)]"
    assert bound_value({str(i): i for i in range(101)})["__truncated__"] == "1 more key(s)"

    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir).resolve()
        ledger = Ledger("core", root=root)

        @audited(ledger)
        def positional(*values):
            return {"status": "SUCCESS", "values": list(values)}

        assert positional(1, 2)["values"] == [1, 2]
        records = [json.loads(line) for line in ledger.path.read_text(encoding="utf-8").splitlines()]
        assert records[1]["arguments"] == {"values": [1, 2]}
        assert records[1]["status"] == "SUCCESS"

        def write(name: str, lines: list[str]) -> Path:
            path = root / name
            path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
            return path

        genesis, call = ledger.path.read_text(encoding="utf-8").splitlines()
        cases = {
            "missing": (root / "absent.jsonl", "No such file"),
            "empty": (write("empty.jsonl", []), "ledger is empty"),
            "blank": (write("blank.jsonl", [genesis, ""]), "empty line"),
            "json": (write("json.jsonl", [genesis, "{oops"]), "invalid JSON"),
            "object": (write("object.jsonl", [genesis, "[1]"]), "not an object"),
            "first": (write("first.jsonl", [call]), "first record is not session_start"),
        }
        foreign = json.loads(call)
        foreign["session_id"] = "ledger_other"
        cases["session"] = (write("session.jsonl", [genesis, json.dumps(foreign)]), "session_id changed")
        for name, (path, fragment) in cases.items():
            verdict = verify_ledger_file(path)
            assert verdict["status"] == "INVALID", (name, verdict)
            assert any(fragment in error for error in verdict["errors"]), (name, verdict)

        noisy = write("noisy.jsonl", ["{oops", call])
        assert find_ledger_record(noisy, "missing-id") is None


def main() -> None:
    test_core_in_process()
    test_v1_fixture_compatibility()
    test_standalone_copy()
    test_import_boundary_guard()
    print("Standalone ledger core tests passed (4 cases).")


if __name__ == "__main__":
    main()

"""MCP SDK integration test for the gated collection tool.

Runs the real FastMCP server in memory and drives collect_triage_package through
an MCP client session, so tool annotations, Context injection, elicitation, and
the evidence ledger are exercised end to end. IR_Collect itself is never run:
the collection subprocess is replaced by a fake that writes a dummy ZIP.

Requires the MCP Python SDK (pip install -r ir-collect-mcp/requirements.txt).
Without it the test prints SKIP and exits 0, like the other tool-backed tests.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
PROJECT_ROOT = ROOT.parent
MODULE_PATH = ROOT / "server.py"


def _sdk_available() -> bool:
    try:
        from mcp.shared.memory import create_connected_server_and_client_session  # noqa: F401
        from mcp.server.fastmcp import Context  # noqa: F401
    except Exception:
        return False
    return True


def _load_module(ledger_root: Path):
    os.environ["MYIRTEAM_LEDGER"] = "on"
    os.environ["MYIRTEAM_LEDGER_ROOT"] = str(ledger_root)
    spec = importlib.util.spec_from_file_location("ir_collect_server_sdk_test", MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _validate_envelope(envelope: dict) -> None:
    """Validate against the published schema (jsonschema ships with the MCP SDK)."""
    import jsonschema

    schema_path = PROJECT_ROOT / "schemas" / "evidence-envelope-v1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(envelope)


def _payload(result) -> dict:
    assert result.content, "tool returned no content"
    payload = json.loads(result.content[0].text)
    assert result.structuredContent == payload, "evidence_v1 must also be structuredContent"
    return payload


async def _scenario(m, root: Path) -> None:
    from mcp import types
    from mcp.shared.memory import create_connected_server_and_client_session

    dummy_exe = root / "IR_Collect.exe"
    dummy_exe.write_bytes(b"x")
    m.CONFIG = m.Config(
        exe_path=dummy_exe,
        evidence_roots=(root,),
        work_dir=root / "w",
        expected_sha256=hashlib.sha256(b"x").hexdigest(),
        allow_collection=True,
        collect_dir=root / "col",
        require_elicitation=True,
    )
    runs: list[list[str]] = []

    def fake_run(cfg, args, cwd=None, timeout=None, *, verified_sha256):
        runs.append(list(args))
        Path(cwd).mkdir(parents=True, exist_ok=True)
        (Path(cwd) / (args[1] + ".zip")).write_bytes(b"PKfake")
        return (0, "", "")

    m.run_ircollect = fake_run
    prompts: list[str] = []

    def responder(action: str, content: dict | None):
        async def callback(context, params):
            prompts.append(params.message)
            assert "approve_live_collection" in params.requestedSchema["properties"]
            return types.ElicitResult(action=action, content=content)
        return callback

    arguments = {"evidence_id": "Case-42", "acknowledge_live_response": True}

    # Annotations are visible to the client before any call.
    async with create_connected_server_and_client_session(m.mcp) as client:
        listed = {tool.name: tool for tool in (await client.list_tools()).tools}
        gated = listed["collect_triage_package"].annotations
        assert gated.readOnlyHint is False and gated.destructiveHint is True
        assert "ctx" not in listed["collect_triage_package"].inputSchema["properties"]
        for name, tool in listed.items():
            if name != "collect_triage_package":
                assert tool.annotations.readOnlyHint is True, name

        # A client without elicitation support is refused (fail closed).
        refused = _payload(await client.call_tool("collect_triage_package", arguments))
        assert refused["status"] == "FAILED", refused
        assert refused["data"]["requires_elicitation"] is True
        assert runs == []

    # Operator declines.
    async with create_connected_server_and_client_session(
        m.mcp, elicitation_callback=responder("decline", None)
    ) as client:
        declined = _payload(await client.call_tool("collect_triage_package", arguments))
        assert declined["status"] == "FAILED"
        assert declined["data"]["operator_approval"]["approved"] is False
        assert runs == []

    # Operator accepts without naming themselves: still refused.
    async with create_connected_server_and_client_session(
        m.mcp,
        elicitation_callback=responder(
            "accept", {"approve_live_collection": True, "operator": "", "reason": ""}
        ),
    ) as client:
        anonymous = _payload(await client.call_tool("collect_triage_package", arguments))
        assert anonymous["status"] == "FAILED"
        assert runs == []

    # Operator approves: collection runs once and the approval is recorded.
    async with create_connected_server_and_client_session(
        m.mcp,
        elicitation_callback=responder(
            "accept",
            {"approve_live_collection": True, "operator": "analyst-01", "reason": "JSM-123"},
        ),
    ) as client:
        approved = _payload(await client.call_tool("collect_triage_package", arguments))
        assert approved["status"] == "SUCCESS", approved
        assert approved["data"]["evidence_id"] == "Case-42"
        assert approved["data"]["operator_approval"]["operator"] == "analyst-01"
        assert approved["data"]["sha256"] == hashlib.sha256(b"PKfake").hexdigest()
        assert runs == [["-c", "Case-42"]]
        assert "Case-42" in prompts[-1]
        ledger_ref = approved["provenance"]["ledger_ref"]
        _validate_envelope(approved)
        _validate_envelope(declined)

    # Every call above is in one valid hash chain; the approved call is findable.
    from myirteam_common.ledger import find_ledger_record, verify_ledger_file

    ledger_path = m.LEDGER.path
    assert ledger_path is not None and ledger_path.is_relative_to(root / "ledger")
    verdict = verify_ledger_file(ledger_path)
    assert verdict["status"] == "VALID", verdict
    assert verdict["records"] == 5, verdict  # genesis + 4 calls
    record = find_ledger_record(ledger_path, approved["evidence_id"])
    assert record is not None and record["seq"] == ledger_ref["seq"]
    assert record["tool"] == "ir-collect/collect_triage_package"
    assert record["arguments"]["evidence_id"] == "Case-42"
    assert "ctx" not in record["arguments"]


def main() -> int:
    if not _sdk_available():
        print("SKIP: MCP Python SDK is not installed; elicitation integration test not run.")
        return 0
    if str(PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT))
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir).resolve()
        module = _load_module(root / "ledger")
        asyncio.run(_scenario(module, root))
    print("ir-collect elicitation and ledger SDK integration test passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

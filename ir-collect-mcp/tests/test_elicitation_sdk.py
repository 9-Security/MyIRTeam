"""MCP SDK integration test for the gated collection tool.

Runs the real ir-collect MCP server in memory and drives collect_triage_package through
an MCP client session, so tool annotations, Resolve elicitation, and the evidence ledger
are exercised end to end. IR_Collect itself is never run: the collection subprocess is
replaced by a fake that writes a dummy ZIP.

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
        from mcp.client import Client  # noqa: F401
        from mcp.server.mcpserver import MCPServer  # noqa: F401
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
    import jsonschema

    schema_path = PROJECT_ROOT / "schemas" / "evidence-envelope-v1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(envelope)


def _payload(result) -> dict:
    assert result.content, "tool returned no content"
    payload = json.loads(result.content[0].text)
    structured = getattr(result, "structured_content", None) or getattr(result, "structuredContent", None)
    assert structured == payload, "evidence_v1 must also be structuredContent"
    return payload


def _annotation_flag(annotations, camel: str, snake: str) -> bool | None:
    if annotations is None:
        return None
    if hasattr(annotations, "model_dump"):
        return annotations.model_dump(by_alias=True, mode="json").get(camel)
    return getattr(annotations, snake, None) or getattr(annotations, camel, None)


async def _scenario(m, root: Path) -> None:
    from mcp import types
    from mcp.client import Client

    dummy_exe = root / "9SEC_EvidW.exe"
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

    def fake_run(cfg, args, cwd=None, timeout=None):
        runs.append(list(args))
        Path(cwd).mkdir(parents=True, exist_ok=True)
        (Path(cwd) / (args[1] + ".zip")).write_bytes(b"PKfake")
        return (0, "", "")

    m.run_ircollect = fake_run
    prompts: list[str] = []

    def responder(action: str, content: dict | None):
        async def callback(_context, params):
            prompts.append(params.message)
            requested = getattr(params, "requested_schema", None) or getattr(params, "requestedSchema", None)
            assert requested is not None and "approve_live_collection" in requested["properties"]
            return types.ElicitResult(action=action, content=content)

        return callback

    arguments = {"evidence_id": "Case-42", "acknowledge_live_response": True}
    server = m.mcp.server

    async with Client(server, mode="legacy") as client:
        listed = {tool.name: tool for tool in (await client.list_tools()).tools}
        gated = listed["collect_triage_package"].annotations
        assert _annotation_flag(gated, "readOnlyHint", "read_only_hint") is False
        assert _annotation_flag(gated, "destructiveHint", "destructive_hint") is True
        schema = getattr(listed["collect_triage_package"], "input_schema", None) or listed[
            "collect_triage_package"
        ].inputSchema
        assert "operator_elicitation" not in schema["properties"]
        for name, tool in listed.items():
            if name != "collect_triage_package":
                assert _annotation_flag(tool.annotations, "readOnlyHint", "read_only_hint") is True, name

        refused = _payload(await client.call_tool("collect_triage_package", arguments))
        assert refused["status"] == "FAILED", refused
        assert refused["data"]["requires_elicitation"] is True
        assert runs == []

    async with Client(server, mode="legacy", elicitation_callback=responder("decline", None)) as client:
        declined = _payload(await client.call_tool("collect_triage_package", arguments))
        assert declined["status"] == "FAILED"
        assert declined["data"]["operator_approval"]["approved"] is False
        assert runs == []

    async with Client(
        server,
        mode="legacy",
        elicitation_callback=responder(
            "accept", {"approve_live_collection": True, "operator": "", "reason": ""}
        ),
    ) as client:
        anonymous = _payload(await client.call_tool("collect_triage_package", arguments))
        assert anonymous["status"] == "FAILED"
        assert runs == []

    async with Client(
        server,
        mode="legacy",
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

    # Modern protocol (2026-07-28): accept / decline / cancel through InputRequired retries.
    for action, content, expect_success in (
        ("decline", None, False),
        ("cancel", None, False),
        (
            "accept",
            {"approve_live_collection": True, "operator": "modern-analyst", "reason": "INC-9"},
            True,
        ),
    ):
        modern_arguments = {"evidence_id": f"Case-modern-{action}", "acknowledge_live_response": True}
        async with Client(server, mode="2026-07-28", elicitation_callback=responder(action, content)) as client:
            result = _payload(await client.call_tool("collect_triage_package", modern_arguments))
            if expect_success:
                assert result["status"] == "SUCCESS", result
                assert result["data"]["operator_approval"]["operator"] == "modern-analyst"
            else:
                assert result["status"] == "FAILED"

    # Blank evidence_id: the question must be identical on every round (2026-07-28
    # pins a recorded answer to the exact question), and the collected ID must be the
    # one generated once after approval, on both protocol versions.
    import anyio

    for mode in ("legacy", "2026-07-28"):
        prompts_before = len(prompts)
        async with Client(
            server,
            mode=mode,
            elicitation_callback=responder(
                "accept",
                {"approve_live_collection": True, "operator": "blank-id", "reason": "INC-10"},
            ),
        ) as client:
            with anyio.fail_after(30):
                blank = _payload(
                    await client.call_tool(
                        "collect_triage_package",
                        {"evidence_id": "", "acknowledge_live_response": True},
                    )
                )
        assert blank["status"] == "SUCCESS", (mode, blank)
        asked = prompts[prompts_before:]
        assert len(asked) == 1, (mode, asked)
        assert m.AUTO_EVIDENCE_ID_LABEL in asked[0], asked[0]
        generated = blank["data"]["evidence_id"]
        assert generated.startswith("triage_"), generated
        assert runs[-1] == ["-c", generated], (runs[-1], generated)

    # Tampered request_state must not approve collection.
    from mcp_types import InputRequiredResult

    arguments = {"evidence_id": "Case-tamper", "acknowledge_live_response": True}

    async with Client(
        server,
        mode="2026-07-28",
        elicitation_callback=responder(
            "accept",
            {"approve_live_collection": True, "operator": "analyst-01", "reason": "JSM-123"},
        ),
    ) as client:
        pending = await client.session.call_tool(
            "collect_triage_package",
            arguments,
            allow_input_required=True,
        )
        assert isinstance(pending, InputRequiredResult)
        state = pending.request_state
        assert state
        forged = state[:-4] + "FFFF"
        from mcp.shared.exceptions import MCPError

        runs_before_tamper = len(runs)
        try:
            await client.call_tool(
                "collect_triage_package",
                arguments,
                request_state=forged,
                input_responses={},
            )
        except MCPError:
            pass
        else:
            raise AssertionError("tampered request_state must be rejected before collection runs")
        assert len(runs) == runs_before_tamper, "forged request_state must not start collection"

    # One approval starts at most one collection: replaying the final round with the
    # same sealed request_state and answer (a client retrying after a timeout) is refused.
    replay_args = {"evidence_id": "", "acknowledge_live_response": True}
    approve = {"approve_live_collection": True, "operator": "analyst-01", "reason": "JSM-123"}
    async with Client(server, mode="2026-07-28", elicitation_callback=responder("accept", approve)) as client:
        pending = await client.session.call_tool(
            "collect_triage_package", replay_args, allow_input_required=True
        )
        assert isinstance(pending, InputRequiredResult)
        key = list(pending.input_requests)[0]
        answer = {key: types.ElicitResult(action="accept", content=approve)}
        runs_before_replay = len(runs)
        first = await client.session.call_tool(
            "collect_triage_package",
            replay_args,
            request_state=pending.request_state,
            input_responses=answer,
            allow_input_required=True,
        )
        assert _payload(first)["status"] == "SUCCESS", first
        assert len(runs) == runs_before_replay + 1
        try:
            await client.session.call_tool(
                "collect_triage_package",
                replay_args,
                request_state=pending.request_state,
                input_responses=answer,
                allow_input_required=True,
            )
        except MCPError:
            pass
        else:
            raise AssertionError("a replayed request_state must be refused")
        assert len(runs) == runs_before_replay + 1, "a replayed approval must not collect again"

    # An evidence_id that already has a ZIP is refused before the operator is asked.
    prompts_before_reuse = len(prompts)
    async with Client(server, mode="legacy", elicitation_callback=responder("accept", approve)) as client:
        reused = _payload(
            await client.call_tool(
                "collect_triage_package",
                {"evidence_id": "Case-42", "acknowledge_live_response": True},
            )
        )
    assert reused["status"] == "FAILED", reused
    assert reused["data"]["existing"] == ["Case-42.zip"], reused
    assert len(prompts) == prompts_before_reuse, "no question for an already-used evidence_id"

    # Gates closed: no question is asked when deployment disallows collection.
    m.CONFIG = m.Config(
        exe_path=dummy_exe,
        evidence_roots=(root,),
        work_dir=root / "w",
        expected_sha256=hashlib.sha256(b"x").hexdigest(),
        allow_collection=False,
        collect_dir=root / "col",
        require_elicitation=True,
    )
    async with Client(server, mode="legacy", elicitation_callback=responder("accept", {})) as client:
        gated = _payload(
            await client.call_tool(
                "collect_triage_package",
                {"evidence_id": "Case-42", "acknowledge_live_response": True},
            )
        )
        assert gated["status"] == "FAILED"
        assert gated["data"].get("gated") is True

    from myirteam_common.ledger import find_ledger_record, verify_ledger_file

    m.CONFIG = m.Config(
        exe_path=dummy_exe,
        evidence_roots=(root,),
        work_dir=root / "w",
        expected_sha256=hashlib.sha256(b"x").hexdigest(),
        allow_collection=True,
        collect_dir=root / "col",
        require_elicitation=True,
    )
    ledger_path = m.LEDGER.path
    assert ledger_path is not None and ledger_path.is_relative_to(root / "ledger")
    verdict = verify_ledger_file(ledger_path)
    assert verdict["status"] == "VALID", verdict
    record = find_ledger_record(ledger_path, approved["evidence_id"])
    assert record is not None and record["seq"] == ledger_ref["seq"]
    assert record["tool"] == "ir-collect/collect_triage_package"
    assert record["arguments"]["evidence_id"] == "Case-42"
    assert "operator_elicitation" not in record["arguments"]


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

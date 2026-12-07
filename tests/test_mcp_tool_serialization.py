"""Ensure MyIRTeam MCP servers serialize synchronous tool bodies."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = ROOT / "mcp-server" / "autoruns_mcp.py"
FIXTURE = ROOT / "tests" / "fixtures" / "autorunsc-ct-sample.tsv"


def _sdk_available() -> bool:
    try:
        from mcp.client import Client  # noqa: F401
    except Exception:
        return False
    return True


def _load_module():
    spec = importlib.util.spec_from_file_location("serialization_local_forensic", MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(ROOT))
    os.environ["MYIRTEAM_LEDGER"] = "off"
    spec.loader.exec_module(module)
    return module


async def _run(mode: str) -> int:
    from mcp.client import Client

    module = _load_module()
    raw = FIXTURE.read_text(encoding="utf-8")
    active = 0
    peak = 0
    counter_lock = threading.Lock()

    def tracked_run(_name, _args, timeout_seconds=180):
        nonlocal active, peak
        with counter_lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.08)
        with counter_lock:
            active -= 1
        return raw

    module.run_sysinternals_tool = tracked_run

    async def one_call(client):
        return await client.call_tool(
            "collect_autoruns",
            {"category": "*", "view": "summary", "response_format": "evidence_v1"},
        )

    async with Client(module.mcp.server, mode=mode) as client:
        await asyncio.gather(one_call(client), one_call(client))
    return peak


def check_single_use_codec_and_guard() -> None:
    sys.path.insert(0, str(ROOT))
    from mcp.server.request_state import InvalidRequestState

    from myirteam_common import mcp_server

    class Echo:
        def seal(self, payload: bytes) -> str:
            return payload.decode("ascii")

        def unseal(self, token: str) -> bytes:
            return token.encode("ascii")

    codec = mcp_server.SingleUseRequestStateCodec(Echo(), ttl_seconds=0.05)
    assert codec.unseal(codec.seal(b"abc")) == b"abc"
    try:
        codec.unseal("abc")
    except InvalidRequestState:
        pass
    else:
        raise AssertionError("a second use of the same token must be refused")
    time.sleep(0.1)
    codec.unseal("other")  # prunes entries older than the lifetime
    assert "abc" not in str(codec._used) and len(codec._used) == 1

    class Lenient(Echo):
        """A codec that accepts several encodings of one payload."""

        def unseal(self, token: str) -> bytes:
            return token.strip().encode("ascii")

    lenient = mcp_server.SingleUseRequestStateCodec(Lenient(), ttl_seconds=600)
    lenient.unseal("xyz")
    try:
        lenient.unseal(" xyz ")
    except InvalidRequestState:
        pass
    else:
        raise AssertionError("another encoding of a used token must be refused")

    # A used token stays remembered until its own wall-clock expiry has passed,
    # even once the monotonic lifetime is over (a wall clock set back).
    later = json.dumps({"exp": time.time() + 3600}).replace(" ", "")
    expiring = mcp_server.SingleUseRequestStateCodec(Echo(), ttl_seconds=0.05)
    expiring.unseal(later)
    time.sleep(0.1)
    try:
        expiring.unseal(later)
    except InvalidRequestState:
        pass
    else:
        raise AssertionError("a token before its exp must stay single-use")
    past = json.dumps({"exp": time.time() - 1}).replace(" ", "")
    expiring.unseal(past)
    time.sleep(0.1)
    expiring.unseal("prune")
    assert len(expiring._used) == 2  # "later" kept, "past" dropped, "prune" added

    server = mcp_server.create_myirteam_server("guard-test", instructions="test")
    try:
        server.add_tool(lambda: None)
    except AttributeError:
        pass
    else:
        raise AssertionError("add_tool must not bypass the serialized .tool decorator")


def main() -> int:
    if not _sdk_available():
        print("SKIP: MCP Python SDK is not installed; serialization test not run.")
        return 0
    peak = asyncio.run(_run("legacy"))
    assert peak == 1, f"expected serialized tool execution (peak overlap {peak})"
    peak_modern = asyncio.run(_run("2026-07-28"))
    assert peak_modern == 1, f"expected serialized tool execution on modern protocol (peak {peak_modern})"
    check_single_use_codec_and_guard()
    print("MCP tool serialization test passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

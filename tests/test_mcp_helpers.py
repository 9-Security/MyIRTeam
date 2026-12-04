from __future__ import annotations

import contextlib
import importlib.util
from pathlib import Path
import os
import sys
import types

ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = ROOT / "mcp-server" / "autoruns_mcp.py"


@contextlib.contextmanager
def legacy_switch(value: str | None):
    """Temporarily set MYIRTEAM_LEGACY_RESPONSE_FORMAT (None unsets it)."""
    previous = os.environ.get("MYIRTEAM_LEGACY_RESPONSE_FORMAT")
    if value is None:
        os.environ.pop("MYIRTEAM_LEGACY_RESPONSE_FORMAT", None)
    else:
        os.environ["MYIRTEAM_LEGACY_RESPONSE_FORMAT"] = value
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("MYIRTEAM_LEGACY_RESPONSE_FORMAT", None)
        else:
            os.environ["MYIRTEAM_LEGACY_RESPONSE_FORMAT"] = previous


class FakeFastMCP:
    def __init__(self, _name: str, **kwargs) -> None:
        self.instructions = kwargs.get("instructions")

    def tool(self, **_kwargs):
        def decorator(function):
            return function
        return decorator

    def run(self) -> None:
        pass


mcp_package = types.ModuleType("mcp")
mcp_server_package = types.ModuleType("mcp.server")
mcp_fastmcp_package = types.ModuleType("mcp.server.fastmcp")
os.environ.setdefault("MYIRTEAM_LEDGER", "off")
mcp_fastmcp_package.FastMCP = FakeFastMCP
mcp_fastmcp_package.Context = type("Context", (), {})
sys.modules.setdefault("mcp", mcp_package)
sys.modules.setdefault("mcp.server", mcp_server_package)
sys.modules.setdefault("mcp.server.fastmcp", mcp_fastmcp_package)

spec = importlib.util.spec_from_file_location("autoruns_mcp_test", MODULE_PATH)
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def main() -> None:
    assert "myirteam-core" in module.mcp.instructions
    assert module.validate_autorun_category("*") == "*"
    assert module.validate_autorun_category("sst") == "st"
    try:
        module.validate_autorun_category("x")
    except ValueError:
        pass
    else:
        raise AssertionError("Invalid category was accepted.")

    utf16 = "測試".encode("utf-16")
    assert module.decode_output(utf16) == "測試"

    assert module.normalize_identifiers(["123", "test.exe", "123", ""]) == ["123", "test.exe"]
    assert module.normalize_event_ids([4624, "4625", 4624]) == [4624, 4625]
    assert module.normalize_iso_time("2026-07-18T00:00:00Z", "start") == "2026-07-18T00:00:00+00:00"
    assert module.validate_limit(10, 100, "limit") == 10
    with legacy_switch("on"):
        assert module.list_network_connections(
            "bad path\\x.exe",
            response_format="legacy",
        ).startswith("Error:")
    version_row = {"path": "C:\\Tools\\autorunsc.exe", "file_version": "1.0"}
    assert module.normalize_tool_version_rows({"tools": [version_row]}) == [version_row]
    assert module.normalize_tool_version_rows(version_row) == [version_row]
    assert module.normalize_tool_version_rows([[version_row], {"bad": "row"}]) == [version_row]
    assert module.normalize_tool_version_rows({"tools": {"path": "bad"}}) == []
    assert module.normalize_tool_version_rows({"tools": [{"path": {"nested": "bad"}}]}) == []

    calls = []
    original = module.run_sysinternals_tool
    module.run_sysinternals_tool = lambda name, args, timeout_seconds=180: calls.append(
        (name, args, timeout_seconds)
    ) or "ok"
    try:
        evidence = module.collect_autoruns("st")
        assert evidence["status"] == "SUCCESS"
        assert evidence["tool"] == "local-forensic/collect_autoruns"
        assert evidence["data"] == "ok"
        assert calls[-1] == (
            "autorunsc.exe",
            ["-a", "st", "-ct", "-nobanner"],
            300,
        )
        assert evidence["target"]["type"] == "live_host"
        with legacy_switch(None):
            calls_before = len(calls)
            refused = module.collect_autoruns("st", response_format="legacy")
            assert refused["data"]["code"] == "LEGACY_RESPONSE_FORMAT_DISABLED"
            assert len(calls) == calls_before, "legacy is off by default; the tool must not run"
        with legacy_switch("on"):
            assert module.collect_autoruns("st", response_format="legacy") == "ok"
    finally:
        module.run_sysinternals_tool = original

    print("MCP helper tests passed.")


if __name__ == "__main__":
    main()

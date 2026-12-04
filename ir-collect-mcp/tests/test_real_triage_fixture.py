"""Stable, privacy-preserving regression assertions derived from a real MCP run.

The fixture is a deliberately tiny summary_v3 projection. It contains no raw
artifact, source path, original hash, user name, or host identifier. The test
exercises the public report-ingestion shape while keeping assertions resilient
to changing timestamps, absolute paths, and full-evidence fact counts.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import os
import sys
import tempfile
import types


ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = ROOT / "server.py"
FIXTURE_ROOT = Path(__file__).resolve().parent / "fixtures" / "real-triage-anonymized"
SUMMARY_PATH = FIXTURE_ROOT / "summary.json"
EXPECTED_PATH = FIXTURE_ROOT / "expected.json"


class FakeFastMCP:
    def __init__(self, _name: str, **kwargs) -> None:
        self.instructions = kwargs.get("instructions")

    def tool(self, **_kwargs):
        def decorator(function):
            return function
        return decorator

    def run(self) -> None:
        pass


def _load_module():
    mcp_pkg = types.ModuleType("mcp")
    mcp_server = types.ModuleType("mcp.server")
    mcp_fastmcp = types.ModuleType("mcp.server.fastmcp")
    os.environ.setdefault("MYIRTEAM_LEDGER", "off")
    mcp_fastmcp.FastMCP = FakeFastMCP
    mcp_fastmcp.Context = type("Context", (), {})
    sys.modules.setdefault("mcp", mcp_pkg)
    sys.modules.setdefault("mcp.server", mcp_server)
    sys.modules.setdefault("mcp.server.fastmcp", mcp_fastmcp)
    spec = importlib.util.spec_from_file_location("ir_collect_real_fixture_test", MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def main() -> None:
    module = _load_module()
    expected = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
    assertions = expected["stable_assertions"]

    serialized_fixture = SUMMARY_PATH.read_text(encoding="utf-8")
    assert not re.search(r"(?i)\b[a-z]:\\", serialized_fixture)
    assert not re.search(r"\bS-1-\d+(?:-\d+)+\b", serialized_fixture)
    assert not re.search(r"\bDESKTOP-[A-Z0-9]{6,}\b", serialized_fixture)
    assert expected["contains_raw_evidence"] is False

    with tempfile.TemporaryDirectory() as temp_dir:
        config = module.Config(
            exe_path=Path("unused.exe"),
            evidence_roots=(FIXTURE_ROOT.resolve(),),
            work_dir=Path(temp_dir),
        )
        result = module.ingest_analysis_report_impl(config, str(SUMMARY_PATH))

    assert "error" not in result, result
    provenance = result["provenance"]
    assert provenance["ingested"] is True
    assert provenance["export_schema"] == assertions["export_schema"]
    assert provenance["tool_name"] == assertions["tool_name"]
    assert provenance["tool_version"].startswith(assertions["tool_version_prefix"])
    assert result["analysis_mode"] == assertions["analysis_mode"]
    assert result["fact_count"] >= assertions["minimum_fact_count"]

    rule_ids = {item["id"] for item in result["guided_hunt"]["rule_matches"]}
    assert set(assertions["required_rule_ids"]).issubset(rule_ids)
    for source in assertions["required_nonzero_sources"]:
        assert result["fact_source_counts"].get(source, 0) > 0

    assert assertions["coverage"] == {
        "evtx": "OBSERVED",
        "prefetch": "OBSERVED",
        "amcache": "MISSING",
        "registry": "OBSERVED",
        "mft": "NOT_OBSERVED",
        "usn": "OBSERVED",
    }
    assert any(note.startswith("EventLog:") for note in result["parser_notes"])
    assert any("Amcache hive not found" in note for note in result["parser_notes"])
    assert any("MFT: Direct collection coverage was not established" in note for note in result["parser_notes"])

    print("Anonymized real-triage fixture assertions passed.")


if __name__ == "__main__":
    main()

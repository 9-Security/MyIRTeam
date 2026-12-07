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
import sys
import tempfile
import types


ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = ROOT / "server.py"
FIXTURE_ROOT = Path(__file__).resolve().parent / "fixtures" / "real-triage-anonymized"
SUMMARY_PATH = FIXTURE_ROOT / "summary.json"
EXPECTED_PATH = FIXTURE_ROOT / "expected.json"


def _load_module():
    types.ModuleType("mcp")
    types.ModuleType("mcp.server")

    stub_root = Path(__file__).resolve()
    for _ in range(8):
        stub_path = stub_root / "tests" / "mcp_source_stub.py"
        if stub_path.is_file():
            break
        stub_root = stub_root.parent
    else:
        raise RuntimeError("mcp_source_stub.py not found")
    spec = importlib.util.spec_from_file_location("mcp_source_stub", stub_path)
    assert spec and spec.loader
    stub_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stub_mod)
    stub_mod.install_mcp_source_stubs()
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
    # An ingested report's own fields are claims, kept apart from measured provenance.
    claims = provenance["report_claims"]
    assert "tool_name" not in provenance and "tool_version" not in provenance
    assert claims["export_schema"] == assertions["export_schema"]
    assert claims["tool_name"] == assertions["tool_name"]
    assert claims["tool_version"].startswith(assertions["tool_version_prefix"])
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

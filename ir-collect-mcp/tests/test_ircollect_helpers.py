"""Helper unit tests for the ir-collect MCP server. No IR_Collect.exe required."""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
from pathlib import Path
import os
import sys
import tempfile
import types
import zipfile

ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = ROOT / "server.py"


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
    spec = importlib.util.spec_from_file_location("ir_collect_server_test", MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclass resolves __module__ via sys.modules
    spec.loader.exec_module(module)
    return module


def check_exe_swap_after_integrity_check(m) -> None:
    """TOCTOU: IR_Collect.exe replaced after the entry integrity check must not run.

    Each engine-backed operation verifies the exe first, then copies, extracts, or
    prepares evidence before launching. The exe is rewritten inside that step; the
    launch must be refused with a structured error and subprocess.run never called.
    """
    original_bytes = b"trusted-engine"
    pin = hashlib.sha256(original_bytes).hexdigest()

    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        exe = root / "IR_Collect.exe"
        host_a = root / "evidence" / "HOST-A"
        host_b = root / "evidence" / "HOST-B"
        for host in (host_a, host_b):
            (host / "csv").mkdir(parents=True)
            (host / "csv" / "prefetch.csv").write_text("name\nx.exe\n", encoding="utf-8")
        triage_zip = root / "evidence" / "triage.zip"
        with zipfile.ZipFile(triage_zip, "w") as archive:
            archive.writestr("HOST-A/csv/prefetch.csv", "name\nx.exe\n")
        cfg = m.Config(
            exe_path=exe,
            evidence_roots=(root / "evidence",),
            work_dir=root / "work",
            expected_sha256=pin,
            allow_collection=True,
            collect_dir=root / "collections",
            max_zip_bytes=1024 * 1024,
            max_zip_member_bytes=1024 * 1024,
            max_zip_total_bytes=1024 * 1024,
        )

        launches: list[list[str]] = []

        def fake_subprocess_run(cmd, **_kwargs):
            launches.append(list(cmd))
            raise AssertionError(f"engine launched after the exe changed: {cmd}")

        def swapping(original):
            def wrapper(*args, **kwargs):
                result = original(*args, **kwargs)
                exe.write_bytes(b"attacker-engine")  # same path, different bytes
                return result
            return wrapper

        operations = [
            ("_safe_copy_evidence_tree",
             lambda: m.analyze_artifact_folder_impl(cfg, str(host_a), work_on_copy=True)),
            ("_safe_extract_zip",
             lambda: m.analyze_triage_zip_impl(cfg, str(triage_zip))),
            ("_prepare_folders",
             lambda: m.correlate_hosts_impl(cfg, [str(host_a), str(host_b)])),
            ("_prepare_folders",
             lambda: m.expand_investigation_graph_impl(cfg, "FileName", "x.exe", 1, [str(host_a)])),
            ("collect_triage_package_gates",
             lambda: m.collect_triage_package_impl(cfg, "Case-1", acknowledge_live_response=True)),
        ]
        original_subprocess_run = m.subprocess.run
        m.subprocess.run = fake_subprocess_run
        try:
            for step_name, call in operations:
                exe.write_bytes(original_bytes)
                original_step = getattr(m, step_name)
                setattr(m, step_name, swapping(original_step))
                try:
                    result = call()
                finally:
                    setattr(m, step_name, original_step)
                assert "error" in result, (step_name, result)
                integrity = result.get("integrity") or {}
                assert integrity.get("code") == "IRCOLLECT_CHANGED_AFTER_VERIFICATION", (step_name, result)
                assert integrity["sha256_at_check"] == pin
                assert integrity["sha256"] == hashlib.sha256(b"attacker-engine").hexdigest()
                assert not cfg.work_dir.exists() or not any(cfg.work_dir.iterdir()), step_name
        finally:
            m.subprocess.run = original_subprocess_run
        assert launches == [], f"the swapped exe was launched: {launches}"

        # Control: with no swap, the same path reaches the engine exactly once.
        exe.write_bytes(original_bytes)
        seen: list[list[str]] = []

        def recording_run(cmd, **_kwargs):
            seen.append(list(cmd))
            return types.SimpleNamespace(returncode=1, stdout=b"", stderr=b"")

        m.subprocess.run = recording_run
        try:
            result = m.analyze_artifact_folder_impl(cfg, str(host_a))
        finally:
            m.subprocess.run = original_subprocess_run
        assert len(seen) == 1 and seen[0][0] == str(exe), seen
        assert "produced no summary JSON" in result["error"], result


def main() -> None:
    m = _load_module()
    assert "myirteam-core" in m.mcp.instructions

    # The server and ir_collect.config each derive PROJECT_ROOT; _resolve uses
    # the package copy, so both must agree.
    assert m.PROJECT_ROOT.resolve() == sys.modules["ir_collect.config"].PROJECT_ROOT.resolve()
    assert m._resolve("evidence") == (m.PROJECT_ROOT / "evidence").resolve()
    assert m.DEFAULT_IRCOLLECT_EXE == (
        m.PROJECT_ROOT / "External Tools" / "IR_Collect" / "IR_Collect.exe"
    )
    # decode_output: utf-16 and utf-8
    assert m.decode_output("測試".encode("utf-16")) == "測試"
    assert m.decode_output(b"hello") == "hello"
    assert m.decode_output(b"") == ""

    # _nonzero drops zero/falsey counts
    assert m._nonzero({"a": 3, "b": 0, "c": 1}) == {"a": 3, "c": 1}
    assert m._nonzero(None) == {}

    # Public MCP wrappers default to Evidence Envelope v1; legacy is off by
    # default and served only when the operator explicitly enables it.
    original_config = m.CONFIG
    m.CONFIG = m.Config(exe_path=Path("definitely-missing.exe"), evidence_roots=())
    try:
        with legacy_switch(None):
            refused_info = m.get_ircollect_info(response_format="legacy")
            assert refused_info["data"]["code"] == "LEGACY_RESPONSE_FORMAT_DISABLED"
        with legacy_switch("on"):
            legacy_info = m.get_ircollect_info(response_format="legacy")
            assert "error" in legacy_info and "evidence_id" not in legacy_info
        structured_info = m.get_ircollect_info()
        assert structured_info["status"] == "FAILED"
        assert structured_info["tool"] == "ir-collect/get_ircollect_info"
        assert structured_info["target"]["type"] == "project_contract"
        assert "error" in structured_info["data"]
    finally:
        m.CONFIG = original_config

    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        inside = root / "case1"
        inside.mkdir()
        sibling = root.parent / (root.name + "_evil")  # shares prefix but is NOT under root
        roots = (root,)

        # is_under_roots: prefix-safe containment
        assert m.is_under_roots(inside, roots) is True
        assert m.is_under_roots(root, roots) is True
        assert m.is_under_roots(sibling, roots) is False

        cfg = m.Config(exe_path=Path("nonexistent.exe"), evidence_roots=roots, work_dir=root / "work")

        (inside / "artifact.txt").write_text("synthetic", encoding="utf-8")
        copy_summary = m._safe_copy_evidence_tree(inside, root / "safe_copy")
        assert copy_summary["copied_file_count"] == 1
        assert copy_summary["copied_bytes"] == len("synthetic")
        assert (root / "safe_copy" / "artifact.txt").read_text(encoding="utf-8") == "synthetic"
        try:
            m._safe_copy_evidence_tree(inside, inside / "nested_copy")
        except ValueError as exc:
            assert "must not be inside" in str(exc)
        else:
            raise AssertionError("copy destination inside evidence source was not rejected")

        # validate_evidence_dir: happy path returns the resolved dir
        assert m.validate_evidence_dir(str(inside), cfg) == inside.resolve()

        # rejects: outside roots, nonexistent, empty, and empty-roots config
        for bad in (str(sibling), str(root / "missing"), ""):
            try:
                m.validate_evidence_dir(bad, cfg)
            except ValueError:
                pass
            else:
                raise AssertionError(f"expected ValueError for {bad!r}")
        try:
            m.validate_evidence_dir(str(inside), m.Config(exe_path=Path("x"), evidence_roots=()))
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError when no evidence roots configured")

    # shape_summary: caps evidence, maps fields, adds disclaimer + provenance
    raw = {
        "export_schema": "summary_v3",
        "tool_name": "IR_Collect",
        "tool_version": "0.24.2",
        "evidence_digest": "abc123",
        "host": "H1",
        "fact_count": 5,
        "fact_source_counts": {"BAM": 2, "Amcache": 0, "EventLog:Security": 1},
        "entity_type_counts": {"Path": 3, "Hash": 0},
        "guided_hunt": {
            "rule_matches": [{
                "id": "GH-EXEC-SUSPATH-001", "title": "t", "severity": "High",
                "attack_technique_id": "T1204",
                "evidence": [f"e{i}" for i in range(20)],
                "fact_ids": ["a", "b", "c"],
            }],
            "hypothesis_templates": [{"id": "GH-HYP", "title": "h", "question": "q", "why": "w", "extra": "drop"}],
        },
        "parser_notes": ["n"],
        "evidence": [{"relpath": "x", "sha256": "y", "size_bytes": 1}],
    }
    shaped = m.shape_summary(raw, {"analyzed_copy": True, "source_folder": "S", "exit_code": 0})
    rm = shaped["guided_hunt"]["rule_matches"][0]
    assert rm["id"] == "GH-EXEC-SUSPATH-001"
    assert len(rm["evidence"]) == m.MAX_EVIDENCE_PER_RULE          # capped from 20
    assert rm["fact_id_count"] == 3
    assert rm["assessment_status"] == "UNCONFIRMED"
    assert rm["requires_correlation"] is True
    assert shaped["fact_source_counts"] == {"BAM": 2, "EventLog:Security": 1}   # zero dropped
    assert shaped["entity_type_counts"] == {"Path": 3}
    assert shaped["coverage_reporting"]["fact_source_counts"] == "AVAILABLE"
    assert shaped["coverage_reporting"]["entity_type_counts"] == "AVAILABLE"
    assert shaped["provenance"]["tool_version"] == "0.24.2"
    assert shaped["provenance"]["analyzed_copy"] is True
    assert shaped["evidence_manifest_count"] == 1
    assert "leads" in shaped["disclaimer"].lower()
    assert set(shaped["guided_hunt"]["hypothesis_templates"][0].keys()) == {"id", "title", "question", "why"}
    missing_counts = m.shape_summary(
        {**raw, "fact_source_counts": {}, "entity_type_counts": {}},
        {"analyzed_copy": True},
    )
    assert missing_counts["coverage_reporting"]["fact_source_counts"] == "UNAVAILABLE"
    assert missing_counts["coverage_reporting"]["entity_type_counts"] == "UNAVAILABLE"
    assert "does not mean" in missing_counts["coverage_reporting"]["note"]

    # shape_correlation: maps + caps + counts
    corr_raw = {
        "export_schema": "correlation_v1", "tool_name": "IR_Collect", "tool_version": "0.24.2",
        "host_count": 2, "entity_types": ["Hash"],
        "hosts": [{"host": "A", "case_id": "c", "fact_count": 3, "evidence_digest": "d", "extra": "x"}],
        "shared_entities": [{"entity_type": "Hash", "value": f"h{i}", "host_count": 2} for i in range(150)],
        "temporal_correlations": [],
    }
    sc = m.shape_correlation(corr_raw, {"analyzed_copy": True})
    assert sc["shared_entity_count"] == 150
    assert len(sc["shared_entities"]) == m.MAX_SHARED_ENTITIES     # capped from 150
    assert sc["truncated"] is True
    assert sc["provenance"]["tool_version"] == "0.24.2"
    assert set(sc["hosts"][0].keys()) == {"host", "case_id", "fact_count", "evidence_digest"}  # 'extra' dropped

    # shape_graph: seed passthrough + node/edge lists
    graph_raw = {
        "export_schema": "graph_v1", "tool_name": "IR_Collect", "tool_version": "0.24.2",
        "seed_type": "Hash", "seed_value": "abc", "max_depth": 2, "node_count": 2, "edge_count": 1,
        "nodes": [{"type": "Hash", "value": "abc", "depth": 0}, {"type": "FileName", "value": "x.exe", "depth": 1}],
        "edges": [{"from_type": "Hash", "from_value": "abc", "to_type": "FileName", "to_value": "x.exe", "depth": 1}],
    }
    sg = m.shape_graph(graph_raw, {"analyzed_copy": True})
    assert sg["seed_type"] == "Hash" and sg["seed_value"] == "abc"
    assert len(sg["nodes"]) == 2 and len(sg["edges"]) == 1
    assert sg["truncated"] is False

    # ingest dispatch: schema detection + allowlist
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        cfg = m.Config(exe_path=Path("x"), evidence_roots=(root,), work_dir=root / "w")
        rep = root / "summary.json"
        rep.write_text(json.dumps(raw), encoding="utf-8")
        ing = m.ingest_analysis_report_impl(cfg, str(rep))
        assert ing["provenance"]["export_schema"] == "summary_v3"
        assert ing["provenance"]["ingested"] is True
        # unknown schema -> error
        bad = root / "bad.json"
        bad.write_text(json.dumps({"export_schema": "nope"}), encoding="utf-8")
        assert "error" in m.ingest_analysis_report_impl(cfg, str(bad))
        bad.write_text(json.dumps({"export_schema": ["summary_v3"]}), encoding="utf-8")
        assert "error" in m.ingest_analysis_report_impl(cfg, str(bad)), "unhashable schema must not raise"
        # outside roots -> error
        assert "error" in m.ingest_analysis_report_impl(cfg, str(root.parent / "elsewhere.json"))

    # collection tool: evidence-id validation + double-gate + result shaping (mocked run, NO real -c)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        dummy_exe = root / "IR_Collect.exe"
        dummy_exe.write_text("x")
        verified_integrity = m.ircollect_integrity_status(
            m.Config(
                exe_path=dummy_exe,
                expected_sha256=hashlib.sha256(b"x").hexdigest(),
            )
        )
        assert verified_integrity["status"] == "SUCCESS"
        rejected_integrity = m.ircollect_integrity_status(
            m.Config(exe_path=dummy_exe, expected_sha256="0" * 64)
        )
        assert rejected_integrity["status"] == "FAILED"

        assert m.safe_evidence_id("MyCase-01") == "MyCase-01"
        assert m.safe_evidence_id("").startswith("triage_")
        for bad in ("a/b", "..", "a b", "x" * 65, "a\\b"):
            try:
                m.safe_evidence_id(bad)
            except ValueError:
                pass
            else:
                raise AssertionError(f"expected ValueError for evidence_id {bad!r}")

        # gate 1: collection disabled by deployment
        off = m.Config(exe_path=dummy_exe, evidence_roots=(root,), work_dir=root / "w", allow_collection=False)
        r = m.collect_triage_package_impl(off, "C1", acknowledge_live_response=True)
        assert r.get("gated") is True and "error" in r

        # gate 2: enabled but caller did not acknowledge
        on = m.Config(exe_path=dummy_exe, evidence_roots=(root,), work_dir=root / "w",
                      allow_collection=True, collect_dir=root / "col")
        r = m.collect_triage_package_impl(on, "C1", acknowledge_live_response=False)
        assert r.get("requires_acknowledgement") is True

        # both gates open: mock the subprocess to fake a produced ZIP
        original = m.run_ircollect
        def fake_run(c, args, cwd=None, timeout=None, *, verified_sha256):
            eid = args[1]
            Path(cwd).mkdir(parents=True, exist_ok=True)
            (Path(cwd) / (eid + ".zip")).write_bytes(b"PKfake")
            return (0, "", "")
        m.run_ircollect = fake_run
        try:
            r = m.collect_triage_package_impl(on, "MyCase-01", acknowledge_live_response=True)
        finally:
            m.run_ircollect = original
        assert "error" not in r, r
        assert r["evidence_id"] == "MyCase-01"
        assert r["zip_path"].endswith("MyCase-01.zip")
        assert r["sha256"] == hashlib.sha256(b"PKfake").hexdigest()
        assert r["operator_approval"]["method"] == "not_requested"

        # gate 3: operator approval through MCP elicitation fails closed
        approval = types.SimpleNamespace
        decline = m.evaluate_collection_approval("decline", None)
        assert "error" in decline and decline["operator_approval"]["approved"] is False
        cancel = m.evaluate_collection_approval("cancel", None)
        assert "error" in cancel
        unticked = m.evaluate_collection_approval(
            "accept", approval(approve_live_collection=False, operator="a1", reason="")
        )
        assert "error" in unticked
        anonymous = m.evaluate_collection_approval(
            "accept", approval(approve_live_collection=True, operator="  ", reason="")
        )
        assert "error" in anonymous and "operator" in anonymous["error"]
        truthy_string = m.evaluate_collection_approval(
            "accept", approval(approve_live_collection="true", operator="a1", reason="")
        )
        assert "error" in truthy_string, "only a real boolean True may approve"
        approved = m.evaluate_collection_approval(
            "accept", approval(approve_live_collection=True, operator="analyst-01", reason="JSM-123")
        )
        assert approved["approved"] is True
        assert approved["operator_approval"]["operator"] == "analyst-01"
        assert approved["operator_approval"]["method"] == "mcp_elicitation"

        # gate evaluation must return one stable auto-generated evidence ID
        gates = m.collect_triage_package_gates(on, "", acknowledge_live_response=True)
        assert gates["ready"] is True and gates["evidence_id"].startswith("triage_")

    # analyze_triage_zip: safe extraction accepts benign, rejects Zip-Slip traversal
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        good = root / "good.zip"
        with zipfile.ZipFile(good, "w") as z:
            z.writestr("WKSTN-07/system_info.txt", "Hostname: X\n")
        extraction = m._safe_extract_zip(good, root / "out_good")
        assert (root / "out_good" / "WKSTN-07" / "system_info.txt").is_file()
        assert extraction["member_count"] == 1
        assert extraction["extracted_file_count"] == 1
        assert extraction["extracted_bytes"] == len("Hostname: X\n")

        evil = root / "evil.zip"
        with zipfile.ZipFile(evil, "w") as z:
            z.writestr("../escape.txt", "pwned")
        try:
            m._safe_extract_zip(evil, root / "out_evil")
        except ValueError:
            pass
        else:
            raise AssertionError("Zip-Slip traversal entry was not rejected")
        assert not (root / "escape.txt").exists()

        collision = root / "collision.zip"
        with zipfile.ZipFile(collision, "w") as z:
            z.writestr("Case/File.txt", "one")
            z.writestr("case/file.TXT", "two")
        try:
            m._safe_extract_zip(collision, root / "out_collision")
        except ValueError as exc:
            assert "case-colliding" in str(exc)
        else:
            raise AssertionError("case-colliding ZIP members were not rejected")

        symlink = root / "symlink.zip"
        with zipfile.ZipFile(symlink, "w") as z:
            info = zipfile.ZipInfo("link.txt")
            info.create_system = 3
            info.external_attr = 0o120777 << 16
            z.writestr(info, "target.txt")
        try:
            m._safe_extract_zip(symlink, root / "out_symlink")
        except ValueError as exc:
            assert "symbolic-link" in str(exc)
        else:
            raise AssertionError("symlink ZIP member was not rejected")

        oversized = root / "oversized.zip"
        with zipfile.ZipFile(oversized, "w") as z:
            z.writestr("large.bin", b"12345")
        try:
            m._safe_extract_zip(
                oversized,
                root / "out_oversized",
                max_member_bytes=4,
            )
        except ValueError as exc:
            assert "IRCOLLECT_MAX_ZIP_MEMBER_BYTES" in str(exc)
        else:
            raise AssertionError("oversized ZIP member was not rejected")

        dummy_exe = root / "IR_Collect.exe"
        dummy_exe.write_bytes(b"fake")
        cfg = m.Config(
            exe_path=dummy_exe,
            evidence_roots=(root,),
            work_dir=root / "analysis_work",
            max_zip_bytes=1024 * 1024,
            max_zip_member_bytes=1024 * 1024,
            max_zip_total_bytes=1024 * 1024,
        )
        original_run = m.run_ircollect

        def fake_analyze(_cfg, args, cwd=None, timeout=None, *, verified_sha256):
            Path(args[-1]).write_text(json.dumps(raw), encoding="utf-8")
            return (0, "", "")

        m.run_ircollect = fake_analyze
        try:
            analyzed = m.analyze_triage_zip_impl(cfg, str(good))
        finally:
            m.run_ircollect = original_run
        assert "error" not in analyzed, analyzed
        assert analyzed["provenance"]["source_zip_sha256_before"] == analyzed["provenance"]["source_zip_sha256_after"]
        assert analyzed["archive_extraction"]["extracted_file_count"] == 1
        assert not cfg.work_dir.exists() or not any(cfg.work_dir.iterdir())

    check_exe_swap_after_integrity_check(m)

    print("ir-collect helper tests passed.")


if __name__ == "__main__":
    main()

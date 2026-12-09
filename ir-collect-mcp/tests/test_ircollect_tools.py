"""Tool-level tests for the ir-collect MCP server (ir-collect-mcp/server.py).

9SEC_EvidW.exe is never executed: run_ircollect is replaced by a fake engine
that writes the output JSON IR_Collect would write. The tests check that:
- every offline tool refuses paths outside the evidence roots and a missing or
  tampered engine before running it;
- the engine only ever sees work-dir copies (work_on_copy=True), the source
  evidence is unchanged, and the work dir is cleaned up;
- engine failures (no output, bad JSON, copy errors) are reported, not raised;
- results come back as Evidence Envelopes with the right tool name and target;
- load_config parses, bounds, and defaults its environment safely.

Source-only: the MCP SDK is replaced by a stub, and the ledger is off.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import types
from typing import Any
import zipfile

ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = ROOT / "server.py"

SUMMARY = {
    "export_schema": "summary_v3",
    "tool_name": "IR_Collect",
    "tool_version": "0.24.2",
    "host": "WKSTN-07",
    "fact_count": 2,
    "fact_source_counts": {"prefetch": 2, "amcache": 0},
    "guided_hunt": {
        "rule_matches": [{"id": "R1", "title": "Run key", "severity": "medium", "fact_ids": [1, 2]}]
    },
}
CORRELATION = {
    "export_schema": "correlation_v1",
    "host_count": 2,
    "hosts": [{"host": "A"}, {"host": "B"}],
    "shared_entities": [{"entity_type": "Hash", "value": "abc", "host_count": 2}],
    "temporal_correlations": [],
}
GRAPH = {
    "export_schema": "graph_v1",
    "seed_type": "Hash",
    "seed_value": "abc",
    "nodes": [{"type": "Hash", "value": "abc", "depth": 0}],
    "edges": [],
}


def load_module() -> types.ModuleType:
    os.environ["MYIRTEAM_LEDGER"] = "off"
    os.environ.pop("MYIRTEAM_LEGACY_RESPONSE_FORMAT", None)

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
    spec = importlib.util.spec_from_file_location("ir_collect_tools_test", MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclass resolves __module__ via sys.modules
    spec.loader.exec_module(module)
    return module


class FakeEngine:
    """Writes the JSON IR_Collect would write for -analyze / -correlate / -graph."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.mode = "ok"  # ok | no_output | bad_json

    def __call__(self, cfg: Any, args: list[str], cwd: Path | None = None, timeout: int | None = None):
        self.calls.append(list(args))
        if args[0] == "-analyze":
            out, payload = Path(args[2]), SUMMARY
        elif args[0] == "-correlate":
            out, payload = Path(args[1]), CORRELATION
        elif args[0] == "-graph":
            out, payload = Path(args[4]), GRAPH
        else:
            raise AssertionError(f"unexpected engine args {args}")
        if self.mode == "ok":
            out.write_text(json.dumps(payload), encoding="utf-8")
        elif self.mode == "bad_json":
            out.write_text("{not json", encoding="utf-8")
        return (3 if self.mode == "no_output" else 0, "stdout text", "stderr text")


def snapshot_tree(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def assert_envelope(envelope: Any, tool: str, target_type: str, status: str) -> dict:
    assert isinstance(envelope, dict) and envelope.get("schema_version") == "1.0", envelope
    assert envelope["tool"] == f"ir-collect/{tool}", envelope["tool"]
    assert envelope["target"]["type"] == target_type, envelope["target"]
    assert envelope["status"] == status, (envelope["status"], envelope["data"])
    return envelope


def check_offline_tools(m: types.ModuleType, temp: Path) -> None:
    evidence = temp / "evidence"
    host_a = evidence / "WKSTN-07"
    host_b = evidence / "FILE-SRV01"
    for host in (host_a, host_b):
        (host / "csv").mkdir(parents=True)
        (host / "csv" / "prefetch.csv").write_text("name\nx.exe\n", encoding="utf-8")
    triage_zip = evidence / "triage.zip"
    with zipfile.ZipFile(triage_zip, "w") as archive:
        archive.writestr("WKSTN-07/csv/prefetch.csv", "name\nx.exe\n")
    outside = temp / "outside"
    outside.mkdir()
    exe = temp / "9SEC_EvidW.exe"
    exe.write_bytes(b"engine")
    work_dir = temp / "work"
    cfg = m.Config(
        exe_path=exe.resolve(),
        evidence_roots=(evidence.resolve(),),
        work_dir=work_dir,
        expected_sha256=hashlib.sha256(b"engine").hexdigest(),
    )
    before = snapshot_tree(evidence)

    engine = FakeEngine()
    original_config, original_run = m.CONFIG, m.run_ircollect
    m.CONFIG, m.run_ircollect = cfg, engine
    try:
        # --- analyze_artifact_folder on a copy
        result = assert_envelope(
            m.analyze_artifact_folder(str(host_a)), "analyze_artifact_folder", "artifact_folder", "SUCCESS"
        )
        data = result["data"]
        assert data["fact_count"] == 2 and data["fact_source_counts"] == {"prefetch": 2}
        assert data["guided_hunt"]["rule_matches"][0]["fact_id_count"] == 2
        assert data["provenance"]["analyzed_copy"] is True
        assert data["provenance"]["analyzer_sha256"] == hashlib.sha256(b"engine").hexdigest()
        assert data["copy_summary"]["copied_file_count"] == 1, data["copy_summary"]
        analyzed = Path(engine.calls[-1][1])
        assert analyzed != host_a.resolve() and work_dir.resolve() in analyzed.resolve().parents
        # A folder of arbitrary CSVs carries no IR_Collect or UAC marker.
        assert data["input_layout"]["kind"] == "unrecognized", data["input_layout"]
        assert data["input_layout"]["scanned_file_count"] == 1

        # work_on_copy=False is refused unless the operator allowed it ...
        calls_before = len(engine.calls)
        refused = m.analyze_artifact_folder(str(host_a), work_on_copy=False)
        assert "IRCOLLECT_ALLOW_IN_PLACE" in json.dumps(refused), refused
        refused = m.correlate_hosts([str(host_a), str(host_a)], work_on_copy=False)
        assert "IRCOLLECT_ALLOW_IN_PLACE" in json.dumps(refused), refused
        assert len(engine.calls) == calls_before, "the engine must not run in place without opt-in"
        # ... and with the opt-in it analyzes the source in place and says so.
        cfg.allow_in_place = True
        direct = m.analyze_artifact_folder(str(host_a), work_on_copy=False)
        cfg.allow_in_place = False
        assert Path(engine.calls[-1][1]) == host_a.resolve()
        assert "warning" in direct["data"]["provenance"]

        # --- analyze_triage_zip: extraction + before/after hash
        zipped = assert_envelope(m.analyze_triage_zip(str(triage_zip)), "analyze_triage_zip", "triage_zip", "SUCCESS")
        provenance = zipped["data"]["provenance"]
        assert provenance["source_zip_sha256_before"] == provenance["source_zip_sha256_after"]
        assert provenance["source_zip_sha256_before"] == hashlib.sha256(triage_zip.read_bytes()).hexdigest()
        assert zipped["data"]["archive_extraction"]["extracted_bytes"] == len("name\nx.exe\n")
        assert "changed during offline analysis" not in json.dumps(zipped["data"].get("load_warnings", []))
        assert zipped["data"]["input_layout"]["kind"] == "unrecognized"

        # --- a UAC .tar.gz goes through the same tool: names Windows cannot
        # store are encoded, links are skipped, and the layout comes from the
        # member names read during the single extraction pass.
        uac_tar = evidence / "uac-web01-linux-20261210.tar.gz"
        with tarfile.open(uac_tar, "w:gz") as tar:
            for name, payload in (("uac.log", b"UAC"), ("[root]/home/u/a:b.txt", b"colon")):
                info = tarfile.TarInfo(name)
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
            link = tarfile.TarInfo("[root]/etc/localtime")
            link.type = tarfile.SYMTYPE
            link.linkname = "/usr/share/zoneinfo/UTC"
            tar.addfile(link)
        calls_before = len(engine.calls)
        tarred = assert_envelope(m.analyze_triage_zip(str(uac_tar)), "analyze_triage_zip", "triage_zip", "SUCCESS")
        assert len(engine.calls) == calls_before + 1 and engine.calls[-1][0] == "-analyze"
        extraction = tarred["data"]["archive_extraction"]
        assert extraction["archive_format"] == "tar.gz"
        assert extraction["renamed_member_count"] == 1
        assert extraction["skipped_members_by_kind"] == {"symbolic_link": 1}
        assert tarred["data"]["input_layout"]["kind"] == "uac"
        assert "ZIP archives only" in tarred["data"]["input_layout"]["member_tools_note"]
        tar_provenance = tarred["data"]["provenance"]
        assert tar_provenance["source_zip_sha256_before"] == hashlib.sha256(uac_tar.read_bytes()).hexdigest()
        bad_tar = evidence / "broken.tgz"
        bad_tar.write_bytes(b"not gzip")
        broken_tar = m.analyze_triage_zip(str(bad_tar))["data"]
        assert "could not extract TAR" in broken_tar["error"]
        assert broken_tar["input_layout"]["kind"] == "undetermined", broken_tar
        # A truncated gzip stream is an extraction error with a layout, not an exception.
        bad_tar.write_bytes(uac_tar.read_bytes()[:3])
        truncated = m.analyze_triage_zip(str(bad_tar))["data"]
        assert "could not extract TAR" in truncated["error"], truncated
        assert truncated["input_layout"]["kind"] == "undetermined", truncated
        bad_tar.unlink()
        uac_tar.unlink()

        # --- correlate_hosts / expand_investigation_graph
        correlated = assert_envelope(
            m.correlate_hosts([str(host_a), str(host_b)]), "correlate_hosts", "multi_host_artifacts", "SUCCESS"
        )
        assert correlated["data"]["shared_entity_count"] == 1
        args = engine.calls[-1]
        assert args[0] == "-correlate" and len(args) == 4
        assert all(work_dir.resolve() in Path(item).resolve().parents for item in args[2:]), args
        assert correlated["target"]["identifier"] == "2 artifact folder(s)"

        graph = assert_envelope(
            m.expand_investigation_graph(" Hash ", " abc ", 2, [str(host_a)]),
            "expand_investigation_graph",
            "multi_host_artifacts",
            "SUCCESS",
        )
        assert engine.calls[-1][:4] == ["-graph", "Hash", "abc", "2"]
        assert graph["data"]["seed_value"] == "abc"

        # --- refusals that must not run the engine
        runs = len(engine.calls)
        refused = [
            m.analyze_artifact_folder(str(outside)),
            m.analyze_artifact_folder(str(evidence / "missing")),
            m.analyze_triage_zip(str(host_a / "csv" / "prefetch.csv")),  # not a .zip
            m.correlate_hosts([str(host_a)]),
            m.correlate_hosts([str(host_a), str(outside)]),
            m.expand_investigation_graph("", "abc", 2, [str(host_a)]),
            m.expand_investigation_graph("Hash", "abc", 0, [str(host_a)]),
            m.expand_investigation_graph("Hash", "abc", m.MAX_GRAPH_DEPTH + 1, [str(host_a)]),
            m.expand_investigation_graph("Hash", "abc", "deep", [str(host_a)]),
            m.expand_investigation_graph("Hash", "abc", 2, []),
            # seed values come from evidence: no engine options, no control characters
            m.expand_investigation_graph("-c", "abc", 2, [str(host_a)]),
            m.expand_investigation_graph("Hash", "-out", 2, [str(host_a)]),
            m.expand_investigation_graph("Hash", "/x", 2, [str(host_a)]),
            m.expand_investigation_graph("Hash", "@args.txt", 2, [str(host_a)]),
            m.expand_investigation_graph("Hash", "a\x00b", 2, [str(host_a)]),
            m.expand_investigation_graph("Hash", "x" * 2000, 2, [str(host_a)]),
        ]
        for envelope in refused:
            assert envelope["status"] == "FAILED", envelope["data"]
            assert "error" in envelope["data"]
        bad_zip = evidence / "broken.zip"
        bad_zip.write_bytes(b"not a zip")
        broken = m.analyze_triage_zip(str(bad_zip))["data"]
        assert "could not extract ZIP" in broken["error"]
        # Routing metadata survives the failure: a ZIP that cannot be read is undetermined.
        assert broken["input_layout"]["kind"] == "undetermined", broken
        bad_zip.unlink()
        assert len(engine.calls) == runs, "refused requests must not run IR_Collect"

        # --- engine produced no output / invalid JSON
        for mode, expected in (("no_output", "produced no"), ("bad_json", "could not read/parse")):
            engine.mode = mode
            for envelope in (
                m.analyze_artifact_folder(str(host_a)),
                m.analyze_triage_zip(str(triage_zip)),
                m.correlate_hosts([str(host_a), str(host_b)]),
            ):
                assert envelope["status"] == "FAILED" and expected in envelope["data"]["error"], envelope["data"]
            for envelope in (m.analyze_artifact_folder(str(host_a)), m.analyze_triage_zip(str(triage_zip))):
                # An engine failure still carries input_layout so the workflow can route raw artifacts.
                assert envelope["data"]["input_layout"]["kind"] == "unrecognized", envelope["data"]
            no_output = m.analyze_artifact_folder(str(host_a))
            if mode == "no_output":
                assert no_output["data"]["exit_code"] == 3 and no_output["data"]["stderr"] == "stderr text"
        engine.mode = "ok"

        # --- a copy failure is reported, not raised (single and multi folder)
        original_copy = m._safe_copy_evidence_tree
        original_workspace_copy = sys.modules["ir_collect.workspace"]._safe_copy_evidence_tree

        def failing_copy(source: Path, destination: Path) -> dict[str, int]:
            raise PermissionError(f"locked: {source}")

        m._safe_copy_evidence_tree = failing_copy
        sys.modules["ir_collect.workspace"]._safe_copy_evidence_tree = failing_copy
        try:
            runs = len(engine.calls)
            single = m.analyze_artifact_folder(str(host_a))
            assert "could not safely copy" in single["data"]["error"], single["data"]
            multi = m.correlate_hosts([str(host_a), str(host_b)])
            assert multi["status"] == "FAILED" and "could not prepare evidence folders" in multi["data"]["error"], multi["data"]
            graph_copy = m.expand_investigation_graph("Hash", "abc", 1, [str(host_a)])
            assert "could not prepare evidence folders" in graph_copy["data"]["error"]
            assert len(engine.calls) == runs
        finally:
            m._safe_copy_evidence_tree = original_copy
            sys.modules["ir_collect.workspace"]._safe_copy_evidence_tree = original_workspace_copy

        # --- missing or tampered engine: refuse before running
        runs = len(engine.calls)
        for broken in (
            m.Config(exe_path=temp / "absent.exe", evidence_roots=cfg.evidence_roots, work_dir=work_dir),
            m.Config(
                exe_path=exe.resolve(), evidence_roots=cfg.evidence_roots, work_dir=work_dir, expected_sha256="0" * 64
            ),
            m.Config(exe_path=exe.resolve(), evidence_roots=cfg.evidence_roots, work_dir=work_dir),
        ):
            m.CONFIG = broken
            for envelope in (
                m.analyze_artifact_folder(str(host_a)),
                m.analyze_triage_zip(str(triage_zip)),
                m.correlate_hosts([str(host_a), str(host_b)]),
                m.expand_investigation_graph("Hash", "abc", 1, [str(host_a)]),
            ):
                assert envelope["status"] == "FAILED", envelope["data"]
        assert len(engine.calls) == runs, "an unverified engine must never run"

        # --- a missing pin refuses with a structured code; get_ircollect_info stays informational
        unpinned = m.Config(exe_path=exe.resolve(), evidence_roots=cfg.evidence_roots, work_dir=work_dir)
        m.CONFIG = unpinned
        for refused in (
            m.analyze_artifact_folder(str(host_a)),
            m.analyze_triage_zip(str(triage_zip)),
            m.correlate_hosts([str(host_a), str(host_b)]),
            m.expand_investigation_graph("Hash", "abc", 1, [str(host_a)]),
        ):
            assert refused["status"] == "FAILED", refused
            assert refused["data"]["integrity"]["code"] == "IRCOLLECT_PIN_MISSING", refused["data"]
            assert "IRCOLLECT_EXPECTED_SHA256" in refused["data"]["error"]
        unpinned_info = assert_envelope(m.get_ircollect_info(), "get_ircollect_info", "project_contract", "SUCCESS")
        assert unpinned_info["data"]["integrity"] == {"expected_sha256": None, "match": None}
        assert unpinned_info["data"]["exe"]["sha256"] == hashlib.sha256(b"engine").hexdigest()
        assert any("IRCOLLECT_PIN_MISSING" in note for note in unpinned_info["data"]["notes"])
        assert len(engine.calls) == runs, "an unpinned engine must never run"
        m.CONFIG = cfg

        # --- the binding check is inside run_ircollect: a binary swapped after the
        # fail-fast check (here, during the evidence copy) is refused at launch
        launched: list[Any] = []

        def record_launch(cmd, **kwargs):
            launched.append(cmd)
            raise AssertionError("a swapped engine must never be launched")

        original_copy, original_subprocess_run = m._safe_copy_evidence_tree, m.subprocess.run

        def copy_then_swap(src, dst):
            summary = original_copy(src, dst)
            exe.write_bytes(b"swapped")
            return summary

        m.run_ircollect, m.subprocess.run, m._safe_copy_evidence_tree = original_run, record_launch, copy_then_swap
        try:
            swapped = m.analyze_artifact_folder(str(host_a))
        finally:
            m.run_ircollect, m.subprocess.run, m._safe_copy_evidence_tree = engine, original_subprocess_run, original_copy
            exe.write_bytes(b"engine")
        assert swapped["status"] == "FAILED", swapped
        assert swapped["data"]["integrity"]["code"] == "IRCOLLECT_PIN_MISMATCH", swapped["data"]
        assert launched == []

        # --- get_ircollect_info and ingest_analysis_report through the tool layer
        info = assert_envelope(m.get_ircollect_info(), "get_ircollect_info", "project_contract", "SUCCESS")
        assert info["data"]["integrity"]["match"] is True
        report = evidence / "summary.json"
        report.write_text(json.dumps(SUMMARY), encoding="utf-8")
        ingested = assert_envelope(
            m.ingest_analysis_report(str(report)), "ingest_analysis_report", "analysis_report", "SUCCESS"
        )
        assert ingested["data"]["provenance"]["ingested"] is True
        report.unlink()
    finally:
        m.CONFIG, m.run_ircollect = original_config, original_run

    assert snapshot_tree(evidence) == before, "source evidence must be unchanged"
    leftovers = list(work_dir.iterdir()) if work_dir.exists() else []
    assert leftovers == [], f"work dirs must be cleaned up: {leftovers}"


class FakeCompleted:
    def __init__(self, returncode: int, stdout: bytes, stderr: bytes) -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def check_run_ircollect(m: types.ModuleType, temp: Path) -> None:
    exe = temp / "run" / "9SEC_EvidW.exe"
    exe.parent.mkdir()
    exe.write_bytes(b"pinned-engine")
    pin = hashlib.sha256(b"pinned-engine").hexdigest()
    cfg = m.Config(exe_path=exe, analyze_timeout=11, expected_sha256=pin)
    seen: list[dict[str, Any]] = []
    outcome: dict[str, Any] = {}

    def fake_run(cmd, **kwargs):
        seen.append({"cmd": cmd, **kwargs})
        if "raise" in outcome:
            raise outcome["raise"]
        return FakeCompleted(0, "結果".encode("utf-16"), b"warn")

    original = m.subprocess.run
    m.subprocess.run = fake_run
    try:
        assert m.run_ircollect(cfg, ["-analyze", "a", "b"]) == (0, "結果", "warn")
        assert seen[-1]["cmd"] == [str(cfg.exe_path), "-analyze", "a", "b"]
        assert seen[-1]["timeout"] == 11 and seen[-1]["cwd"] is None and seen[-1]["check"] is False
        m.run_ircollect(cfg, ["-c", "X"], cwd=temp, timeout=5)
        assert seen[-1]["timeout"] == 5 and seen[-1]["cwd"] == str(temp)
        outcome["raise"] = subprocess.TimeoutExpired("x", 11)
        assert m.run_ircollect(cfg, []) == (-1, "", "IR_Collect timed out after 11s.")
        outcome["raise"] = OSError("denied")
        rc, _out, err = m.run_ircollect(cfg, [])
        assert rc == -1 and err.startswith("failed to launch IR_Collect")
        outcome.pop("raise")

        # run_ircollect verifies the pin itself: a direct call cannot run an unverified engine
        launches = len(seen)
        for bad_cfg, code in (
            (m.Config(exe_path=exe, analyze_timeout=11), "IRCOLLECT_PIN_MISSING"),
            (m.Config(exe_path=exe, analyze_timeout=11, expected_sha256="0" * 64), "IRCOLLECT_PIN_MISMATCH"),
            (m.Config(exe_path=temp / "run" / "absent.exe", expected_sha256=pin), "IRCOLLECT_EXE_MISSING"),
        ):
            try:
                m.run_ircollect(bad_cfg, ["-analyze", "a", "b"])
            except m.EngineIntegrityError as exc:
                assert exc.integrity["status"] == "FAILED" and exc.integrity["code"] == code, exc.integrity
            else:
                raise AssertionError(f"run_ircollect ran an engine that should fail with {code}")
        # the fail-fast check passes, then the binary is swapped before the run
        assert m.ircollect_integrity_status(cfg)["status"] == "SUCCESS"
        exe.write_bytes(b"swapped-engine")
        try:
            m.run_ircollect(cfg, ["-analyze", "a", "b"])
        except m.EngineIntegrityError as exc:
            assert exc.integrity["code"] == "IRCOLLECT_PIN_MISMATCH"
        else:
            raise AssertionError("a binary swapped after the fail-fast check must not run")
        assert len(seen) == launches, "subprocess.run must never be reached for an unverified engine"
        exe.write_bytes(b"pinned-engine")
        # the verifying handle is released after the run, so the file can be replaced again
        assert m.run_ircollect(cfg, [])[0] == 0
        exe.write_bytes(b"pinned-engine")
    finally:
        m.subprocess.run = original


def check_engine_lock_windows(m: types.ModuleType, temp: Path) -> None:
    """On Windows the verified engine cannot be written, deleted, or replaced while it runs."""
    if os.name != "nt":
        print("note: engine file-lock checks run on Windows only.")
        return
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    source = system_root / "System32" / "hostname.exe"
    # Fail rather than skip: a silently skipped lock check would hide a broken lock.
    assert source.is_file(), f"{source} is required for the Windows engine file-lock check"
    lock_dir = temp / "lock"
    lock_dir.mkdir()
    exe = lock_dir / "9SEC_EvidW.exe"
    exe.write_bytes(source.read_bytes())
    other = lock_dir / "other.exe"
    other.write_bytes(b"replacement")
    cfg = m.Config(exe_path=exe, analyze_timeout=30, expected_sha256=hashlib.sha256(exe.read_bytes()).hexdigest())
    with m.verified_engine(cfg) as integrity:
        assert integrity["verified"] is True
        for attempt in (
            lambda: open(exe, "r+b").close(),
            lambda: exe.unlink(),
            lambda: os.replace(other, exe),
            lambda: exe.rename(lock_dir / "moved.exe"),
        ):
            try:
                attempt()
            except PermissionError:
                pass
            else:
                raise AssertionError("the verified engine must be locked against writers and deleters")
    # the real loader can still start the locked binary
    rc, out, err = m.run_ircollect(cfg, [])
    assert rc == 0 and out.strip(), (rc, out, err)
    # and the lock is released afterwards
    open(exe, "r+b").close()


def check_load_config(m: types.ModuleType, temp: Path) -> None:
    keys = [
        "IRCOLLECT_EXE", "IRCOLLECT_EVIDENCE_ROOTS", "IRCOLLECT_WORK_DIR", "IRCOLLECT_ANALYZE_TIMEOUT",
        "IRCOLLECT_COLLECT_DIR", "IRCOLLECT_COLLECT_TIMEOUT", "IRCOLLECT_MAX_ZIP_BYTES",
        "IRCOLLECT_MAX_ZIP_MEMBER_BYTES", "IRCOLLECT_MAX_ZIP_TOTAL_BYTES", "IRCOLLECT_EXPECTED_SHA256",
        "IRCOLLECT_ALLOW_COLLECTION", "IRCOLLECT_REQUIRE_ELICITATION",
    ]
    saved = {key: os.environ.get(key) for key in keys}
    try:
        for key in keys:
            os.environ.pop(key, None)
        default = m.load_config()
        assert default.exe_path == m.DEFAULT_IRCOLLECT_EXE.resolve()
        assert default.expected_sha256 == m.BUNDLED_IRCOLLECT_SHA256, "the default exe is pinned"
        assert default.evidence_roots == () and default.allow_collection is False
        assert default.require_elicitation is True, "operator approval is required by default"
        assert default.analyze_timeout == m.DEFAULT_ANALYZE_TIMEOUT

        roots = [temp / "r1", temp / "r2"]
        os.environ.update(
            {
                "IRCOLLECT_EXE": str(temp / "custom.exe"),
                "IRCOLLECT_EVIDENCE_ROOTS": os.pathsep.join([str(roots[0]), " ", str(roots[1])]),
                "IRCOLLECT_WORK_DIR": str(temp / "w"),
                "IRCOLLECT_ANALYZE_TIMEOUT": "not-a-number",
                "IRCOLLECT_COLLECT_TIMEOUT": "42",
                "IRCOLLECT_MAX_ZIP_BYTES": "1",
                "IRCOLLECT_MAX_ZIP_MEMBER_BYTES": str(10**15),
                "IRCOLLECT_MAX_ZIP_TOTAL_BYTES": "junk",
                "IRCOLLECT_EXPECTED_SHA256": " ABCDEF ",
                "IRCOLLECT_ALLOW_COLLECTION": "1",
                "IRCOLLECT_REQUIRE_ELICITATION": "off",
            }
        )
        custom = m.load_config()
        assert custom.exe_path == (temp / "custom.exe").resolve()
        assert custom.expected_sha256 == "abcdef", "the operator pin is normalised, not replaced"
        assert custom.evidence_roots == tuple(root.resolve() for root in roots)
        assert custom.work_dir == (temp / "w").resolve()
        assert custom.collect_dir == (temp / "w").resolve() / "collections"
        assert custom.analyze_timeout == m.DEFAULT_ANALYZE_TIMEOUT and custom.collect_timeout == 42
        assert custom.max_zip_bytes == 1024, "lower bound"
        assert custom.max_zip_member_bytes == 64 * 1024**3, "upper bound"
        assert custom.max_zip_total_bytes == m.DEFAULT_MAX_ZIP_TOTAL_BYTES
        assert custom.allow_collection is True and custom.require_elicitation is False

        os.environ["IRCOLLECT_EXPECTED_SHA256"] = ""
        unpinned = m.load_config()
        assert unpinned.expected_sha256 is None, "a custom exe has no implicit pin"
        (temp / "custom.exe").write_bytes(b"replacement")
        refused = m.ircollect_integrity_status(unpinned)
        assert refused["status"] == "FAILED" and refused["code"] == "IRCOLLECT_PIN_MISSING", refused
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def main() -> None:
    m = load_module()
    with tempfile.TemporaryDirectory() as temp_dir:
        temp = Path(temp_dir).resolve()
        check_offline_tools(m, temp)
        check_run_ircollect(m, temp)
        check_engine_lock_windows(m, temp)
        check_load_config(m, temp)
    print("ir-collect tool tests passed.")


if __name__ == "__main__":
    main()

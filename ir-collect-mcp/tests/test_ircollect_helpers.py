"""Helper unit tests for the ir-collect MCP server. No 9SEC_EvidW.exe required."""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
from pathlib import Path
import os
import shutil
import sys
import tempfile
import types
import zipfile

ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = ROOT / "server.py"

# The smallest engine summary that analyze_triage_zip_impl shapes without error.
MINIMAL_SUMMARY = {
    "export_schema": "summary_v3",
    "tool_name": "IR_Collect",
    "tool_version": "0.24.2",
    "host": "H1",
    "fact_count": 0,
}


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
    spec = importlib.util.spec_from_file_location("ir_collect_server_test", MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclass resolves __module__ via sys.modules
    spec.loader.exec_module(module)
    return module


def check_exe_swap_after_integrity_check(m) -> None:
    """A binary swapped after the fail-fast check is refused at launch on every path.

    Each engine-backed operation runs ircollect_integrity_status first, then copies,
    extracts, or prepares evidence (or, for collection, evaluates its gates) before
    run_ircollect. The exe is rewritten inside that step. The launch must be refused
    by verified_engine with a structured PIN_MISMATCH error, subprocess.run must
    never be called, and the work directory must be cleaned up.
    """
    original_bytes = b"trusted-engine"
    swapped_bytes = b"attacker-engine"
    pin = hashlib.sha256(original_bytes).hexdigest()

    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        exe = root / "9SEC_EvidW.exe"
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

        def refuse_launch(cmd, **_kwargs):
            launches.append(list(cmd))
            raise AssertionError(f"engine launched after the exe changed: {cmd}")

        def swapping(original):
            def wrapper(*args, **kwargs):
                result = original(*args, **kwargs)
                exe.write_bytes(swapped_bytes)  # same path, different bytes
                return result
            return wrapper

        # (step patched to swap the exe, operation); the step runs after the
        # fail-fast check and before run_ircollect.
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
        m.subprocess.run = refuse_launch
        try:
            for step_name, call in operations:
                exe.write_bytes(original_bytes)
                assert m.ircollect_integrity_status(cfg)["status"] == "SUCCESS", step_name
                original_step = getattr(m, step_name)
                setattr(m, step_name, swapping(original_step))
                try:
                    result = call()
                finally:
                    setattr(m, step_name, original_step)
                assert "error" in result, (step_name, result)
                integrity = result.get("integrity") or {}
                assert integrity.get("code") == sys.modules["ir_collect.integrity"].PIN_MISMATCH_CODE, (step_name, result)
                assert integrity["verified"] is False, step_name
                assert integrity["expected_sha256"] == pin, step_name
                assert integrity["sha256"] == hashlib.sha256(swapped_bytes).hexdigest(), step_name
                assert not cfg.work_dir.exists() or not any(cfg.work_dir.iterdir()), step_name
            assert not (cfg.collect_dir / "Case-1.zip").exists(), "refused collection produced no package"
        finally:
            m.subprocess.run = original_subprocess_run
        assert launches == [], f"the swapped exe was launched: {launches}"

        # Control: without a swap the same path reaches the engine exactly once,
        # so the refusals above are caused by the swap and not by the harness.
        exe.write_bytes(original_bytes)
        seen: list[list[str]] = []
        seen_kwargs: list[dict] = []

        def recording_run(cmd, **kwargs):
            seen.append(list(cmd))
            seen_kwargs.append(kwargs)
            return types.SimpleNamespace(returncode=1, stdout=b"", stderr=b"")

        m.subprocess.run = recording_run
        try:
            result = m.analyze_artifact_folder_impl(cfg, str(host_a))
        finally:
            m.subprocess.run = original_subprocess_run
        assert len(seen) == 1 and seen[0][0] == str(exe), seen
        # The engine never reads the MCP server's stdin (the JSON-RPC pipe), e.g. a
        # ForensicStrict console prompt under -c.
        assert seen_kwargs[0].get("stdin") is m.subprocess.DEVNULL, seen_kwargs
        assert "produced no summary JSON" in result["error"], result


def main() -> None:
    m = _load_module()
    assert "myirteam-core" in m.mcp.instructions

    # The server and ir_collect.config each derive PROJECT_ROOT; _resolve uses
    # the package copy, so both must agree.
    assert m.PROJECT_ROOT.resolve() == sys.modules["ir_collect.config"].PROJECT_ROOT.resolve()
    assert m._resolve("evidence") == (m.PROJECT_ROOT / "evidence").resolve()
    assert m.DEFAULT_IRCOLLECT_EXE == (
        m.PROJECT_ROOT / "External Tools" / "IR_Collect" / "9SEC_EvidW.exe"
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
        from unittest.mock import patch

        def unreadable_walk(source, *, onerror, followlinks):
            onerror(PermissionError(13, "Access denied", str(source / "unreadable")))
            return iter(())

        with patch("ir_collect.workspace.os.walk", unreadable_walk):
            try:
                m._safe_copy_evidence_tree(inside, root / "unreadable_copy")
            except ValueError as exc:
                assert str(inside / "unreadable") in str(exc)
            else:
                raise AssertionError("unreadable folder was silently omitted")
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

        # A path that gets too long in the copy goes to __longpath__; the index and the hash
        # tell the engine its original place. Other names, also with a percent sign, stay.
        log = "Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx"
        folder = "C/" + "d" * 40
        original = f"{folder}/{log}"
        deep = inside / folder
        deep.mkdir(parents=True)
        (deep / log).write_text("long", encoding="utf-8")
        (deep / "a%4b.evtx").write_text("short", encoding="utf-8")
        copy_root = root / ("w" * (240 - len(str(root)) - 1 - len(original)))
        digest = hashlib.sha256(original.encode()).hexdigest()[:24]
        copy_summary = m._safe_copy_evidence_tree(inside, copy_root)
        assert copy_summary["relocated_file_count"] == 1, copy_summary
        assert (copy_root / folder / "a%4b.evtx").read_text(encoding="utf-8") == "short"
        moved = list((copy_root / "__longpath__" / digest).iterdir())
        assert len(moved) == 1 and moved[0].read_text(encoding="utf-8") == "long" and moved[0].suffix == ".evtx"
        assert len(str(moved[0])) <= 240
        row = f"__longpath__/{digest}/{moved[0].name}"
        assert row in (copy_root / "uac_archive_entries.csv").read_text(encoding="utf-8")
        shutil.rmtree(copy_root)

        # An index from an earlier extraction keeps its rows and gets the new one.
        (inside / "uac_archive_entries.csv").write_text("OriginalPath,ExtractedPath\nold,old", encoding="utf-8")
        m._safe_copy_evidence_tree(inside, copy_root)
        lines = (copy_root / "uac_archive_entries.csv").read_text(encoding="utf-8").splitlines()
        assert "old,old" in lines and any(row in line for line in lines), lines
        shutil.rmtree(copy_root)

        # A file planted at the place of the relocated one must not replace it.
        planted = inside / "__longpath__" / digest / moved[0].name
        planted.parent.mkdir(parents=True)
        planted.write_text("planted", encoding="utf-8")
        try:
            m._safe_copy_evidence_tree(inside, copy_root)
        except ValueError as exc:
            assert "same path" in str(exc)
        else:
            raise AssertionError("a planted file replaced relocated evidence")
        shutil.rmtree(inside / "__longpath__")

        # A small file of zeros is normal evidence; a large one can be a ZIP bomb.
        for size, accepted in ((1024 * 1024, True), (20 * 1024 * 1024, False)):
            zeros = root / f"zeros{size}.zip"
            with zipfile.ZipFile(zeros, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
                archive.writestr("C/$T", bytes(size))
            try:
                m._safe_extract_zip(zeros, root / f"zeros{size}")
            except ValueError as exc:
                assert not accepted and "compression ratio" in str(exc), exc
            else:
                assert accepted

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

    # collection tool: evidence-id validation + double-gate + result shaping (mocked run, NO real -c)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        dummy_exe = root / "9SEC_EvidW.exe"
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
        assert rejected_integrity["code"] == "IRCOLLECT_PIN_MISMATCH"
        assert rejected_integrity["verified"] is False
        # a missing pin refuses: an unpinned replacement executable is never run
        for no_pin in (None, "", "   "):
            unpinned = m.ircollect_integrity_status(m.Config(exe_path=dummy_exe, expected_sha256=no_pin))
            assert unpinned["status"] == "FAILED", unpinned
            assert unpinned["code"] == m.PIN_MISSING_CODE == "IRCOLLECT_PIN_MISSING"
            assert unpinned["verified"] is False and unpinned["expected_sha256"] is None
            assert "IRCOLLECT_EXPECTED_SHA256" in unpinned["error"]
            assert "sha256" not in unpinned, "the pin must not be derived from the file itself"
        missing_exe = m.ircollect_integrity_status(
            m.Config(exe_path=root / "absent.exe", expected_sha256=hashlib.sha256(b"x").hexdigest())
        )
        assert missing_exe["status"] == "FAILED" and missing_exe["code"] == "IRCOLLECT_EXE_MISSING"
        assert missing_exe["expected_sha256"] == hashlib.sha256(b"x").hexdigest()
        # the gate and get_ircollect_info share one pin normalisation, so they always agree
        x_digest = hashlib.sha256(b"x").hexdigest()
        for raw_pin in (x_digest.upper(), f"  {x_digest}\t", x_digest):
            padded = m.Config(exe_path=dummy_exe, expected_sha256=raw_pin)
            gate = m.ircollect_integrity_status(padded)
            assert gate["status"] == "SUCCESS" and gate["verified"] is True, (raw_pin, gate)
            assert gate["expected_sha256"] == x_digest
            shown = m.ircollect_info_impl(padded)["integrity"]
            assert shown == {"expected_sha256": x_digest, "match": True}, (raw_pin, shown)
        for blank_pin in (None, "", "   "):
            blank = m.Config(exe_path=dummy_exe, expected_sha256=blank_pin)
            info = m.ircollect_info_impl(blank)
            assert info["integrity"] == {"expected_sha256": None, "match": None}, (blank_pin, info)
            assert any(m.PIN_MISSING_CODE in note for note in info["notes"]), info["notes"]
        wrong = m.Config(exe_path=dummy_exe, expected_sha256="0" * 64)
        assert m.ircollect_info_impl(wrong)["integrity"]["match"] is False
        # get_ircollect_info reports an unreadable executable instead of raising
        integrity_module = sys.modules["ir_collect.integrity"]
        original_hash = integrity_module.sha256_file

        def unreadable(_path):
            raise PermissionError("locked by another process")

        integrity_module.sha256_file = unreadable
        try:
            unreadable_info = m.ircollect_info_impl(m.Config(exe_path=dummy_exe, expected_sha256=f" {x_digest.upper()} "))
            unreadable_gate = m.ircollect_integrity_status(m.Config(exe_path=dummy_exe, expected_sha256=x_digest))
        finally:
            integrity_module.sha256_file = original_hash
        assert "could not read 9SEC_EvidW.exe" in unreadable_info["error"], unreadable_info
        assert unreadable_info["integrity"] == {"expected_sha256": x_digest, "match": None}
        assert unreadable_gate["status"] == "FAILED" and unreadable_gate["code"] == "IRCOLLECT_HASH_FAILED"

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
                      allow_collection=True, collect_dir=root / "col",
                      expected_sha256=hashlib.sha256(b"x").hexdigest())
        r = m.collect_triage_package_impl(on, "C1", acknowledge_live_response=False)
        assert r.get("requires_acknowledgement") is True

        # both gates open: mock the subprocess to fake a produced ZIP
        original = m.run_ircollect
        outcome = (0, "", "")
        def fake_run(c, args, cwd=None, timeout=None):
            eid = args[1]
            Path(cwd).mkdir(parents=True, exist_ok=True)
            (Path(cwd) / (eid + ".zip")).write_bytes(b"PKfake")
            return outcome
        m.run_ircollect = fake_run
        try:
            r = m.collect_triage_package_impl(on, "MyCase-01", acknowledge_live_response=True)
            # a ZIP left by a run that did not finish cleanly is not a complete collection
            for rc, stderr, reason in (
                (2, "", "collection steps failed"),
                (4, "", "partial, missing, or skipped"),
                (-1, "IR_Collect timed out after 5s.", "timed out after 5s"),
                (1, "", "exit code 1"),
            ):
                outcome = (rc, "", stderr)
                partial = m.collect_triage_package_impl(on, f"Partial{rc}", acknowledge_live_response=True)
                env = m.ir_response("evidence_v1", "collect_triage_package", partial, "live_host", "x")
                assert env["status"] == "DEGRADED", env
                assert env["provenance"]["exit_code"] == env["data"]["exit_code"] == rc
                assert [e["code"] for e in env["errors"]] == ["ENGINE_EXIT_CODE"], env["errors"]
                assert reason in env["limitations"][0]["message"], env["limitations"]
        finally:
            m.run_ircollect = original
        assert "error" not in r, r
        assert r["evidence_id"] == "MyCase-01"
        assert r["zip_path"].endswith("MyCase-01.zip")
        assert r["sha256"] == hashlib.sha256(b"PKfake").hexdigest()
        assert r["operator_approval"]["method"] == "not_requested"
        clean = m.ir_response("evidence_v1", "collect_triage_package", r, "live_host", "MyCase-01")
        assert clean["status"] == "SUCCESS" and not clean["errors"] and not clean["limitations"], clean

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

        # gate 4: an unpinned engine refuses even after both deployment gates open
        on_unpinned = m.Config(**{**on.__dict__, "expected_sha256": None})
        refused = m.collect_triage_package_gates(on_unpinned, "C1", acknowledge_live_response=True)
        assert refused.get("ready") is not True and "error" in refused
        assert refused["integrity"]["code"] == "IRCOLLECT_PIN_MISSING"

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
        # Case-colliding members both survive: the second gets a ~dup- suffix
        # instead of overwriting the first or refusing the ZIP.
        collided = m._safe_extract_zip(collision, root / "out_collision")
        assert collided["extracted_file_count"] == 2
        assert (root / "out_collision" / "Case" / "File.txt").read_text() == "one"
        assert collided["renamed_member_count"] == 1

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

        dummy_exe = root / "9SEC_EvidW.exe"
        dummy_exe.write_bytes(b"fake")
        cfg = m.Config(
            exe_path=dummy_exe,
            expected_sha256=hashlib.sha256(b"fake").hexdigest(),
            evidence_roots=(root,),
            work_dir=root / "analysis_work",
            max_zip_bytes=1024 * 1024,
            max_zip_member_bytes=1024 * 1024,
            max_zip_total_bytes=1024 * 1024,
        )
        original_run = m.run_ircollect

        def fake_analyze(_cfg, args, cwd=None, timeout=None):
            Path(args[-1]).write_text(json.dumps(MINIMAL_SUMMARY), encoding="utf-8")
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

"""Tool-level tests for the artifact-forensic MCP server (artifact-forensic-mcp/server.py).

No analyzer is executed. The runners are either replaced by fakes that write
what Hayabusa, capa, YARA, or EZ Tools would write, or (for the runner
functions themselves) pointed at the current Python interpreter, which is
available on every CI platform. The tests check that:
- the bounded runners report exit codes, time-outs, and output limits;
- every analyzer path turns missing output, bad output, time-outs, launch
  failures, non-zero exits, and a source that changed mid-analysis into an
  error or a DEGRADED warning rather than an exception or a silent SUCCESS;
- private run directories are always removed;
- every MCP tool returns an Evidence Envelope with the right tool and target,
  and invalid paths (including NUL bytes) are refused, never raised;
- load_config parses, bounds, and pins its environment safely.

Source-only: the MCP SDK is replaced by a stub, and the ledger is off.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
from typing import Any
import zipfile

ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = ROOT / "server.py"
NUL_PATH = "evidence\x00name"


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
    spec = importlib.util.spec_from_file_location("artifact_forensic_tools_test", MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclass resolves __module__ via sys.modules
    spec.loader.exec_module(module)
    return module


def pinned(path: Path, content: bytes) -> str:
    path.write_bytes(content)
    return hashlib.sha256(content).hexdigest()


def make_fixture(m: types.ModuleType, root: Path) -> tuple[Any, dict[str, Path]]:
    evidence = root / "evidence"
    evidence.mkdir()
    tools = root / "tools"
    # One folder per tool, as installed: the folder rules refuse unknown files
    # next to Hayabusa, capa and YARA, and the EZ tools share one tree pin.
    haya_dir, capa_dir, yara_dir = tools / "hayabusa", tools / "capa", tools / "yara"
    for folder in (haya_dir, capa_dir, yara_dir):
        folder.mkdir(parents=True)
    ez_dir = tools / "ez"
    ez_dir.mkdir()
    files = {
        "evtx": evidence / "Security.evtx",
        "pf": evidence / "APP.EXE-11111111.pf",
        "amcache": evidence / "Amcache.hve",
        "bin": evidence / "sample.bin",
        "rules": root / "rules" / "test.yar",
        "zip": evidence / "triage.zip",
        "outside": root / "outside.bin",
    }
    files["evtx"].write_bytes(b"ElfFile\x00evtx")
    files["pf"].write_bytes(b"SCCA")
    files["amcache"].write_bytes(b"regf")
    files["bin"].write_bytes(b"MZ" + b"\x00" * 64)
    files["rules"].parent.mkdir()
    files["rules"].write_text("rule t { condition: true }", encoding="utf-8")
    files["outside"].write_bytes(b"outside")
    with zipfile.ZipFile(files["zip"], "w") as archive:
        archive.writestr("HOST/Security.evtx", b"ElfFile\x00evtx")
        archive.writestr("HOST/sample.bin", b"MZ" + b"\x00" * 64)
    cfg = m.Config(
        exe_path=haya_dir / "hayabusa.exe",
        expected_sha256=pinned(haya_dir / "hayabusa.exe", b"hayabusa"),
        evidence_roots=(evidence.resolve(),),
        work_dir=root / "work",
        timeout=30,
        capa_exe_path=capa_dir / "capa.exe",
        capa_expected_sha256=pinned(capa_dir / "capa.exe", b"capa"),
        yara_exe_path=yara_dir / "yara64.exe",
        yara_expected_sha256=pinned(yara_dir / "yara64.exe", b"yara"),
        yarax_exe_path=yara_dir / "yr.exe",
        yarax_expected_sha256=pinned(yara_dir / "yr.exe", b"yarax"),
        evtxecmd_exe_path=ez_dir / "EvtxECmd.exe",
        evtxecmd_expected_sha256=pinned(ez_dir / "EvtxECmd.exe", b"evtxecmd"),
        pecmd_exe_path=ez_dir / "PECmd.exe",
        pecmd_expected_sha256=pinned(ez_dir / "PECmd.exe", b"pecmd"),
        amcacheparser_exe_path=ez_dir / "AmcacheParser.exe",
        amcacheparser_expected_sha256=pinned(ez_dir / "AmcacheParser.exe", b"amcache"),
        recmd_exe_path=ez_dir / "RECmd.exe",
        recmd_expected_sha256=pinned(ez_dir / "RECmd.exe", b"recmd"),
        mftecmd_exe_path=ez_dir / "MFTECmd.exe",
        mftecmd_expected_sha256=pinned(ez_dir / "MFTECmd.exe", b"mftecmd"),
        rule_roots=(files["rules"].parent.resolve(),),
        static_timeout=30,
        max_file_bytes=1024 * 1024,
        max_archive_bytes=1024 * 1024,
        max_archive_member_bytes=1024 * 1024,
        hayabusa_companion_sha256={
            "encoded_rules.yml": pinned(haya_dir / "encoded_rules.yml", b"rules"),
            "rules_config_files.txt": pinned(haya_dir / "rules_config_files.txt", b"rules-config"),
        },
    )
    # The EZ tools share this directory, so each tree pin covers all of it.
    tree = m.unheld_tree_digest(ez_dir)
    cfg = dataclasses.replace(
        cfg,
        **{f"{name}_expected_tree_sha256": tree for name in ("evtxecmd", "pecmd", "amcacheparser", "recmd", "mftecmd")},
    )
    return cfg, files


def static_result(**overrides: Any) -> dict[str, Any]:
    result = {"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False, "output_limited": False, "observed_outputs": []}
    result.update(overrides)
    return result


def assert_no_run_dirs(cfg: Any) -> None:
    leftovers = list(cfg.work_dir.iterdir()) if cfg.work_dir.exists() else []
    assert leftovers == [], f"private run directories must be removed: {leftovers}"


# --------------------------------------------------------------------------- #
# Runners, exercised for real against the current Python interpreter
# --------------------------------------------------------------------------- #
def check_runners(m: types.ModuleType, root: Path) -> None:
    python = Path(sys.executable)

    result = m.run_static_tool(
        python,
        ["-c", "import sys; sys.stdout.write('out'); sys.stderr.write('err'); sys.exit(3)"],
        root / "static_ok",
        30,
        pins=m.UNPINNED_FOR_TESTS,
    )
    assert result == static_result(exit_code=3, stdout="out", stderr="err"), result

    slow = m.run_static_tool(python, ["-c", "import time; time.sleep(30)"], root / "static_slow", 1, pins=m.UNPINNED_FOR_TESTS)
    assert slow["timed_out"] is True and slow["output_limited"] is False, slow

    original_limit = m.MAX_STATIC_OUTPUT_BYTES
    m.MAX_STATIC_OUTPUT_BYTES = 4096
    try:
        noisy = m.run_static_tool(
            python,
            ["-c", "import sys, time\nwhile True:\n    sys.stdout.write('x' * 65536); sys.stdout.flush(); time.sleep(0.01)"],
            root / "static_noisy",
            30,
            pins=m.UNPINNED_FOR_TESTS,
        )
    finally:
        m.MAX_STATIC_OUTPUT_BYTES = original_limit
    assert noisy["output_limited"] is True and noisy["timed_out"] is False, {k: noisy[k] for k in ("exit_code", "timed_out")}
    assert len(noisy["stdout"]) <= 4096

    try:
        m.run_static_tool(python, ["-c", "pass"], root / "static_ok", 5, pins=m.UNPINNED_FOR_TESTS)
    except FileExistsError:
        pass
    else:
        raise AssertionError("run_static_tool must refuse to reuse a run directory")

    cfg = m.Config(exe_path=python, timeout=30)
    exit_code, stdout, stderr = m.run_hayabusa(
        cfg, ["-c", "import os, sys; print(os.getcwd()); sys.stderr.write('warn'); sys.exit(2)"], pins=m.UNPINNED_FOR_TESTS
    )
    assert exit_code == 2 and stderr == "warn"
    assert Path(stdout.strip()).resolve() == python.parent.resolve(), "Hayabusa runs from its own folder"
    try:
        m.run_hayabusa(cfg, ["-c", "import time; time.sleep(30)"], timeout=1, pins=m.UNPINNED_FOR_TESTS)
    except subprocess.TimeoutExpired:
        pass
    else:
        raise AssertionError("run_hayabusa must surface its timeout to the caller")


# --------------------------------------------------------------------------- #
# Analyzer paths with fake runners
# --------------------------------------------------------------------------- #
def check_hayabusa(m: types.ModuleType, cfg: Any, files: dict[str, Path]) -> None:
    state: dict[str, Any] = {"mode": "ok", "args": [], "run_dirs": []}

    def fake_hayabusa(_cfg, args, *, timeout=None, run_dir=None, pins=None, observed_outputs=None):
        state["args"].append(list(args))
        state["run_dirs"].append(run_dir)
        mode = state["mode"]
        if mode == "timeout":
            raise subprocess.TimeoutExpired("hayabusa", 1)
        if mode == "oserror":
            raise OSError("cannot start")
        if mode == "output_limit":
            raise m.HayabusaOutputLimitError("Hayabusa output passed the limit and the run was stopped.")
        if mode == "removed":
            observed_outputs.append("timeline.jsonl")
            return (1, "", "")
        if mode in {"ok", "nonzero", "tamper"}:
            output = Path(args[args.index("-o") + 1])
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps({"RuleTitle": "Lead", "Level": "high"}) + "\n", encoding="utf-8")
        if mode == "tamper":
            files["evtx"].write_bytes(files["evtx"].read_bytes() + b"!")
        return (1 if mode in {"nonzero", "no_output"} else 0, "", "engine message" if mode == "no_output" else "")

    original = m.run_hayabusa
    m.run_hayabusa = fake_hayabusa
    original_evtx = files["evtx"].read_bytes()
    try:
        ok = m.analyze_evtx_with_hayabusa_impl(cfg, str(files["evtx"]), "HIGH", 5)
        assert ok["status"] == "SUCCESS" and ok["record_count"] == 1, ok
        assert state["args"][-1][1:3] == ["-f", str(files["evtx"].resolve())]
        assert state["args"][-1][state["args"][-1].index("-m") + 1] == "high"

        folder = m.analyze_evtx_with_hayabusa_impl(cfg, str(files["evtx"].parent), "medium", 5)
        assert folder["input"]["kind"] == "directory" and folder["input"]["sha256_before"] is None
        assert state["args"][-1][1] == "-d"

        state["mode"] = "nonzero"
        nonzero = m.analyze_evtx_with_hayabusa_impl(cfg, str(files["evtx"]), "medium", 5)
        assert nonzero["status"] == "DEGRADED" and "exit code 1" in nonzero["note"]

        state["mode"] = "no_output"
        missing = m.analyze_evtx_with_hayabusa_impl(cfg, str(files["evtx"]), "medium", 5)
        assert "did not produce" in missing["error"] and missing["details"] == "engine message"
        assert missing["provenance"]["exit_code"] == 1

        state["mode"] = "zero_no_output"
        missing = m.analyze_evtx_with_hayabusa_impl(cfg, str(files["evtx"]), "medium", 5)
        assert missing["output_blocked"] == [{"name": "timeline.jsonl", "state": "missing"}]
        assert "cause is unknown" in missing["error"] and "priority lead" not in missing["error"]
        state["mode"] = "removed"
        removed = m.analyze_evtx_with_hayabusa_impl(cfg, str(files["evtx"]), "medium", 5)
        assert removed["output_blocked"] == [{"name": "timeline.jsonl", "state": "removed"}]

        state["mode"] = "timeout"
        assert "exceeded the configured timeout" in m.analyze_evtx_with_hayabusa_impl(cfg, str(files["evtx"]))["error"]
        state["mode"] = "oserror"
        assert "execution failed" in m.analyze_evtx_with_hayabusa_impl(cfg, str(files["evtx"]))["error"]
        state["mode"] = "output_limit"
        limited = m.analyze_evtx_with_hayabusa_impl(cfg, str(files["evtx"]))
        assert "run was stopped" in limited["error"] and "min_level" in limited["details"], limited
        # The timeline run is bounded: it gets a run_dir, which it creates itself.
        assert state["run_dirs"][-1] is not None and not state["run_dirs"][-1].exists()

        state["mode"] = "tamper"
        tampered = m.analyze_evtx_with_hayabusa_impl(cfg, str(files["evtx"]), "medium", 5)
        assert tampered["status"] == "DEGRADED" and "changed during" in tampered["note"]
        files["evtx"].write_bytes(original_evtx)

        state["mode"] = "ok"
        runs = len(state["args"])
        for kwargs in ({"min_level": "loud"}, {"max_records": 0}, {"input_path": str(files["outside"])}):
            arguments = {"cfg": cfg, "input_path": str(files["evtx"]), **kwargs}
            assert "error" in m.analyze_evtx_with_hayabusa_impl(**arguments), kwargs
        tampered_cfg = m.Config(**{**cfg.__dict__, "expected_sha256": "0" * 64})
        assert "error" in m.analyze_evtx_with_hayabusa_impl(tampered_cfg, str(files["evtx"]))
        assert len(state["args"]) == runs, "refused requests must not start Hayabusa"
    finally:
        m.run_hayabusa = original
        files["evtx"].write_bytes(original_evtx)
    assert_no_run_dirs(cfg)


def check_capa_and_yara(m: types.ModuleType, cfg: Any, files: dict[str, Path]) -> None:
    capa_doc = {"rules": {"r": {"meta": {"name": "create process"}, "matches": {"0x1": {}}}}}
    plan: dict[str, Any] = {}
    seen: list[tuple[str, list[str]]] = []

    def fake_static(path, args, run_dir, timeout, **_kwargs):
        seen.append((path.name, list(args)))
        if "raise" in plan:
            raise plan["raise"]
        if plan.get("tamper"):
            files["bin"].write_bytes(files["bin"].read_bytes() + b"!")
        return static_result(**plan.get("result", {}))

    original = m.run_static_tool
    m.run_static_tool = fake_static
    original_bin = files["bin"].read_bytes()
    try:
        # --- capa
        def capa(**result: Any) -> dict[str, Any]:
            plan.clear()
            plan["result"] = result
            return m.analyze_file_with_capa_impl(cfg, str(files["bin"]), 10)

        ok = capa(stdout=json.dumps(capa_doc))
        assert ok["status"] == "SUCCESS" and ok["capability_count"] == 1, ok
        assert seen[-1] == ("capa.exe", ["-j", "--color", "never", str(files["bin"].resolve())])
        assert "timeout" in capa(timed_out=True)["error"]
        assert "safety limit" in capa(output_limited=True, stderr="big")["error"]
        assert "valid JSON" in capa(stdout="not json", stderr="trace")["error"]
        assert capa(stdout="[1, 2]")["error"] == "capa JSON result is not an object."
        assert "no rules object" in capa(stdout="{}")["error"]
        degraded = capa(stdout=json.dumps(capa_doc), exit_code=1, stderr="packed")
        assert degraded["status"] == "DEGRADED" and len(degraded["warnings"]) == 2, degraded["warnings"]
        plan.clear()
        plan["result"] = {"stdout": json.dumps(capa_doc)}
        plan["tamper"] = True
        tampered = m.analyze_file_with_capa_impl(cfg, str(files["bin"]), 10)
        assert "changed while capa" in tampered["note"]
        files["bin"].write_bytes(original_bin)
        plan.clear()
        plan["raise"] = OSError("blocked by policy")
        assert "capa execution failed" in m.analyze_file_with_capa_impl(cfg, str(files["bin"]))["error"]
        plan.clear()
        runs = len(seen)
        assert "error" in m.analyze_file_with_capa_impl(cfg, str(files["bin"]), 0)
        assert "error" in m.analyze_file_with_capa_impl(cfg, str(files["outside"]))
        unpinned = m.Config(**{**cfg.__dict__, "capa_expected_sha256": None})
        assert "error" in m.analyze_file_with_capa_impl(unpinned, str(files["bin"])), "capa requires a pin"
        assert len(seen) == runs

        # --- YARA (classic backend: bounded raw lines)
        plan["result"] = {"stdout": "rule_a sample\nrule_b sample\n\nrule_c sample\n"}
        classic = m.scan_file_with_yara_impl(cfg, str(files["bin"]), str(files["rules"]), "yara", 2)
        assert classic["backend"] == "yara" and classic["match_count"] == 3
        assert classic["returned_match_count"] == 2 and classic["truncated"] is True
        assert classic["status"] == "DEGRADED", "truncation is a reported limitation"
        assert seen[-1][0] == "yara64.exe" and seen[-1][1][-1] == str(files["bin"].resolve())

        # --- YARA-X (auto prefers the verified YARA-X backend)
        plan["result"] = {"stdout": ""}
        empty = m.scan_file_with_yara_impl(cfg, str(files["bin"]), str(files["rules"]))
        assert empty["backend"] == "yara_x" and empty["match_count"] == 0 and empty["status"] == "SUCCESS"
        plan["result"] = {"stdout": "{broken"}
        assert "YARA-X did not return valid JSON" in m.scan_file_with_yara_impl(
            cfg, str(files["bin"]), str(files["rules"])
        )["error"]
        plan["result"] = {"timed_out": True}
        assert "timeout" in m.scan_file_with_yara_impl(cfg, str(files["bin"]), str(files["rules"]))["error"]
        plan["result"] = {"output_limited": True}
        assert "safety limit" in m.scan_file_with_yara_impl(cfg, str(files["bin"]), str(files["rules"]))["error"]
        plan["result"] = {"stdout": json.dumps({"rules": []}), "exit_code": 1, "stderr": "rule warning"}
        warned = m.scan_file_with_yara_impl(cfg, str(files["bin"]), str(files["rules"]))
        assert warned["status"] == "DEGRADED" and len(warned["warnings"]) == 2
        plan.clear()
        plan["raise"] = subprocess.SubprocessError("killed")
        assert "yara_x execution failed" in m.scan_file_with_yara_impl(
            cfg, str(files["bin"]), str(files["rules"])
        )["error"]
        plan.clear()
        runs = len(seen)
        assert "backend must be one of" in m.scan_file_with_yara_impl(
            cfg, str(files["bin"]), str(files["rules"]), "clamav"
        )["error"]
        assert "error" in m.scan_file_with_yara_impl(cfg, str(files["bin"]), str(files["outside"]))
        no_backend = m.Config(**{**cfg.__dict__, "yara_expected_sha256": "0" * 64, "yarax_expected_sha256": "0" * 64})
        assert "No verified YARA backend" in m.scan_file_with_yara_impl(
            no_backend, str(files["bin"]), str(files["rules"])
        )["error"]
        assert len(seen) == runs
    finally:
        m.run_static_tool = original
        files["bin"].write_bytes(original_bin)
    assert_no_run_dirs(cfg)


def check_archive_cleanup_on_crash(m: types.ModuleType, cfg: Any, files: dict[str, Path]) -> None:
    """An analyzer that raises an unexpected exception leaves no extracted copies (F-16)."""

    def crashing(_cfg: Any, path: str) -> dict[str, Any]:
        assert Path(path).is_file()
        raise KeyError("unexpected")

    before = set(cfg.work_dir.glob("archive_member_*")) if cfg.work_dir.exists() else set()
    result = m.run_archive_member_analysis_impl(
        cfg, str(files["zip"]), "HOST/sample.bin", crashing,
        analysis_mode="test", coverage_type="test",
    )
    assert "unexpected" in result["error"]
    assert result["private_cleanup_complete"] is False
    assert set(cfg.work_dir.glob("archive_member_*")) == before

    # An interrupt during the ZIP re-hash after analysis also removes the copies.
    import artifact_forensic.archive as archive_module

    real_hash = archive_module.sha256_file
    calls = {"n": 0}

    def hash_then_interrupt(path: Path) -> str:
        calls["n"] += 1
        if calls["n"] == 3:  # before, member after analysis, then the ZIP again
            raise KeyboardInterrupt
        return real_hash(path)

    archive_module.sha256_file = hash_then_interrupt
    try:
        m.run_archive_member_analysis_impl(
            cfg, str(files["zip"]), "HOST/sample.bin", lambda _cfg, path: {"ok": True},
            analysis_mode="test", coverage_type="test",
        )
    except KeyboardInterrupt:
        pass
    else:
        raise AssertionError("the interrupt must propagate")
    finally:
        archive_module.sha256_file = real_hash
    assert calls["n"] == 3, calls
    assert set(cfg.work_dir.glob("archive_member_*")) == before


def check_eztools(m: types.ModuleType, cfg: Any, files: dict[str, Path]) -> None:
    plan: dict[str, Any] = {}
    seen: list[tuple[str, list[str]]] = []

    def fake_static(path, args, run_dir, timeout, **_kwargs):
        seen.append((path.name, list(args)))
        run_dir.mkdir(parents=True, exist_ok=False)
        if plan.get("csv", True):
            (run_dir / "result.csv").write_text("A,B\n1,2\n3,4\n", encoding="utf-8")
        return static_result(**plan.get("result", {}))

    original = m.run_static_tool
    m.run_static_tool = fake_static
    try:
        prefetch = m.parse_windows_artifact_with_eztools_impl(cfg, str(files["pf"]), "Prefetch", max_records=1)
        assert prefetch["status"] == "DEGRADED" and "truncated" in prefetch["note"], prefetch
        assert seen[-1][0] == "PECmd.exe" and "-q" in seen[-1][1]
        assert prefetch["input"]["sha256_before"] == prefetch["input"]["sha256_after"]

        evtx = m.parse_windows_artifact_with_eztools_impl(cfg, str(files["evtx"]), "evtx")
        assert evtx["status"] == "SUCCESS" and seen[-1][0] == "EvtxECmd.exe"
        assert m.parse_windows_artifact_with_eztools_impl(cfg, str(files["amcache"]), "amcache")["status"] == "SUCCESS"

        plan["result"] = {"exit_code": 2, "timed_out": True, "output_limited": True}
        warned = m.parse_windows_artifact_with_eztools_impl(cfg, str(files["evtx"]), "evtx")
        assert warned["status"] == "DEGRADED" and len(warned["warnings"]) == 3, warned["warnings"]

        plan["csv"] = False
        plan["result"] = {"exit_code": 5, "stderr": "parser crashed"}
        no_csv = m.parse_windows_artifact_with_eztools_impl(cfg, str(files["evtx"]), "evtx")
        assert "did not produce CSV" in no_csv["error"] and no_csv["details"] == "parser crashed"
        plan["result"] = {"exit_code": 0}
        no_csv = m.parse_windows_artifact_with_eztools_impl(cfg, str(files["evtx"]), "evtx")
        assert no_csv["output_blocked"] == [{"name": "*.csv", "state": "missing"}]
        assert "cause is unknown" in no_csv["error"]
        plan.clear()

        runs = len(seen)
        for path_key, artifact_type, expected in (
            ("bin", "evtx", "requires a .evtx file"),
            ("bin", "prefetch", "requires a .pf file"),
            ("bin", "amcache", "named Amcache.hve"),
            ("bin", "lnk", "artifact_type must be one of"),
            ("outside", "evtx", ""),
        ):
            refused = m.parse_windows_artifact_with_eztools_impl(cfg, str(files[path_key]), artifact_type)
            assert expected in refused["error"], (artifact_type, refused)
        registry_hive = files["bin"]
        unknown_profile = m.parse_windows_artifact_with_eztools_impl(cfg, str(registry_hive), "registry", "nope")
        assert "profile must be one of" in unknown_profile["error"]
        unpinned = m.Config(**{**cfg.__dict__, "pecmd_expected_sha256": None})
        assert "error" in m.parse_windows_artifact_with_eztools_impl(unpinned, str(files["pf"]), "prefetch")
        companions = m.parse_archive_member_with_eztools_impl(
            cfg, str(files["zip"]), "HOST/Security.evtx", "evtx", companion_member_paths=["HOST/x.LOG1"]
        )
        assert "companion_member_paths is supported only" in companions["error"]
        assert len(seen) == runs, "refused requests must not start an EZ tool"

        # Bundled RECmd profiles must exist and match their pin.
        original_dir, original_profiles = m.DEFAULT_RECMD_BATCH_DIR, m.RECMD_PROFILES
        profile_dir = cfg.work_dir.parent / "profiles"
        profile_dir.mkdir()
        (profile_dir / "Test.reb").write_text("Description: test\n", encoding="utf-8")
        m.DEFAULT_RECMD_BATCH_DIR = profile_dir
        try:
            m.RECMD_PROFILES = {"test": ("Test.reb", "0" * 64), "missing": ("Missing.reb", "0" * 64)}
            assert "SHA-256 mismatch" in m.parse_windows_artifact_with_eztools_impl(
                cfg, str(registry_hive), "registry", "test"
            )["error"]
            assert "missing or unsafe" in m.parse_windows_artifact_with_eztools_impl(
                cfg, str(registry_hive), "registry", "missing"
            )["error"]
            digest = hashlib.sha256((profile_dir / "Test.reb").read_bytes()).hexdigest()
            m.RECMD_PROFILES = {"test": ("Test.reb", digest)}
            registry = m.parse_windows_artifact_with_eztools_impl(cfg, str(registry_hive), "registry", "TEST")
            assert registry["status"] == "SUCCESS" and registry["provenance"]["profile_sha256"] == digest
            assert registry["provenance"]["analyzed_copy"] is True
            assert registry["provenance"]["analyzed_copy_sha256"] == registry["input"]["sha256_before"]
            assert Path(seen[-1][1][1]) != registry_hive.resolve(), "hive must be parsed from a private copy"
            assert Path(seen[-1][1][1]).name == "hive.dat", seen[-1][1][1]
            assert "--nl" in seen[-1][1], "no transaction logs beside hive must keep --nl"
            registry_log = registry_hive.with_name(registry_hive.name + ".LOG1")
            try:
                registry_log.write_bytes(b"HvLE")
                with_log = m.parse_windows_artifact_with_eztools_impl(cfg, str(registry_hive), "registry", "test")
                assert "--nl" not in seen[-1][1]
                assert with_log["registry_transaction_logs_requested"] is True
                assert with_log["input"]["transaction_logs"][0]["path"] == str(registry_log.resolve())
            finally:
                registry_log.unlink(missing_ok=True)
        finally:
            m.DEFAULT_RECMD_BATCH_DIR, m.RECMD_PROFILES = original_dir, original_profiles
    finally:
        m.run_static_tool = original
    assert_no_run_dirs(cfg)


def check_info(m: types.ModuleType, cfg: Any) -> None:
    def failing_probe(_cfg, args, *, timeout=None, run_dir=None, pins=None, observed_outputs=None):
        raise OSError("probe blocked")

    original = m.run_hayabusa
    m.run_hayabusa = failing_probe
    try:
        info = m.get_artifact_forensic_info_impl(cfg)
    finally:
        m.run_hayabusa = original
    hayabusa = info["analyzers"]["hayabusa"]
    assert hayabusa["available"] is True and hayabusa["version"] is None, "a failed probe is not fatal"
    assert info["limits"]["live_analysis_exposed"] is False

    bare = m.Config(exe_path=cfg.work_dir / "absent.exe")
    degraded = m.get_artifact_forensic_info_impl(bare)
    assert degraded["status"] == "DEGRADED"
    assert "Required analyzer unavailable: hayabusa." in degraded["warnings"]
    assert "Required analyzer unavailable: yara_or_yara_x." in degraded["warnings"]


# --------------------------------------------------------------------------- #
# MCP tool layer
# --------------------------------------------------------------------------- #
def assert_envelope(envelope: Any, tool: str, target_type: str) -> dict:
    assert isinstance(envelope, dict) and envelope.get("schema_version") == "1.0", envelope
    assert envelope["tool"] == f"artifact-forensic/{tool}", envelope["tool"]
    assert envelope["target"]["type"] == target_type, (tool, envelope["target"])
    return envelope


def check_tool_layer(m: types.ModuleType, cfg: Any, files: dict[str, Path]) -> None:
    def fake_hayabusa(_cfg, args, *, timeout=None, run_dir=None, pins=None, observed_outputs=None):
        if args == ["help"]:
            return 0, "Hayabusa v3.10.0", ""
        Path(args[args.index("-o") + 1]).parent.mkdir(parents=True, exist_ok=True)
        Path(args[args.index("-o") + 1]).write_text('{"RuleTitle": "Lead"}\n', encoding="utf-8")
        return 0, "", ""

    def fake_static(path, args, run_dir, timeout, **_kwargs):
        if path.name == "capa.exe":
            return static_result(stdout=json.dumps({"rules": {}}))
        if path.name == "yr.exe":
            return static_result(stdout=json.dumps({"rules": []}))
        run_dir.mkdir(parents=True, exist_ok=False)
        (run_dir / "result.csv").write_text("A\n1\n", encoding="utf-8")
        return static_result()

    original_config, original_hayabusa, original_static = m.CONFIG, m.run_hayabusa, m.run_static_tool
    m.CONFIG, m.run_hayabusa, m.run_static_tool = cfg, fake_hayabusa, fake_static
    manifest = files["evtx"].parent / "SHA256SUMS"
    manifest.write_text(
        f"{hashlib.sha256(files['bin'].read_bytes()).hexdigest()}  {files['bin'].name}\n", encoding="utf-8"
    )
    zip_path, rules = str(files["zip"]), str(files["rules"])
    try:
        expectations = [
            (m.get_artifact_forensic_info(), "get_artifact_forensic_info", "project_contract", "SUCCESS"),
            (m.inventory_evidence_path(str(files["bin"])), "inventory_evidence_path", "artifact_file", "SUCCESS"),
            (m.inventory_evidence_path(str(files["evtx"].parent)), "inventory_evidence_path", "artifact_folder", "SUCCESS"),
            (m.inventory_archive_members(zip_path), "inventory_archive_members", "artifact_archive", "SUCCESS"),
            (m.inspect_binary_file(str(files["bin"])), "inspect_binary_file", "artifact_file", None),
            (m.inspect_archive_member_binary(zip_path, "HOST/sample.bin"), "inspect_archive_member_binary", "archive_member", None),
            (m.verify_sha256_manifest(str(manifest)), "verify_sha256_manifest", "hash_manifest", "SUCCESS"),
            (m.parse_windows_artifact_with_eztools(str(files["evtx"]), "evtx"), "parse_windows_artifact_with_eztools", "artifact_file", "SUCCESS"),
            (m.parse_archive_member_with_eztools(zip_path, "HOST/Security.evtx", "evtx"), "parse_archive_member_with_eztools", "archive_member", "SUCCESS"),
            (m.analyze_evtx_with_hayabusa(str(files["evtx"])), "analyze_evtx_with_hayabusa", "artifact_file", "SUCCESS"),
            (m.analyze_evtx_with_hayabusa(str(files["evtx"].parent)), "analyze_evtx_with_hayabusa", "artifact_folder", "SUCCESS"),
            (m.analyze_evtx_archive_member_with_hayabusa(zip_path, "HOST/Security.evtx"), "analyze_evtx_archive_member_with_hayabusa", "archive_member", "SUCCESS"),
            (m.analyze_file_with_capa(str(files["bin"])), "analyze_file_with_capa", "artifact_file", "SUCCESS"),
            (m.analyze_archive_member_with_capa(zip_path, "HOST/sample.bin"), "analyze_archive_member_with_capa", "archive_member", "SUCCESS"),
            (m.scan_file_with_yara(str(files["bin"]), rules), "scan_file_with_yara", "artifact_file", "SUCCESS"),
            (m.scan_archive_member_with_yara(zip_path, "HOST/sample.bin", rules), "scan_archive_member_with_yara", "archive_member", "SUCCESS"),
        ]
        covered = set()
        for envelope, tool, target_type, status in expectations:
            assert_envelope(envelope, tool, target_type)
            if status is not None:
                assert envelope["status"] == status, (tool, envelope["status"], envelope["data"])
            covered.add(tool)

        # Invalid paths, including NUL bytes, are refused with an envelope, never raised.
        refusals = [
            m.inventory_evidence_path(NUL_PATH),
            m.inventory_evidence_path(str(files["outside"])),
            m.inventory_archive_members(NUL_PATH),
            m.inspect_binary_file(NUL_PATH),
            m.inspect_archive_member_binary(NUL_PATH, "x"),
            m.inspect_archive_member_binary(zip_path, "../escape"),
            m.verify_sha256_manifest(NUL_PATH),
            m.parse_windows_artifact_with_eztools(NUL_PATH, "evtx"),
            m.parse_archive_member_with_eztools(NUL_PATH, "x", "evtx"),
            m.analyze_evtx_with_hayabusa(NUL_PATH),
            m.analyze_evtx_archive_member_with_hayabusa(zip_path, "HOST/missing.evtx"),
            m.analyze_file_with_capa(NUL_PATH),
            m.analyze_archive_member_with_capa(NUL_PATH, "x"),
            m.scan_file_with_yara(str(files["bin"]), NUL_PATH),
            m.scan_archive_member_with_yara(NUL_PATH, "x", rules),
        ]
        for envelope in refusals:
            assert envelope["status"] == "FAILED", (envelope["tool"], envelope["data"])
    finally:
        m.CONFIG, m.run_hayabusa, m.run_static_tool = original_config, original_hayabusa, original_static
        manifest.unlink()
    import ast

    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    declared = {
        node.name
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and any(isinstance(d, ast.Call) and getattr(d.func, "attr", "") == "tool" for d in node.decorator_list)
    }
    assert covered == declared, f"tools without a tool-layer test: {sorted(declared - covered)}"
    assert_no_run_dirs(cfg)


def check_load_config(m: types.ModuleType, root: Path) -> None:
    prefixes = ("HAYABUSA", "CAPA", "YARA", "YARAX", "EVTXECMD", "PECMD", "AMCACHEPARSER", "RECMD", "MFTECMD")
    keys = [
        "ARTIFACT_EVIDENCE_ROOTS", "ARTIFACT_WORK_DIR", "HAYABUSA_TIMEOUT", "YARA_RULE_ROOTS",
        "STATIC_ANALYSIS_TIMEOUT", "ARTIFACT_MAX_FILE_BYTES", "ARTIFACT_MAX_ARCHIVE_BYTES",
        "ARTIFACT_MAX_ARCHIVE_MEMBER_BYTES",
        *[f"{prefix}_EXE" for prefix in prefixes],
        *[f"{prefix}_EXPECTED_SHA256" for prefix in prefixes],
        *[f"{prefix}_EXPECTED_TREE_SHA256" for prefix in prefixes],
        "HAYABUSA_EXPECTED_RULES_SHA256", "HAYABUSA_EXPECTED_RULES_CONFIG_SHA256",
    ]
    saved = {key: os.environ.get(key) for key in keys}
    try:
        for key in keys:
            os.environ.pop(key, None)
        default = m.load_config()
        assert default.expected_sha256 == m.BUNDLED_HAYABUSA_SHA256
        assert default.capa_expected_sha256 == m.BUNDLED_CAPA_SHA256
        assert default.yarax_expected_sha256 == m.BUNDLED_YARAX_SHA256
        assert default.recmd_expected_sha256 == m.BUNDLED_RECMD_SHA256
        assert default.evidence_roots == () and default.rule_roots == ()
        assert default.timeout == m.DEFAULT_TIMEOUT and default.static_timeout == m.DEFAULT_STATIC_TIMEOUT
        # The tested builds bring their own directory and rule-file pins.
        assert default.hayabusa_companion_sha256 == m.BUNDLED_HAYABUSA_COMPANION_SHA256
        assert default.evtxecmd_expected_tree_sha256 == m.BUNDLED_EZTOOLS_TREE_SHA256["EvtxECmd"]
        assert default.mftecmd_expected_tree_sha256 == m.BUNDLED_EZTOOLS_TREE_SHA256["MFTECmd"]

        os.environ.update(
            {
                "ARTIFACT_EVIDENCE_ROOTS": os.pathsep.join([str(root / "e1"), "  ", str(root / "e2")]),
                "YARA_RULE_ROOTS": str(root / "rules"),
                "ARTIFACT_WORK_DIR": str(root / "w"),
                "HAYABUSA_TIMEOUT": "99999",
                "STATIC_ANALYSIS_TIMEOUT": "abc",
                "ARTIFACT_MAX_FILE_BYTES": "1",
                "ARTIFACT_MAX_ARCHIVE_BYTES": str(10**13),
                "ARTIFACT_MAX_ARCHIVE_MEMBER_BYTES": "junk",
                "CAPA_EXE": str(root / "custom-capa.exe"),
                "PECMD_EXE": str(root / "custom-pecmd.exe"),
                "PECMD_EXPECTED_SHA256": " ABC ",
                "RECMD_EXPECTED_TREE_SHA256": " DEF ",
                "HAYABUSA_EXPECTED_RULES_SHA256": "AA",
            }
        )
        custom = m.load_config()
        assert custom.evidence_roots == ((root / "e1").resolve(), (root / "e2").resolve())
        assert custom.rule_roots == ((root / "rules").resolve(),)
        assert custom.work_dir == (root / "w").resolve()
        assert custom.timeout == 3600 and custom.static_timeout == m.DEFAULT_STATIC_TIMEOUT
        assert custom.max_file_bytes == 1024 and custom.max_archive_bytes == 4 * 1024**3
        assert custom.max_archive_member_bytes == m.DEFAULT_MAX_ARCHIVE_MEMBER_BYTES
        assert custom.capa_expected_sha256 is None, "a custom analyzer path has no implicit pin"
        assert custom.pecmd_expected_sha256 == "abc"
        assert custom.expected_sha256 == m.BUNDLED_HAYABUSA_SHA256
        # Another build gets no implicit tree pin, so it is refused until one is set.
        assert custom.pecmd_expected_tree_sha256 is None
        assert custom.recmd_expected_tree_sha256 == "def"
        # A partial rule-file pin is not completed from the bundled values.
        assert custom.hayabusa_companion_sha256 == {"encoded_rules.yml": "aa"}
        # Checked against a stand-in executable: CI has no Hayabusa installed.
        stand_in = root / "hayabusa_stand_in" / "hayabusa.exe"
        stand_in.parent.mkdir()
        pins = m.hayabusa_pins(
            dataclasses.replace(custom, exe_path=stand_in, expected_sha256=pinned(stand_in, b"hayabusa"))
        )
        refused = m.verify_pins(pins)
        assert refused["status"] == "FAILED" and "rules_config_files.txt" in refused["error"], refused
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def check_tool_pins(m: types.ModuleType, root: Path) -> None:
    """F-14: companion files are pinned and the checked files are held while a tool runs."""
    tool_dir = root / "pinned_tool"
    (tool_dir / "lib").mkdir(parents=True)
    exe = tool_dir / "Tool.exe"
    exe_sha = pinned(exe, b"tool")
    pinned(tool_dir / "Tool.dll", b"managed")
    pinned(tool_dir / "lib" / "native.dll", b"native")
    tree = m.unheld_tree_digest(tool_dir)

    # Same digest as the bootstrap records at install time.
    sys.path.insert(0, str(m.PROJECT_ROOT))
    import bootstrap_lib

    assert tree == bootstrap_lib.tree_digest(tool_dir)
    with m.HeldFiles() as held:
        assert held.tree_digest(tool_dir) == tree

    ok = m.verify_pins(m.eztool_pins("Tool", exe, exe_sha, tree))
    assert ok["status"] == "SUCCESS" and ok["tree_sha256"] == tree, ok
    no_tree = m.verify_pins(m.eztool_pins("Tool", exe, exe_sha, None))
    assert no_tree["status"] == "FAILED" and "directory" in no_tree["error"], no_tree

    # A swapped companion DLL or a planted extra file fails the tree pin.
    (tool_dir / "Tool.dll").write_bytes(b"planted")
    swapped = m.verify_pins(m.eztool_pins("Tool", exe, exe_sha, tree))
    assert swapped["status"] == "FAILED" and swapped["expected_tree_sha256"] == tree, swapped
    (tool_dir / "Tool.dll").write_bytes(b"managed")
    (tool_dir / "lib" / "extra.dll").write_bytes(b"extra")
    assert m.verify_pins(m.eztool_pins("Tool", exe, exe_sha, tree))["status"] == "FAILED"
    (tool_dir / "lib" / "extra.dll").unlink()

    # Named companions (Hayabusa's rule files).
    companions = {"rules.yml": pinned(tool_dir / "rules.yml", b"rules")}
    tree = m.unheld_tree_digest(tool_dir)
    pins = m.ToolPins("Tool", exe, exe_sha, companions=companions, companions_required=("rules.yml",))
    assert m.verify_pins(pins)["status"] == "SUCCESS"
    (tool_dir / "rules.yml").write_bytes(b"tampered")
    assert "rules.yml" in m.verify_pins(pins)["error"]
    (tool_dir / "rules.yml").write_bytes(b"rules")
    unpinned = m.ToolPins("Tool", exe, exe_sha, companions_required=("rules.yml",))
    assert "no SHA-256 pin" in m.verify_pins(unpinned)["error"]

    # A mismatch stops the run before the tool starts.
    bad = m.ToolPins("Tool", exe, "0" * 64)
    try:
        m.run_static_tool(Path(sys.executable), ["-c", "pass"], root / "pinned_run", 5, pins=bad)
    except m.ToolIntegrityError as exc:
        assert exc.integrity["status"] == "FAILED"
    else:
        raise AssertionError("run_static_tool must refuse a tool whose pin does not match")

    # While held, the checked files cannot be replaced (Windows share mode).
    good = m.eztool_pins("Tool", exe, exe_sha, tree)
    with m.hold_verified(good) as integrity:
        assert integrity is not None and integrity["verified"] is True
        if sys.platform == "win32":
            for target in (exe, tool_dir / "lib" / "native.dll"):
                try:
                    with open(target, "r+b"):
                        pass
                except PermissionError:
                    pass
                else:
                    raise AssertionError(f"{target.name} was writable while held")
                try:
                    target.rename(target.with_suffix(".moved"))
                except PermissionError:
                    pass
                else:
                    raise AssertionError(f"{target.name} could be renamed while held")
    with open(exe, "r+b"):
        pass  # released after the block

    integrity_module = sys.modules["artifact_forensic.integrity"]
    # hold_verified and verify_pins live in the shared module the server re-exports.
    pins_module = sys.modules["myirteam_common.tool_pins"]
    pinned_module = sys.modules["myirteam_common.pinned_files"]

    # The version probe runs the held executable's real path.
    probed: list[Path] = []
    original_probe = integrity_module.probe_version
    integrity_module.probe_version = lambda path, args: probed.append(path) or {"version": "1.0"}
    try:
        descriptor = m.analyzer_descriptor(good, ["--version"])
    finally:
        integrity_module.probe_version = original_probe
    assert descriptor["available"] is True and probed == [Path(descriptor["integrity"]["run_path"])], probed

    # A file slipped in between the listing and the check is not accepted as a
    # baseline: a single-file pin reports it after the run.
    single = m.ToolPins("Tool", exe, exe_sha)
    original_verify = pins_module.verify_pins

    def verify_after_plant(pins, held=None):
        (tool_dir / "slipped.dll").write_bytes(b"planted")
        return original_verify(pins, held)

    pins_module.verify_pins = verify_after_plant
    try:
        with m.hold_verified(single):
            pass
    except m.ToolIntegrityError as exc:
        assert exc.integrity["added_files"] == ["slipped.dll"], exc.integrity
    else:
        raise AssertionError("a file added during the check must be reported")
    finally:
        pins_module.verify_pins = original_verify
        (tool_dir / "slipped.dll").unlink()

    # A junction retargeted between the listing and the check is refused before
    # the run: the folder listed first is the one compared, not a fresh resolve.
    if sys.platform == "win32":
        import _winapi

        other_dir = root / "other_tool"
        other_dir.mkdir()
        (other_dir / "Tool.exe").write_bytes(b"tool")
        swing = root / "swing"
        _winapi.CreateJunction(str(tool_dir), str(swing))

        def retarget_then_verify(pins, held=None):
            os.rmdir(swing)
            _winapi.CreateJunction(str(other_dir), str(swing))
            return original_verify(pins, held)

        pins_module.verify_pins = retarget_then_verify
        entered = False
        try:
            with m.hold_verified(m.ToolPins("Tool", swing / "Tool.exe", exe_sha)):
                entered = True
        except m.ToolIntegrityError as exc:
            assert "changed while it was being checked" in exc.integrity["error"], exc.integrity
        finally:
            pins_module.verify_pins = original_verify
            os.rmdir(swing)
        assert not entered, "a folder that changed during the check must be refused before the run"

    # Off Windows, files are hashed through a plain descriptor and resolved by path.
    original_platform = pinned_module.sys.platform
    pinned_module.sys.platform = "linux"
    try:
        with m.HeldFiles() as plain:
            assert plain.hash(exe) == exe_sha
            assert plain.paths[exe] == Path(os.path.realpath(exe))
    finally:
        pinned_module.sys.platform = original_platform

    # Only the runner tests may skip the checks, and only with the explicit marker.
    try:
        with m.hold_verified(None):
            pass
    except TypeError:
        pass
    else:
        raise AssertionError("pins=None must not turn the checks off")

    # A file planted in the folder while the tool runs is caught when it exits.
    try:
        with m.hold_verified(good):
            (tool_dir / "lib" / "version.dll").write_bytes(b"planted")
    except m.ToolIntegrityError as exc:
        assert exc.integrity["added_files"] == ["lib/version.dll"], exc.integrity
    else:
        raise AssertionError("a file added during the run must be reported")
    (tool_dir / "lib" / "version.dll").unlink()

    if sys.platform == "win32":
        import _winapi

        # The held folder cannot be renamed away and replaced.
        with m.hold_verified(good):
            try:
                tool_dir.rename(tool_dir.with_name("moved_tool"))
            except PermissionError:
                pass
            else:
                raise AssertionError("the held tool folder could be renamed")

        # Reached through a junction, the tool is verified and run by its real path,
        # so retargeting the junction afterwards changes nothing.
        link = root / "tool_link"
        _winapi.CreateJunction(str(tool_dir), str(link))
        via_link = m.eztool_pins("Tool", link / "Tool.exe", exe_sha, tree)
        with m.hold_verified(via_link) as integrity:
            assert integrity is not None
            assert Path(integrity["run_path"]).resolve() == exe.resolve(), integrity["run_path"]
            assert "tool_link" not in integrity["run_path"]
        os.rmdir(link)

        # A junction inside the folder is refused, not followed.
        copy = root / "lib_copy"
        copy.mkdir()
        _winapi.CreateJunction(str(copy), str(tool_dir / "runtimes"))
        refused = m.verify_pins(m.eztool_pins("Tool", exe, exe_sha, tree))
        assert refused["status"] == "FAILED", refused
        try:
            with m.hold_verified(m.eztool_pins("Tool", exe, exe_sha, tree)):
                raise AssertionError("a junction in the tool folder must be refused")
        except m.ToolIntegrityError as exc:
            assert "reparse point" in exc.integrity["error"] or "link" in exc.integrity["error"], exc.integrity
        os.rmdir(tool_dir / "runtimes")

        # A symbolic link to the original DLL is refused (needs symlink rights to set up).
        try:
            os.symlink(tool_dir / "Tool.dll", tool_dir / "Linked.dll")
        except OSError:
            pass
        else:
            try:
                with m.hold_verified(good):
                    raise AssertionError("a symbolic link in the tool folder must be refused")
            except m.ToolIntegrityError:
                pass
            os.unlink(tool_dir / "Linked.dll")


def check_bundled_pins(m: types.ModuleType) -> None:
    """The bundled tree pins are the manifest's tested trees, and the rule-file pins are complete."""
    manifest = json.loads(
        (m.PROJECT_ROOT / "External Tools" / "external_tools_manifest.json").read_text(encoding="utf-8")
    )
    trees = {
        tool["id"]: tool["signature_trust"]["tested_tree_sha256"]
        for tool in manifest["tools"]
        if tool.get("signature_trust", {}).get("tested_tree_sha256")
    }
    for label, digest in m.BUNDLED_EZTOOLS_TREE_SHA256.items():
        assert trees[label.lower()] == digest, label
    assert set(m.BUNDLED_HAYABUSA_COMPANION_SHA256) == set(m.HAYABUSA_COMPANIONS)
    hayabusa = next(tool for tool in manifest["tools"] if tool["id"] == "hayabusa")
    assert set(m.HAYABUSA_COMPANIONS) <= set(hayabusa["download"]["members"].values())


def check_manifest_and_inventory(m: types.ModuleType, root: Path) -> None:
    """Manifests and inventories describe untrusted evidence: report gaps, never raise."""
    evidence = root / "manifest_case"
    (evidence / "sub").mkdir(parents=True)
    good = evidence / "a.bin"
    good.write_bytes(b"a")
    (evidence / "sub" / "b.bin").write_bytes(b"bb")
    outside = root / "outside_target.bin"
    outside.write_bytes(b"o")
    cfg = m.Config(exe_path=root / "absent.exe", evidence_roots=(evidence.resolve(),), work_dir=root / "w2")
    sha = lambda data: hashlib.sha256(data).hexdigest()  # noqa: E731

    manifest = evidence / "SHA256SUMS"
    manifest.write_bytes(
        "\n".join(
            [
                "# comment",
                f"{sha(b'a')}  a.bin",
                f"{sha(b'x')} *sub/b.bin",
                f"{sha(b'a')}  missing.bin",
                f"{sha(b'o')}  ../outside_target.bin",
                f"{'0' * 64}  bad\x00name",
                f"{sha(b'a')}",
                "not a hash line",
                "",
            ]
        ).encode("utf-8")
    )
    result = m.verify_sha256_manifest_impl(cfg, str(manifest), 50)
    statuses = [row["status"] for row in result["results"]]
    assert statuses[:4] == ["MATCH", "MISMATCH", "MISSING", "INVALID"], result["results"]
    assert statuses[5] == "INVALID", result["results"]
    # A NUL target never raises and is never hashed. POSIX and older Windows
    # Pythons reject the path (INVALID); Windows Python 3.13 resolves it to a
    # path that does not exist (MISSING). Both are safe outcomes.
    nul_entry = result["results"][4]
    assert nul_entry["status"] in {"INVALID", "MISSING"} and "actual_sha256" not in nul_entry, nul_entry
    if nul_entry["status"] == "INVALID":
        assert "null" in nul_entry["error"].lower() or "nul" in nul_entry["error"].lower(), nul_entry
    assert "requires one .sha256 sidecar" in result["results"][5]["error"]
    assert result["status"] == "DEGRADED" and result["manifest"]["invalid_lines"][0]["text"] == "not a hash line"

    limited = m.verify_sha256_manifest_impl(cfg, str(manifest), 1)
    assert len(limited["results"]) == 1 and any("truncated" in w for w in limited["warnings"])

    sidecar = evidence / "a.bin.sha256"
    sidecar.write_text(f"{sha(b'a')}\n", encoding="utf-8")
    assert m.verify_sha256_manifest_impl(cfg, str(sidecar))["results"][0]["status"] == "MATCH"
    sidecar.write_text(f"{sha(b'a')}\n{sha(b'a')}\n", encoding="utf-8")
    twice = m.verify_sha256_manifest_impl(cfg, str(sidecar))
    assert [row["status"] for row in twice["results"]] == ["MATCH", "INVALID"], "only one implicit target"

    hash_module = sys.modules["artifact_forensic.hash_manifest"]
    original_budget = hash_module.MAX_HASH_VERIFICATION_BYTES
    hash_module.MAX_HASH_VERIFICATION_BYTES = 1
    try:
        budget = m.verify_sha256_manifest_impl(cfg, str(manifest), 2)
    finally:
        hash_module.MAX_HASH_VERIFICATION_BYTES = original_budget
    assert [row["status"] for row in budget["results"]] == ["MATCH", "SKIPPED"]

    empty = evidence / "EMPTY.txt"
    empty.write_text("# nothing\n", encoding="utf-8")
    assert "no valid SHA-256 entries" in m.verify_sha256_manifest_impl(cfg, str(empty))["error"]
    assert "error" in m.verify_sha256_manifest_impl(cfg, str(manifest), 0)
    for path in (sidecar, empty):
        path.unlink()

    # --- inventory: recursive and flat, truncation, hash budget, unreadable entries
    manifest.unlink()
    recursive = m.inventory_evidence_path_impl(cfg, str(evidence), True, True, 10)
    assert recursive["status"] == "SUCCESS" and recursive["returned_file_count"] == 2
    assert {row["relative_path"].replace("\\", "/") for row in recursive["files"]} == {"a.bin", "sub/b.bin"}
    flat = m.inventory_evidence_path_impl(cfg, str(evidence), False, False, 10)
    assert [row["relative_path"] for row in flat["files"]] == ["a.bin"] and flat["files"][0]["sha256"] is None
    truncated = m.inventory_evidence_path_impl(cfg, str(evidence), True, True, 1)
    assert truncated["truncated"] is True and truncated["status"] == "DEGRADED"
    single = m.inventory_evidence_path_impl(cfg, str(good), True, True, 10)
    assert single["provenance"]["evidence_digest"] == sha(b"a")
    assert "error" in m.inventory_evidence_path_impl(cfg, str(evidence), True, True, 0)

    inventory_module = sys.modules["artifact_forensic.inventory"]
    original_budget = inventory_module.MAX_INVENTORY_HASH_BYTES
    inventory_module.MAX_INVENTORY_HASH_BYTES = 1
    try:
        budget_inventory = m.inventory_evidence_path_impl(cfg, str(evidence), True, True, 10)
    finally:
        inventory_module.MAX_INVENTORY_HASH_BYTES = original_budget
    assert [row["sha256"] for row in budget_inventory["files"]] == [sha(b"a"), None]
    assert any("safety budget" in w for w in budget_inventory["warnings"])
    inventory_module.MAX_INVENTORY_HASH_BYTES = 0
    try:
        large_single = m.inventory_evidence_path_impl(cfg, str(good), True, True, 10)
    finally:
        inventory_module.MAX_INVENTORY_HASH_BYTES = original_budget
    assert large_single["files"][0]["sha256"] is None
    assert large_single["provenance"]["evidence_digest"] == sha(b"a"), "provenance keeps the source digest"

    original_hash = inventory_module.sha256_file

    def unreadable(path: Path) -> str:
        raise PermissionError(f"locked: {path}")

    inventory_module.sha256_file = unreadable
    try:
        locked = m.inventory_evidence_path_impl(cfg, str(evidence), True, True, 10)
        locked_single = m.inventory_evidence_path_impl(cfg, str(good), True, True, 10)
    finally:
        inventory_module.sha256_file = original_hash
    assert locked["status"] == "DEGRADED" and any("could not be computed for 2" in w for w in locked["warnings"])
    assert locked["truncated"] is False
    assert locked_single["provenance"]["evidence_digest"] is None, "a hash failure must not raise"

    original_stat = Path.stat
    target = (evidence / "sub" / "b.bin").resolve()

    def flaky_stat(self, *args, **kwargs):
        # Fail only the followed stat of one file; lstat (symlink checks) still works.
        if self == target and not args and kwargs.get("follow_symlinks", True):
            raise PermissionError("stat denied")
        return original_stat(self, *args, **kwargs)

    Path.stat = flaky_stat  # type: ignore[method-assign]
    try:
        gaps = m.inventory_evidence_path_impl(cfg, str(evidence), True, True, 10)
    finally:
        Path.stat = original_stat  # type: ignore[method-assign]
    assert gaps["returned_file_count"] == 1 and gaps["skipped_unreadable_count"] >= 1, gaps
    assert gaps["status"] == "DEGRADED" and gaps["truncated"] is False
    assert any("inventory is incomplete" in w for w in gaps["warnings"])

    # Directory listing failures: counted while walking, an error for a flat listing.
    original_walk, original_iterdir = os.walk, Path.iterdir

    def failing_walk(top, *args, **kwargs):
        onerror = kwargs.get("onerror")
        for current, directories, names in original_walk(top, *args, **kwargs):
            if Path(current).name == "sub":
                if onerror:
                    onerror(PermissionError(f"denied: {current}"))
                continue
            yield current, directories, names

    def failing_iterdir(self):
        raise PermissionError(f"denied: {self}")

    inventory_module.os.walk = failing_walk
    try:
        walked = m.inventory_evidence_path_impl(cfg, str(evidence), True, True, 10)
    finally:
        inventory_module.os.walk = original_walk
    assert walked["status"] == "DEGRADED" and walked["skipped_unreadable_count"] == 1, walked
    Path.iterdir = failing_iterdir  # type: ignore[method-assign]
    try:
        unlistable = m.inventory_evidence_path_impl(cfg, str(evidence), False, True, 10)
    finally:
        Path.iterdir = original_iterdir  # type: ignore[method-assign]
    assert "could not list evidence folder" in unlistable["error"]

    if hasattr(os, "symlink"):
        link = evidence / "link.bin"
        try:
            os.symlink(outside, link)
        except (OSError, NotImplementedError):
            link = None  # creating symlinks needs a privilege on some Windows hosts
        if link is not None:
            linked = m.inventory_evidence_path_impl(cfg, str(evidence), True, True, 10)
            assert any("symbolic-link" in w for w in linked["warnings"])
            assert all(row["relative_path"] != "link.bin" for row in linked["files"])
            link.unlink()


def main() -> None:
    m = load_module()
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir).resolve()
        check_runners(m, root)
        cfg, files = make_fixture(m, root)
        check_hayabusa(m, cfg, files)
        check_capa_and_yara(m, cfg, files)
        check_eztools(m, cfg, files)
        check_archive_cleanup_on_crash(m, cfg, files)
        check_info(m, cfg)
        check_tool_layer(m, cfg, files)
        check_load_config(m, root)
        check_tool_pins(m, root)
        check_bundled_pins(m)
        check_manifest_and_inventory(m, root)
    print("artifact-forensic tool tests passed.")


if __name__ == "__main__":
    main()

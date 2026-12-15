"""Row selection tests: filter, field projection, and paging for parser output and ZIP inventory.

No analyzer is executed; the EZ Tools and Hayabusa runners are replaced by fakes that write
CSV or JSONL output. Fixtures come from test_artifact_tools.py.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import types
from typing import Any
import zipfile

HERE = Path(__file__).resolve().parent


def load_tools_test() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("artifact_tools_fixtures", HERE / "test_artifact_tools.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def expect_error(result: dict[str, Any], text: str) -> None:
    assert text in result.get("error", ""), result


def check_validation(m: types.ModuleType) -> None:
    validate = m.validate_row_selection
    assert validate().describe() == {"record_offset": 0, "contains_any": None, "fields": None}
    selection = validate(5, ["4625", " Admin ", "admin"], ["Name", "Name"])
    assert selection.offset == 5 and selection.terms == ("4625", "admin") and selection.fields == ("Name",)
    for args in (
        (-1, None, None),
        ("x", None, None),
        (10**9, None, None),
        (0, "4625", None),
        (0, [""], None),
        (0, ["a\x00"], None),
        (0, ["x"] * 11, None),
        (0, None, [1]),
        (True, None, None),
        (1.0, None, None),
        (0, ["x" * 201], None),
        (0, None, ["f"] * 51),
        (0, None, [""]),
    ):
        try:
            validate(*args)
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for {args!r}")
    named = None
    try:
        validate(-1, None, None, offset_name="member_offset", max_offset=5)
    except ValueError as exc:
        named = str(exc)
    assert named is not None and "member_offset" in named and "5" in named
    edge = validate(5, None, None, max_offset=5)
    assert m.page_summary(10, edge, 1)["next_record_offset"] is None
    assert m.page_summary(10, edge, 1)["unreachable_record_count"] == 4


def check_readers(m: types.ModuleType, root: Path) -> None:
    run_dir = root / "csv"
    run_dir.mkdir()
    (run_dir / "a.csv").write_text(
        "Name,Path,Size\nsvc1,C:\\Windows\\coreupdater.exe,1\nsvc2,C:\\Program Files\\x.exe,2\n",
        encoding="utf-8",
    )
    (run_dir / "b.csv").write_text("Name,Path,Size\nsvc3,C:\\Temp\\CoreUpdater.exe,3\n", encoding="utf-8")

    full = m.read_csv_outputs(run_dir, 1)
    assert full["record_count"] == 3 and full["matched_record_count"] == 3
    assert full["returned_record_count"] == 1 and full["next_record_offset"] == 1 and full["truncated"]

    selection = m.validate_row_selection(0, ["COREUPDATER"], ["name", "Missing"])
    filtered = m.read_csv_outputs(run_dir, 1, selection)
    assert filtered["record_count"] == 3 and filtered["matched_record_count"] == 2
    assert filtered["records"] == [{"source_csv": "a.csv", "Name": "svc1"}], filtered["records"]
    assert filtered["next_record_offset"] == 1 and filtered["unknown_fields"] == ["Missing"]

    second = m.read_csv_outputs(run_dir, 1, m.validate_row_selection(1, ["coreupdater"], None))
    assert [row["Name"] for row in second["records"]] == ["svc3"]
    assert second["next_record_offset"] is None and second["truncated"] is False

    beyond = m.read_csv_outputs(run_dir, 5, m.validate_row_selection(10, None, None))
    assert beyond["returned_record_count"] == 0 and beyond["next_record_offset"] is None

    # A term spanning two values must not match: each value is tested on its own.
    split = m.read_csv_outputs(run_dir, 5, m.validate_row_selection(0, ["svc1C:"], None))
    assert split["matched_record_count"] == 0

    jsonl = root / "timeline.jsonl"
    rows = [{"EventID": 4625, "RuleTitle": "Logon Failure", "Details": {"IP": "194.61.24.102"}}] * 3
    rows.append({"EventID": 4624, "RuleTitle": "Logon", "Details": {"IP": "10.42.85.10"}})
    jsonl.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    page = m.read_jsonl(jsonl, 2, m.validate_row_selection(1, ["194.61.24.102"], ["EventID"]))
    assert page["record_count"] == 4 and page["matched_record_count"] == 3
    assert page["records"] == [{"EventID": 4625}, {"EventID": 4625}]
    assert page["next_record_offset"] is None
    all_rows = m.read_jsonl(jsonl, 2)
    assert all_rows["next_record_offset"] == 2 and all_rows["truncated"]

    # Terms match values as written, not JSON syntax: backslashes and quotes stay single.
    windows = root / "windows.jsonl"
    windows.write_text(
        json.dumps({"Details": {"Path": "C:\\Windows\\Temp\\coreupdater.exe", "Cmd": 'cmd /c "whoami"'}})
        + "\n"
        + json.dumps({"Channel": "Security", "Details": {"User": "CORP\\Administrator"}})
        + "\n",
        encoding="utf-8",
    )
    for term, expected in (
        ("windows\\temp\\coreupdater", 1),
        ('"whoami"', 1),
        ("corp\\administrator", 1),
        ("channel", 0),
        ("details", 0),
        ('"path"', 0),
    ):
        found = m.read_jsonl(windows, 5, m.validate_row_selection(0, [term], None))
        assert found["matched_record_count"] == expected, (term, found["matched_record_count"])
    unknown = m.read_jsonl(windows, 5, m.validate_row_selection(0, None, ["Channel", "Missing"]))
    assert unknown["unknown_fields"] == ["Missing"] and unknown["records"][0] == {}

    # source_csv is always known; a line past the length limit keeps earlier rows and the file summary.
    named = m.read_csv_outputs(run_dir, 5, m.validate_row_selection(0, None, ["source_csv", "Name"]))
    assert named["unknown_fields"] is None
    broken_dir = root / "broken"
    broken_dir.mkdir()
    (broken_dir / "result.csv").write_text(
        "A,B\nfirst,1\n" + "x" * (m.MAX_CSV_LINE_CHARS + 10) + "\nlast,2\n", encoding="utf-8"
    )
    broken = m.read_csv_outputs(broken_dir, 5)
    assert broken["output_files"] and broken["output_files"][0]["name"] == "result.csv"
    assert broken["records"][0]["A"] == "first" and broken["parse_errors"], broken["parse_errors"]

    # Extra columns past the header are dropped; short rows are padded.
    ragged_dir = root / "ragged"
    ragged_dir.mkdir()
    (ragged_dir / "result.csv").write_text("A,B\n1,2,3,4\n5\n", encoding="utf-8")
    ragged = m.read_csv_outputs(ragged_dir, 5)
    assert [row for row in ragged["records"]] == [
        {"source_csv": "result.csv", "A": "1", "B": "2"},
        {"source_csv": "result.csv", "A": "5", "B": None},
    ], ragged["records"]

    # An exhausted time budget stops the scan and marks the result incomplete.
    budget = m.read_csv_outputs(run_dir, 5, time_budget_seconds=-1)
    assert budget["scan_complete"] is False and budget["truncated"] is True


def check_eztools(m: types.ModuleType, t: types.ModuleType, cfg: Any, files: dict[str, Path]) -> None:
    seen: list[list[str]] = []
    limits: list[Any] = []

    def fake_static(path, args, run_dir, timeout, **kwargs):
        seen.append(list(args))
        limits.append(kwargs.get("output_limit"))
        run_dir.mkdir(parents=True, exist_ok=False)
        (run_dir / "result.csv").write_text("A,B\nrdp,1\nsmb,2\nrdp,3\n", encoding="utf-8")
        return t.static_result()

    original = m.run_static_tool
    m.run_static_tool = fake_static
    try:
        result = m.parse_windows_artifact_with_eztools_impl(
            cfg, str(files["evtx"]), "evtx", max_records=1, contains_any=["RDP"], fields=["B"]
        )
        assert result["status"] == "DEGRADED" and "record_offset=1" in result["note"], result
        assert result["records"] == [{"source_csv": "result.csv", "B": "1"}]
        assert result["matched_record_count"] == 2 and result["record_count"] == 3
        assert limits[-1] == m.MAX_EZTOOL_OUTPUT_BYTES > m.MAX_STATIC_OUTPUT_BYTES

        rest = m.parse_windows_artifact_with_eztools_impl(
            cfg, str(files["evtx"]), "evtx", max_records=1, record_offset=1, contains_any=["rdp"]
        )
        assert rest["status"] == "SUCCESS" and rest["records"][0]["B"] == "3", rest

        expect_error(
            m.parse_windows_artifact_with_eztools_impl(cfg, str(files["evtx"]), "evtx", record_offset=-1),
            "record_offset",
        )

        amcache = m.parse_windows_artifact_with_eztools_impl(cfg, str(files["amcache"]), "amcache")
        assert amcache["status"] == "SUCCESS" and "--nl" in seen[-1], seen[-1]
        assert amcache["registry_transaction_logs_requested"] is False
        with_logs = m.parse_windows_artifact_with_eztools_impl(
            cfg, str(files["amcache"]), "amcache", use_registry_transaction_logs=True
        )
        assert "--nl" not in seen[-1] and with_logs["registry_transaction_logs_requested"] is True
        prefetch = m.parse_windows_artifact_with_eztools_impl(cfg, str(files["pf"]), "prefetch")
        assert "--nl" not in seen[-1] and prefetch["registry_transaction_logs_requested"] is None
        assert amcache["registry_hive_dirty"] is None and prefetch["registry_hive_dirty"] is None

        def hive(primary: int, secondary: int) -> bytes:
            return b"regf" + struct.pack("<II", primary, secondary) + b"\x00" * 52

        log1 = files["amcache"].with_name("Amcache.hve.LOG1")
        try:
            files["amcache"].write_bytes(hive(256, 255))
            dirty = m.parse_windows_artifact_with_eztools_impl(cfg, str(files["amcache"]), "amcache")
            assert dirty["status"] == "DEGRADED" and dirty["registry_hive_dirty"] is True, dirty
            assert "no regular Amcache.hve.LOG1/.LOG2 file" in dirty["note"] and "--nl" in seen[-1], dirty
            log1.write_bytes(b"HvLE")
            skipped = m.parse_windows_artifact_with_eztools_impl(cfg, str(files["amcache"]), "amcache")
            assert skipped["status"] == "DEGRADED" and "--nl" in seen[-1], skipped
            assert "skips the Amcache.hve.LOG1/.LOG2 beside it" in skipped["note"], skipped["note"]
            assert skipped["registry_transaction_logs_requested"] is False
            log1.unlink()
            try:
                os.symlink(files["outside"], log1)
            except (OSError, NotImplementedError):
                pass  # creating symlinks needs a privilege on some Windows hosts
            else:
                linked = m.parse_windows_artifact_with_eztools_impl(cfg, str(files["amcache"]), "amcache")
                assert linked["status"] == "DEGRADED" and "--nl" in seen[-1], linked
                assert "no regular Amcache.hve.LOG1/.LOG2 file" in linked["note"], linked["note"]
                log1.unlink()
            files["amcache"].write_bytes(hive(256, 256))
            clean = m.parse_windows_artifact_with_eztools_impl(cfg, str(files["amcache"]), "amcache")
            assert clean["status"] == "SUCCESS" and clean["registry_hive_dirty"] is False, clean
            assert "--nl" in seen[-1] and clean["registry_transaction_logs_requested"] is False

            def unreadable(path: Path) -> None:
                raise OSError("header unreadable")

            read_header, m.registry_hive_sequence_numbers = m.registry_hive_sequence_numbers, unreadable
            try:
                expect_error(
                    m.parse_windows_artifact_with_eztools_impl(cfg, str(files["amcache"]), "amcache"),
                    "could not read the hive header",
                )
            finally:
                m.registry_hive_sequence_numbers = read_header
        finally:
            log1.unlink(missing_ok=True)
            files["amcache"].write_bytes(b"regf")

        # RECmd replays the logs beside a hive even with --nl, so only a hive without them is flagged.
        system = files["amcache"].with_name("SYSTEM")
        system_log = system.with_name("SYSTEM.LOG1")
        profile_dir = cfg.work_dir.parent / "selection_profiles"
        profile_dir.mkdir()
        (profile_dir / "Test.reb").write_text("Description: test\n", encoding="utf-8")
        original_dir, original_profiles = m.DEFAULT_RECMD_BATCH_DIR, m.RECMD_PROFILES
        m.DEFAULT_RECMD_BATCH_DIR = profile_dir
        m.RECMD_PROFILES = {"test": ("Test.reb", m.sha256_file(profile_dir / "Test.reb"))}
        try:
            system.write_bytes(hive(256, 255))
            alone = m.parse_windows_artifact_with_eztools_impl(cfg, str(system), "registry", "test")
            assert alone["status"] == "DEGRADED" and "--nl" in seen[-1], alone
            assert "no regular SYSTEM.LOG1/.LOG2 file" in alone["note"], alone["note"]
            system_log.write_bytes(b"HvLE")
            beside = m.parse_windows_artifact_with_eztools_impl(cfg, str(system), "registry", "test")
            assert beside["status"] == "SUCCESS" and "--nl" in seen[-1], beside
            assert beside["registry_hive_dirty"] is True
            assert beside["registry_transaction_logs_requested"] is False
        finally:
            m.DEFAULT_RECMD_BATCH_DIR, m.RECMD_PROFILES = original_dir, original_profiles
            system_log.unlink(missing_ok=True)
            system.unlink(missing_ok=True)

        archive = files["zip"].parent / "amcache.zip"
        with zipfile.ZipFile(archive, "w") as handle:
            handle.writestr("C/Windows/AppCompat/Programs/Amcache.hve", b"regf")
            handle.writestr("C/Windows/AppCompat/Programs/Amcache.hve.LOG1", b"HvLE")
            handle.writestr("C/Windows/AppCompat/Programs/Amcache.hve.LOG2", b"HvLE")
            handle.writestr("C/Windows/Prefetch/APP.EXE-11111111.pf", b"SCCA")
        member = "C/Windows/AppCompat/Programs/Amcache.hve"
        logs = [member + ".LOG1", member + ".LOG2"]
        member = "C/Windows/AppCompat/Programs/Amcache.hve"
        plain = m.parse_archive_member_with_eztools_impl(cfg, str(archive), member, "amcache")
        assert plain["status"] == "SUCCESS" and "--nl" in seen[-1], plain
        dirty_archive = files["zip"].parent / "dirty.zip"
        with zipfile.ZipFile(dirty_archive, "w") as handle:
            handle.writestr(member, hive(256, 255))
            handle.writestr(logs[0], b"HvLE")
            handle.writestr(logs[1], b"HvLE")
        without_logs = m.parse_archive_member_with_eztools_impl(cfg, str(dirty_archive), member, "amcache")
        assert without_logs["status"] == "DEGRADED" and "--nl" in seen[-1], without_logs
        assert any("no regular Amcache.hve.LOG1" in warning for warning in without_logs["warnings"])
        with_companions = m.parse_archive_member_with_eztools_impl(
            cfg, str(dirty_archive), member, "amcache", companion_member_paths=logs
        )
        assert with_companions["status"] == "SUCCESS" and "--nl" not in seen[-1], with_companions
        dirty_archive.unlink()
        expect_error(
            m.parse_archive_member_with_eztools_impl(
                cfg, str(archive), member, "amcache", companion_member_paths=["C/Windows/Prefetch/APP.EXE-11111111.pf"]
            ),
            "Amcache.hve",
        )
        runs_before = len(seen)
        expect_error(
            m.parse_archive_member_with_eztools_impl(cfg, str(archive), member, "amcache", record_offset=True),
            "record_offset",
        )
        assert len(seen) == runs_before, "a refused selection must not start EZ Tools"
        envelope = m.parse_archive_member_with_eztools(
            str(archive), member, "amcache", response_format="evidence_v1", contains_any=["rdp"], fields=["B"]
        )
        assert envelope["status"] == "SUCCESS", envelope
        assert envelope["data"]["records"] == [
            {"source_csv": "result.csv", "B": "1"},
            {"source_csv": "result.csv", "B": "3"},
        ], envelope["data"]
        standalone = m.parse_windows_artifact_with_eztools(
            str(files["evtx"]), "evtx", max_records=1, response_format="evidence_v1", record_offset=1,
            contains_any=["rdp"], fields=["B"],
        )
        assert standalone["status"] == "SUCCESS", standalone
        assert standalone["data"]["records"] == [{"source_csv": "result.csv", "B": "3"}], standalone["data"]
        assert standalone["data"]["matched_record_count"] == 2 and standalone["data"]["record_offset"] == 1
        assert standalone["data"]["next_record_offset"] is None

        assert m.paging_warnings({"truncated": False}, 5) == []
        unreachable = m.paging_warnings(
            {"truncated": True, "next_record_offset": None, "unreachable_record_count": 4}, 5
        )
        assert len(unreachable) == 1 and "4 matching record(s)" in unreachable[0]
        original_reader = m.read_csv_outputs

        def slow_reader(run_dir, limit, selection, time_budget_seconds=None, observed_outputs=None):
            return original_reader(run_dir, limit, selection, time_budget_seconds=-1)

        m.read_csv_outputs = slow_reader
        try:
            stopped = m.parse_windows_artifact_with_eztools_impl(cfg, str(files["evtx"]), "evtx")
        finally:
            m.read_csv_outputs = original_reader
        assert stopped["status"] == "DEGRADED" and stopped["scan_complete"] is False
        assert any("lower bounds" in warning for warning in stopped["warnings"]), stopped["warnings"]
        replayed = m.parse_archive_member_with_eztools_impl(
            cfg, str(archive), member, "amcache", companion_member_paths=logs, contains_any=["smb"]
        )
        assert replayed["status"] == "SUCCESS", replayed
        assert "--nl" not in seen[-1] and replayed["matched_record_count"] == 1
        expect_error(
            m.parse_archive_member_with_eztools_impl(
                cfg,
                str(archive),
                "C/Windows/Prefetch/APP.EXE-11111111.pf",
                "prefetch",
                companion_member_paths=logs,
            ),
            "registry or amcache",
        )
        expect_error(
            m.parse_archive_member_with_eztools_impl(cfg, str(archive), member, "amcache", fields="Name"),
            "fields",
        )
    finally:
        m.run_static_tool = original
    t.assert_no_run_dirs(cfg)


def check_hayabusa(m: types.ModuleType, cfg: Any, files: dict[str, Path]) -> None:
    def fake_hayabusa(config, args, *, run_dir=None, pins=None, observed_outputs=None):
        output = Path(args[args.index("-o") + 1])
        output.parent.mkdir(parents=True, exist_ok=True)
        lines = [{"EventID": 4625, "Level": "low", "n": n} for n in range(3)]
        lines.append({"EventID": 7045, "Level": "high", "n": 3})
        output.write_text("\n".join(json.dumps(row) for row in lines) + "\n", encoding="utf-8")
        return 0, "", ""

    original = m.run_hayabusa
    m.run_hayabusa = fake_hayabusa
    try:
        page = m.analyze_evtx_with_hayabusa_impl(
            cfg, str(files["evtx"]), "low", 2, record_offset=1, contains_any=["4625"], fields=["n"]
        )
        assert page["records"] == [{"n": 1}, {"n": 2}] and page["next_record_offset"] is None, page
        member = m.analyze_evtx_archive_member_with_hayabusa_impl(
            cfg, str(files["zip"]), "HOST/Security.evtx", "low", 1, contains_any=["7045"]
        )
        assert member["status"] == "SUCCESS" and member["matched_record_count"] == 1, member
        truncated = m.analyze_evtx_with_hayabusa_impl(cfg, str(files["evtx"]), "low", 1, contains_any=["4625"])
        assert truncated["status"] == "DEGRADED" and "record_offset=1" in truncated["note"], truncated
        assert truncated["next_record_offset"] == 1
        archived = m.analyze_evtx_archive_member_with_hayabusa(
            str(files["zip"]), "HOST/Security.evtx", "low", 1, response_format="evidence_v1", record_offset=3
        )
        assert archived["status"] == "SUCCESS", archived
        expect_error(
            m.analyze_evtx_archive_member_with_hayabusa_impl(
                cfg, str(files["zip"]), "HOST/Security.evtx", "low", 1, contains_any="7045"
            ),
            "contains_any",
        )
        envelope = m.analyze_evtx_with_hayabusa(
            str(files["evtx"]), "low", 1, response_format="evidence_v1", contains_any=["7045"]
        )
        assert envelope["status"] == "SUCCESS", envelope
    finally:
        m.run_hayabusa = original
    m.CONFIG = cfg


def check_inventory(m: types.ModuleType, cfg: Any, files: dict[str, Path]) -> None:
    archive = files["zip"].parent / "many.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        for index in range(5):
            handle.writestr(f"C/Windows/Prefetch/APP{index}.EXE-11111111.pf", b"SCCA")
        handle.writestr("C/$MFT", b"FILE0")
        handle.writestr("C/Windows/System32/winevt/Logs/Security.evtx", b"ElfFile\x00")

    with zipfile.ZipFile(archive, "a") as handle:
        handle.writestr("C/Windows/System32/config/SYSTEM.LOG1", b"HvLE")
    logs = m.inventory_archive_members_impl(cfg, str(archive), 10, False, candidate_type="registry_log")
    assert [row["member_path"] for row in logs["members"]] == ["C/Windows/System32/config/SYSTEM.LOG1"], logs
    combined = m.inventory_archive_members_impl(
        cfg, str(archive), 1, False, member_offset=1, name_contains_any=["app1", "app2"], candidate_type="prefetch"
    )
    assert [row["member_path"] for row in combined["members"]] == ["C/Windows/Prefetch/APP2.EXE-11111111.pf"]
    assert combined["matched_member_count"] == 2 and combined["next_member_offset"] is None
    first = m.inventory_archive_members_impl(cfg, str(archive), 2, False, candidate_type="prefetch")
    assert first["member_count"] == 8 and first["matched_member_count"] == 5
    assert first["returned_member_count"] == 2 and first["next_member_offset"] == 2
    assert first["status"] == "DEGRADED" and "member_offset=2" in first["note"]
    assert first["artifact_candidate_counts"]["prefetch"] == 5 and first["artifact_candidate_counts"]["ntfs"] == 1

    last = m.inventory_archive_members_impl(cfg, str(archive), 2, False, member_offset=4, candidate_type="Prefetch")
    assert [row["member_path"] for row in last["members"]] == ["C/Windows/Prefetch/APP4.EXE-11111111.pf"]
    assert last["next_member_offset"] is None and last["truncated"] is False and last["status"] == "SUCCESS"

    named = m.inventory_archive_members_impl(cfg, str(archive), 10, False, name_contains_any=["$mft", "SECURITY"])
    assert sorted(row["member_path"] for row in named["members"]) == [
        "C/$MFT",
        "C/Windows/System32/winevt/Logs/Security.evtx",
    ]
    assert named["member_filter"] == {"name_contains_any": ["$mft", "security"], "candidate_type": None}

    expect_error(m.inventory_archive_members_impl(cfg, str(archive), 10, False, candidate_type="pagefile"), "candidate_type")
    expect_error(m.inventory_archive_members_impl(cfg, str(archive), 10, False, member_offset=-1), "member_offset")
    expect_error(
        m.inventory_archive_members_impl(cfg, str(archive), 10, False, name_contains_any="mft"), "name_contains_any"
    )
    expect_error(m.inventory_archive_members_impl(cfg, str(archive), 10, False, member_offset=10_001), "member_offset")

    m.CONFIG = cfg
    envelope = m.inventory_archive_members(str(archive), 2, False, "evidence_v1", 0, None, "ntfs")
    assert envelope["status"] == "SUCCESS", envelope


def check_hayabusa_output_bound(m: types.ModuleType, cfg: Any, root: Path) -> None:
    """A timeline run that writes past MAX_HAYABUSA_OUTPUT_BYTES is killed (F-11)."""
    import dataclasses
    import subprocess

    flooder = (
        "import sys, time\n"
        "out = open(sys.argv[sys.argv.index('-o') + 1], 'wb')\n"
        "while True:\n"
        "    out.write(b'{\"RuleTitle\": \"x\"}\\n' * 4096); out.flush(); time.sleep(0.01)\n"
    )
    script = root / "flood_hayabusa.py"
    script.write_text(flooder, encoding="utf-8")
    python_cfg = dataclasses.replace(cfg, exe_path=Path(sys.executable))
    original = m.MAX_HAYABUSA_OUTPUT_BYTES
    m.MAX_HAYABUSA_OUTPUT_BYTES = 64 * 1024
    run_dir = root / "flood_run"
    try:
        m.run_hayabusa(python_cfg, [str(script), "-o", str(run_dir / "timeline.jsonl")], timeout=60, run_dir=run_dir, pins=m.UNPINNED_FOR_TESTS)
    except m.HayabusaOutputLimitError:
        pass
    else:
        raise AssertionError("the flooding run was not stopped")
    finally:
        m.MAX_HAYABUSA_OUTPUT_BYTES = original
    assert (run_dir / "timeline.jsonl").stat().st_size < 16 * 1024 * 1024
    sleeper = root / "sleep_hayabusa.py"
    sleeper.write_text("import time\ntime.sleep(60)\n", encoding="utf-8")
    try:
        m.run_hayabusa(python_cfg, [str(sleeper)], timeout=1, run_dir=root / "sleep_run", pins=m.UNPINNED_FOR_TESTS)
    except subprocess.TimeoutExpired:
        pass
    else:
        raise AssertionError("the sleeping run did not time out")


def check_output_limit(m: types.ModuleType, root: Path) -> None:
    """An explicit output_limit stops a tool once files under run_dir pass it."""
    tracked = root / "tracked"
    script = (
        "import sys,time; from pathlib import Path; p=Path(sys.argv[1]); "
        "a=p/'gone.csv'; a.write_text('A\\n1\\n'); "
        "t=p/'temporary.tmp'; t.write_text('temporary'); "
        "time.sleep(0.3); a.unlink(); t.unlink(); "
        "(p/'kept.csv').write_text('A\\n2\\n')"
    )
    result = m.run_static_tool(Path(sys.executable), ["-B", "-c", script, str(tracked)], tracked,
                               10, pins=m.UNPINNED_FOR_TESTS)
    assert result["observed_outputs"] == ["gone.csv", "kept.csv"], result
    parsed = m.read_csv_outputs(tracked, 10, observed_outputs=result["observed_outputs"])
    assert parsed["record_count"] == 1 and parsed["output_blocked"] == [{"name": "gone.csv", "state": "removed"}]
    script = "import sys, time\nwhile True:\n    sys.stdout.write('x' * 65536); sys.stdout.flush(); time.sleep(0.01)"
    small = m.run_static_tool(Path(sys.executable), ["-c", script], root / "limited", 30, output_limit=4096, pins=m.UNPINNED_FOR_TESTS)
    assert small["output_limited"] is True and small["timed_out"] is False, small["exit_code"]
    # A large output_limit for files does not let stdout grow past MAX_STATIC_OUTPUT_BYTES.
    original = m.MAX_STATIC_OUTPUT_BYTES
    m.MAX_STATIC_OUTPUT_BYTES = 4096
    try:
        noisy = m.run_static_tool(
            Path(sys.executable), ["-c", script], root / "noisy_stream", 30, output_limit=1024 * 1024 * 1024, pins=m.UNPINNED_FOR_TESTS
        )
    finally:
        m.MAX_STATIC_OUTPUT_BYTES = original
    assert noisy["output_limited"] is True and noisy["timed_out"] is False
    assert len(noisy["stdout"]) <= 4096
    # A CSV file may pass MAX_STATIC_OUTPUT_BYTES when output_limit allows it.
    writer = (
        "import pathlib, sys\n"
        "pathlib.Path(sys.argv[1], 'result.csv').write_bytes(b'x' * 8192)\n"
    )
    m.MAX_STATIC_OUTPUT_BYTES = 4096
    try:
        roomy = m.run_static_tool(
            Path(sys.executable), ["-c", writer, str(root / "roomy")], root / "roomy", 30, output_limit=65536, pins=m.UNPINNED_FOR_TESTS
        )
    finally:
        m.MAX_STATIC_OUTPUT_BYTES = original
    assert roomy["output_limited"] is False and roomy["exit_code"] == 0, roomy


def check_budget(m: types.ModuleType, cfg: Any, files: dict[str, Path]) -> None:
    """Large pages are trimmed at the tail and continue from the first trimmed row."""
    rows = [{"n": index, "text": "x" * 1000} for index in range(10)]
    data = {
        "status": "SUCCESS",
        "records": rows,
        "returned_record_count": 10,
        "matched_record_count": 30,
        "record_offset": 20,
        "next_record_offset": None,
        "unreachable_record_count": 0,
        "truncated": False,
        "warnings": ["Returned records were truncated at max_records=10."],
        "artifact_coverage": {"evtx": {"parse_status": "PARSED"}},
    }
    fitted = m.fit_page_to_budget(data, m.RECORDS, budget=3500)
    assert [row["n"] for row in fitted["records"]] == [0, 1, 2], fitted["records"]
    assert fitted["next_record_offset"] == 23 and fitted["returned_record_count"] == 3
    assert fitted["status"] == "DEGRADED" and fitted["response_size_limited"] is True
    assert "record_offset=23" in fitted["note"] and "max_records" not in fitted["note"]
    assert "fields and contains_any" in fitted["note"]
    assert fitted["artifact_coverage"]["evtx"]["parse_status"] == "PARSED_WITH_LIMITATIONS"
    assert data["records"] is rows and len(rows) == 10
    assert data["artifact_coverage"]["evtx"]["parse_status"] == "PARSED"

    # Near the offset ceiling the next page cannot be requested: report the rows as unreachable.
    edge = m.fit_page_to_budget(
        dict(
            data,
            record_offset=m.MAX_RECORD_OFFSET - 1,
            matched_record_count=m.MAX_RECORD_OFFSET + 9,
            warnings=["5 matching record(s) lie beyond the largest record_offset; narrow it."],
            unreachable_record_count=5,
        ),
        m.RECORDS,
        budget=3500,
    )
    assert edge["next_record_offset"] is None, edge["next_record_offset"]
    assert edge["unreachable_record_count"] == 7, edge["unreachable_record_count"]
    assert sum("lie beyond" in warning for warning in edge["warnings"]) == 1, edge["warnings"]
    # Trimming below the ceiling makes earlier unreachable rows reachable again.
    back = m.fit_page_to_budget(
        dict(data, record_offset=m.MAX_RECORD_OFFSET - 5, unreachable_record_count=5,
             matched_record_count=m.MAX_RECORD_OFFSET + 5,
             warnings=["5 matching record(s) lie beyond the largest record_offset; narrow it."]),
        m.RECORDS,
        budget=3500,
    )
    assert back["next_record_offset"] == m.MAX_RECORD_OFFSET - 2 and back["unreachable_record_count"] == 0
    assert not any("lie beyond" in warning for warning in back["warnings"]), back["warnings"]

    # One huge row is shortened instead of spilling the whole response.
    single = m.fit_records(dict(data, records=[{"ScriptBlockText": "y" * 200_000, "nested": [{"s": "z" * 9000}]}]))
    assert len(json.dumps(single["records"])) < 10_000, len(json.dumps(single["records"]))
    assert single["records"][0]["ScriptBlockText"].endswith("[TRUNCATED]")
    assert single["records"][0]["nested"][0]["s"].endswith("[TRUNCATED]")
    assert single["values_shortened"] is True and single["status"] == "DEGRADED"
    assert any(w.startswith(m.SHORTENED_PREFIX) for w in single["warnings"]), single["warnings"]
    # A wide row of moderate strings, or a long list, is cut to its leading fields.
    wide = m.fit_records(dict(data, records=[{f"c{i:03d}": "w" * 1500 for i in range(80)}, {"n": 1}]))
    assert len(json.dumps(wide["records"][0])) <= m.MAX_ROW_CHARS + 100
    assert wide["records"][0]["_omitted_field_count"] > 0 and "c000" in wide["records"][0]
    listy = m.fit_records(dict(data, records=[["v" * 20] * 3000]))
    assert len(json.dumps(listy["records"])) <= m.MAX_ROW_CHARS + 100
    assert listy["records"][0][-1].endswith("ITEMS TRUNCATED]")
    # A cell the CSV reader already cut is reported through shortened_record_indexes.
    csv_dir = files["zip"].parent / "csv-out"
    csv_dir.mkdir()
    (csv_dir / "out.csv").write_text(
        "Id,Payload\n1,short\n2," + "p" * 5000 + "\n", encoding="utf-8"
    )
    read = m.read_csv_outputs(csv_dir, 10)
    assert read["shortened_record_indexes"] == [1], read["shortened_record_indexes"]
    csv_cut = m.fit_records(dict(data, **read, warnings=[]))
    assert csv_cut["values_shortened"] is True and csv_cut["status"] == "DEGRADED"
    assert csv_cut["shortened_record_indexes"] == [1]
    assert csv_cut["artifact_coverage"]["evtx"]["parse_status"] == "PARSED_WITH_LIMITATIONS"
    projected = m.read_csv_outputs(csv_dir, 10, m.validate_row_selection(0, None, ["Id"]))
    assert projected["shortened_record_indexes"] == [], "a cut field that was not returned is not reported"
    # Evidence text that merely looks like a truncation mark is not a limitation.
    literal = m.fit_records(
        dict(data, records=[{"Message": "Argument list [TRUNCATED]", "_omitted_field_count": 3}], warnings=[])
    )
    assert "values_shortened" not in literal and literal["status"] == "SUCCESS", literal.get("warnings")
    # A long value in a row trimmed off the page is not reported for the returned rows.
    later = [{"n": i, "text": "x" * 1000} for i in range(60)] + [{"n": 60, "text": "L" * 5000}]
    paged = m.fit_records(dict(data, records=later, record_offset=0, warnings=[]))
    assert paged["response_size_limited"] is True and "values_shortened" not in paged
    # One large nested field keeps its leading members instead of vanishing.
    details = {f"k{i:02d}": "d" * 1500 for i in range(15)}
    nested_row = m.fit_records(dict(data, records=[{"RuleTitle": "t", "Details": details}], warnings=[]))
    kept_details = nested_row["records"][0]["Details"]
    assert "k00" in kept_details and kept_details["_omitted_field_count"] > 0, kept_details.keys()
    assert nested_row["records"][0]["RuleTitle"] == "t"
    assert "_omitted_field_count" not in nested_row["records"][0], "nothing was omitted at the top level"
    # A large object inside a list keeps its leading fields too.
    in_list = m.fit_records(dict(data, records=[{"RuleTitle": "t", "Events": [details]}], warnings=[]))
    event = in_list["records"][0]["Events"][0]
    assert isinstance(event, dict) and "k00" in event and event["_omitted_field_count"] > 0, event
    # A nested list cut to fit keeps its items: the count marker cannot push it over the limit.
    nested_list, _ = m.bound_row([["v" * 21] * 3000])
    assert len(nested_list) == 1 and len(nested_list[0]) > 700, (len(nested_list), len(nested_list[0]))
    assert nested_list[0][-1].endswith("ITEMS TRUNCATED]")
    assert len(json.dumps(nested_list)) <= m.MAX_ROW_CHARS
    plain = m.fit_records(dict(data, records=[{"n": 1}], warnings=[]))
    assert "values_shortened" not in plain and plain["status"] == "SUCCESS"
    assert m.fit_records({"error": "boom"}) == {"error": "boom"}

    def fake_hayabusa(config, args, *, run_dir=None, pins=None, observed_outputs=None):
        output = Path(args[args.index("-o") + 1])
        output.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            {"RuleTitle": "Logon Failure (Wrong Password)", "Level": "low", "Details": "d" * 2000, "n": n}
            for n in range(60)
        ]
        lines += [{"RuleTitle": "Service Installed", "Level": "high", "n": 60 + n} for n in range(2)]
        output.write_text("\n".join(json.dumps(row) for row in lines) + "\n", encoding="utf-8")
        return 0, "", ""

    original = m.run_hayabusa
    m.run_hayabusa = fake_hayabusa
    try:
        envelope = m.analyze_evtx_with_hayabusa(str(files["evtx"]), "low", 1000, response_format="evidence_v1")
        page = envelope["data"]
        assert page["response_size_limited"] is True and 0 < page["returned_record_count"] < 62, page["note"]
        assert page["next_record_offset"] == page["returned_record_count"]
        assert len(json.dumps(envelope)) < 60_000, len(json.dumps(envelope))
        assert page["rule_title_counts"] == [
            {"rule_title": "Logon Failure (Wrong Password)", "level": "low", "count": 60},
            {"rule_title": "Service Installed", "level": "high", "count": 2},
        ], page["rule_title_counts"]
        assert page["rule_title_count_complete"] is True and page["distinct_rule_title_count"] == 2
        rest = m.analyze_evtx_with_hayabusa(
            str(files["evtx"]), "low", 1000, response_format="evidence_v1",
            record_offset=page["next_record_offset"], fields=["n"],
        )
        assert rest["data"]["records"][0] == {"n": page["next_record_offset"]}
        assert rest["data"]["next_record_offset"] is None and "response_size_limited" not in rest["data"]
        filtered = m.analyze_evtx_with_hayabusa_impl(cfg, str(files["evtx"]), "low", 5, contains_any=["service"])
        assert filtered["rule_title_counts"] == [{"rule_title": "Service Installed", "level": "high", "count": 2}]
    finally:
        m.run_hayabusa = original

    def many_rules(config, args, *, run_dir=None, pins=None, observed_outputs=None):
        # 80 busy low-level rules and one rare critical rule: the critical one must be listed.
        output = Path(args[args.index("-o") + 1])
        output.parent.mkdir(parents=True, exist_ok=True)
        lines = [{"RuleTitle": f"Noisy rule {i:02d}", "Level": "low"} for i in range(80) for _ in range(3)]
        lines.append({"RuleTitle": "Security Log Cleared", "Level": "crit"})
        output.write_text("\n".join(json.dumps(row) for row in lines) + "\n", encoding="utf-8")
        return 0, "", ""

    m.run_hayabusa = many_rules
    try:
        crowded = m.analyze_evtx_with_hayabusa_impl(cfg, str(files["evtx"]), "low", 5)
    finally:
        m.run_hayabusa = original
    titles = [entry["rule_title"] for entry in crowded["rule_title_counts"]]
    assert "Security Log Cleared" in titles and len(titles) == 51, titles
    assert crowded["rule_title_count_complete"] is False and crowded["distinct_rule_title_count"] == 81
    assert crowded["severe_rule_titles_complete"] is True

    counter = m.RuleTitleCounter()
    for index in range(m.MAX_TRACKED_RULE_TITLES + 20):
        counter.add({"RuleTitle": f"Other {index}", "Level": "low"})
    for index in range(m.MAX_SEVERE_RULE_TITLES + 5):
        counter.add({"RuleTitle": f"Severe {index}", "Level": "high"})
    summary = counter.summary()
    # Late severe titles are still tracked after 1000 other titles; 5 do not fit the list.
    assert summary["untracked_rule_title_rows"] == 20
    assert summary["distinct_rule_title_count"] == m.MAX_TRACKED_RULE_TITLES + m.MAX_SEVERE_RULE_TITLES + 5
    assert 0 < summary["severe_rule_titles_listed"] <= m.MAX_SEVERE_RULE_TITLES
    assert len(json.dumps(summary["rule_title_counts"])) <= m.MAX_RULE_TITLE_COUNTS_CHARS
    # The size cap drops other levels before high and critical ones, but keeps the busiest few.
    other_levels = [entry for entry in summary["rule_title_counts"] if entry["level"] != "high"]
    assert len(other_levels) == m.PROTECTED_BUSIEST_TITLES, len(other_levels)
    # Among the busiest few, a high-count critical title outlives long low-level ones.
    busy = m.RuleTitleCounter()
    for _ in range(50):
        busy.add({"RuleTitle": "Security Log Cleared", "Level": "crit"})
    for index in range(9):
        for _ in range(10):
            busy.add({"RuleTitle": f"{index}" + "\u65e5" * 250, "Level": "low"})
    fitted = busy.summary()["rule_title_counts"]
    assert fitted[0]["rule_title"] == "Security Log Cleared", [entry["level"] for entry in fitted]
    assert len(json.dumps(fitted)) <= m.MAX_RULE_TITLE_COUNTS_CHARS

    long_titles = m.RuleTitleCounter()
    for index in range(300):
        long_titles.add({"RuleTitle": f"{index:03d}" + "T" * 297, "Level": "crit"})
    capped = long_titles.summary()
    assert len(json.dumps(capped["rule_title_counts"])) <= m.MAX_RULE_TITLE_COUNTS_CHARS
    assert capped["severe_rule_titles_complete"] is False and capped["distinct_rule_title_count"] == 300
    assert summary["severe_rule_titles_complete"] is False and summary["rule_title_count_complete"] is False
    assert any(warning.startswith("rule_title_counts lists 51 of 81") for warning in crowded["warnings"])

    archive = files["zip"].parent / "wide.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        for index in range(400):
            handle.writestr(f"C/Windows/Prefetch/{'A' * 60}{index:04d}.EXE-11111111.pf", b"SCCA")
    inventory = m.inventory_archive_members(str(archive), 1000, False, "evidence_v1")["data"]
    assert inventory["response_size_limited"] is True and inventory["member_count"] == 400
    assert inventory["next_member_offset"] == inventory["returned_member_count"] < 400
    assert "member_offset=" in inventory["note"]
    assert "name_contains_any and candidate_type" in inventory["note"] and "fields" not in inventory["note"]

    folder = files["zip"].parent / "wide-folder"
    folder.mkdir()
    for index in range(300):
        (folder / f"{'B' * 80}{index:04d}.txt").write_bytes(b"x")
    listing = m.inventory_evidence_path(str(folder), False, False, 5000, response_format="evidence_v1")["data"]
    assert listing["response_size_limited"] is True and listing["discovered_file_count"] == 300
    assert listing["next_file_offset"] == listing["returned_file_count"] < 300
    assert "file_offset=" in listing["note"]
    following = m.inventory_evidence_path(
        str(folder), False, False, 5000, file_offset=listing["next_file_offset"], response_format="evidence_v1"
    )["data"]
    assert following["files"][0]["relative_path"].endswith(f"{listing['next_file_offset']:04d}.txt")
    narrow = m.inventory_evidence_path_impl(cfg, str(folder), False, False, 10, 0, ["0299"])
    assert narrow["matched_file_count"] == 1 and narrow["discovered_file_count"] == 300
    assert narrow["files"][0]["relative_path"].endswith("0299.txt") and narrow["next_file_offset"] is None
    assert listing["extension_counts"] == {".txt": listing["returned_file_count"]}
    assert listing["returned_total_bytes"] == listing["returned_file_count"]
    hashed_page = m.fit_files(
        {
            "status": "DEGRADED",
            "files": [{"relative_path": "a" * 300, "extension": ".bin", "size_bytes": 4, "sha256": "f" * 64}]
            * 200,
            "file_offset": 0,
            "matched_file_count": 400,
            "returned_file_count": 200,
            "warnings": ["SHA-256 hashing stopped at the 1-byte safety budget.", "Skipped 1 symbolic-link entries."],
        }
    )
    assert hashed_page["response_size_limited"] is True
    assert not any(w.startswith("SHA-256") for w in hashed_page["warnings"]), hashed_page["warnings"]
    mixed = m.fit_files(
        {
            "status": "DEGRADED",
            "files": [{"relative_path": "b" * 300, "extension": ".bin", "size_bytes": 4, "sha256": None}]
            + [{"relative_path": "a" * 300, "extension": ".bin", "size_bytes": 4, "sha256": "f" * 64}] * 199,
            "file_offset": 0,
            "matched_file_count": 400,
            "returned_file_count": 200,
            "warnings": ["SHA-256 could not be computed for 5 readable files."],
        }
    )
    assert [w for w in mixed["warnings"] if w.startswith("SHA-256")] == [
        "SHA-256 is missing for 1 returned file(s) (hashing budget or read errors)."
    ], mixed["warnings"]
    assert any(w.startswith("Skipped 1 symbolic") for w in hashed_page["warnings"])
    nested = folder / "sub dir"
    nested.mkdir()
    (nested / "Security.evtx").write_bytes(b"x")
    for term in ("sub dir/security", "sub dir\\security"):
        hit = m.inventory_evidence_path_impl(cfg, str(folder), True, False, 10, 0, [term])
        assert hit["matched_file_count"] == 1, (term, hit["matched_file_count"])


def main() -> None:
    t = load_tools_test()
    m = t.load_module()
    check_validation(m)
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir).resolve()
        check_readers(m, root)
        check_output_limit(m, root)
        cfg, files = t.make_fixture(m, root)
        check_hayabusa_output_bound(m, cfg, root)
        original_config = m.CONFIG
        try:
            m.CONFIG = cfg
            check_eztools(m, t, cfg, files)
            check_hayabusa(m, cfg, files)
            check_inventory(m, cfg, files)
            check_budget(m, cfg, files)
        finally:
            m.CONFIG = original_config
    print("artifact-forensic selection tests passed.")


if __name__ == "__main__":
    main()

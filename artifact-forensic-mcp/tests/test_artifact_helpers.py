"""Unit tests for artifact-forensic MCP. No real Hayabusa scan is performed."""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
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
    spec = importlib.util.spec_from_file_location("artifact_forensic_server_test", MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def expect_value_error(function, *args) -> None:
    try:
        function(*args)
    except ValueError:
        return
    raise AssertionError(f"expected ValueError from {function.__name__}")


def write_minimal_pe(path: Path) -> None:
    image = bytearray(0x400)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", image, 0x84, 0x8664, 1, 1_700_000_000, 0, 0, 0xF0, 0x22)
    optional_offset = 0x98
    struct.pack_into("<H", image, optional_offset, 0x20B)
    struct.pack_into("<I", image, optional_offset + 16, 0x1000)
    struct.pack_into("<Q", image, optional_offset + 24, 0x140000000)
    struct.pack_into("<I", image, optional_offset + 56, 0x2000)
    struct.pack_into("<I", image, optional_offset + 60, 0x200)
    struct.pack_into("<H", image, optional_offset + 68, 3)
    section_offset = optional_offset + 0xF0
    image[section_offset:section_offset + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", image, section_offset + 8, 0x100, 0x1000, 0x100, 0x200)
    struct.pack_into("<I", image, section_offset + 36, 0x60000020)
    payload = b"MyIRTeam harmless PE fixture string\x00"
    image[0x200:0x200 + len(payload)] = payload
    path.write_bytes(image)


def write_overlapping_section_pe(path: Path, size: int, sections: int = 96, step: int = 4096) -> None:
    """A PE whose sections each claim (nearly) the whole file (F-11: 96x entropy work).

    With ``step`` > 0 every section has a distinct range, so none can reuse another's result.
    """
    write_minimal_pe(path)
    image = bytearray(path.read_bytes()) + bytes(range(256)) * ((size - 0x400) // 256)
    struct.pack_into("<H", image, 0x86, sections)
    section_offset = 0x98 + 0xF0
    for index in range(sections):
        entry = section_offset + 40 * index
        image[entry:entry + 8] = b".s%02d\x00\x00\x00" % index
        raw_size = len(image) - step * (index + 1) if step else len(image)
        struct.pack_into("<IIII", image, entry + 8, raw_size, 0x1000, raw_size, 0)
    path.write_bytes(image)


def check_overlapping_sections_bounded(m, cfg, evidence: Path) -> None:
    import time

    pe_file = evidence / "overlap.exe"
    write_overlapping_section_pe(pe_file, 4 * 1024 * 1024)
    started = time.perf_counter()
    own_cfg = m.Config(evidence_roots=(evidence.resolve(),), work_dir=cfg.work_dir)
    inspection = m.inspect_binary_file_impl(own_cfg, str(pe_file), False, 5)
    elapsed = time.perf_counter() - started
    pe = inspection["pe"]
    assert pe["section_count"] == 96
    entropies = [section["entropy"] for section in pe["sections"]]
    # The budget is twice the file size: two near-whole-file ranges, then none.
    assert entropies[:2] != [None, None] and entropies.count(None) == 94, entropies[:3]
    observations = pe["structural_observations"]
    assert "section_entropy_budget_exceeded" in observations
    assert "section_entropy_not_computed:.s95" in observations
    # Unbounded, 96 sections x 4 MiB took minutes; bounded, it is about two passes.
    assert elapsed < 30, elapsed

    # Identical ranges are read once and every section still gets its entropy.
    same = evidence / "same_ranges.exe"
    write_overlapping_section_pe(same, 4 * 1024 * 1024, step=0)
    same_pe = m.inspect_binary_file_impl(own_cfg, str(same), False, 5)["pe"]
    assert all(section["entropy"] is not None for section in same_pe["sections"])
    assert "section_entropy_budget_exceeded" not in same_pe["structural_observations"]


def main() -> None:
    m = _load_module()
    assert "myirteam-core" in m.mcp.instructions

    assert m._resolve("evidence") == (m.PROJECT_ROOT / "evidence").resolve()
    # server.py and artifact_forensic.config must agree on the project root.
    assert m.PROJECT_ROOT.resolve() == sys.modules["artifact_forensic.config"].PROJECT_ROOT.resolve()
    assert m.decode_output("測試".encode("utf-16")) == "測試"
    assert m.decode_output(b"hello") == "hello"
    assert m.parse_hayabusa_version("Hayabusa v3.10.0 - Independence Day Release") == "3.10.0"
    assert m.parse_hayabusa_version("unrelated") is None

    assert m.validate_min_level("HIGH") == "high"
    assert m.validate_max_records(1) == 1
    assert m.validate_max_records(m.MAX_RECORDS_LIMIT) == m.MAX_RECORDS_LIMIT
    expect_value_error(m.validate_min_level, "unknown")
    expect_value_error(m.validate_max_records, 0)
    expect_value_error(m.validate_max_records, m.MAX_RECORDS_LIMIT + 1)
    assert m.normalize_archive_member("ANON\\NTFS\\MFT_Dump.bin") == "ANON/NTFS/MFT_Dump.bin"
    for unsafe_member in (
        "../escape.bin",
        "/absolute.bin",
        "C:/drive.bin",
        "ANON//double.bin",
        "ANON/./dot.bin",
        "ANON/file:stream",
        "ANON/NUL.txt",
    ):
        expect_value_error(m.normalize_archive_member, unsafe_member)

    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir).resolve()
        evidence = root / "evidence"
        evidence.mkdir()
        evtx = evidence / "Security.evtx"
        evtx.write_bytes(b"mock")
        other = evidence / "notes.txt"
        other.write_text("not evtx", encoding="utf-8")
        prefetch = evidence / "TESTAPP.EXE-12345678.pf"
        prefetch.write_bytes(b"mock-prefetch")
        archive = evidence / "triage.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as handle:
            handle.writestr("ANON/NTFS/MFT_Dump.bin", b"FILE" + b"\x00" * 60)
            handle.writestr("ANON/EVTX/Security.evtx", b"ElfFile\x00mock")
        unsafe_archive = evidence / "unsafe.zip"
        with zipfile.ZipFile(unsafe_archive, "w", zipfile.ZIP_DEFLATED) as handle:
            handle.writestr("../escape.bin", b"unsafe")
        oversized_archive = evidence / "oversized.zip"
        with zipfile.ZipFile(oversized_archive, "w", zipfile.ZIP_STORED) as handle:
            handle.writestr("ANON/NTFS/MFT_Dump.bin", b"X" * 2048)
        empty = evidence / "empty"
        empty.mkdir()
        outside = root / "outside.evtx"
        outside.write_bytes(b"mock")
        # One folder per tool: the folder rules refuse unknown files next to them.
        haya_dir, capa_dir, yara_dir = root / "hayabusa", root / "capa", root / "yara"
        for folder in (haya_dir, capa_dir, yara_dir):
            folder.mkdir()
        exe = haya_dir / "hayabusa.exe"
        exe.write_bytes(b"fake-hayabusa")
        digest = hashlib.sha256(b"fake-hayabusa").hexdigest()
        capa_exe = capa_dir / "capa.exe"
        capa_exe.write_bytes(b"fake-capa")
        capa_digest = hashlib.sha256(b"fake-capa").hexdigest()
        yara_exe = yara_dir / "yara64.exe"
        yara_exe.write_bytes(b"fake-yara")
        yara_digest = hashlib.sha256(b"fake-yara").hexdigest()
        yarax_exe = yara_dir / "yr.exe"
        yarax_exe.write_bytes(b"fake-yarax")
        yarax_digest = hashlib.sha256(b"fake-yarax").hexdigest()
        ez_dir = root / "ez"
        ez_dir.mkdir()
        pecmd_exe = ez_dir / "PECmd.exe"
        pecmd_exe.write_bytes(b"fake-pecmd")
        pecmd_digest = hashlib.sha256(b"fake-pecmd").hexdigest()
        mftecmd_exe = ez_dir / "MFTECmd.exe"
        mftecmd_exe.write_bytes(b"fake-mftecmd")
        mftecmd_digest = hashlib.sha256(b"fake-mftecmd").hexdigest()
        recmd_exe = ez_dir / "RECmd.exe"
        recmd_exe.write_bytes(b"fake-recmd")
        recmd_digest = hashlib.sha256(b"fake-recmd").hexdigest()
        recmd_profiles = root / "recmd-profiles"
        recmd_profiles.mkdir()
        system_aseps_profile = recmd_profiles / "SystemASEPs.reb"
        system_aseps_profile.write_text(
            "Description: Anonymous source-only unit-test profile\n",
            encoding="utf-8",
        )
        system_aseps_digest = hashlib.sha256(
            system_aseps_profile.read_bytes()
        ).hexdigest()
        rules_root = root / "rules"
        rules_root.mkdir()
        rule_file = rules_root / "test.yar"
        rule_file.write_text("rule test { condition: true }", encoding="utf-8")
        (haya_dir / "encoded_rules.yml").write_bytes(b"rules")
        (haya_dir / "rules_config_files.txt").write_bytes(b"rules-config")
        companions = {
            "encoded_rules.yml": hashlib.sha256(b"rules").hexdigest(),
            "rules_config_files.txt": hashlib.sha256(b"rules-config").hexdigest(),
        }
        cfg = m.Config(
            exe_path=exe,
            evidence_roots=(evidence,),
            work_dir=root / "work",
            expected_sha256=digest,
            hayabusa_companion_sha256=companions,
            timeout=30,
            capa_exe_path=capa_exe,
            capa_expected_sha256=capa_digest,
            yara_exe_path=yara_exe,
            yara_expected_sha256=yara_digest,
            yarax_exe_path=yarax_exe,
            yarax_expected_sha256=yarax_digest,
            pecmd_exe_path=pecmd_exe,
            pecmd_expected_sha256=pecmd_digest,
            mftecmd_exe_path=mftecmd_exe,
            mftecmd_expected_sha256=mftecmd_digest,
            recmd_exe_path=recmd_exe,
            recmd_expected_sha256=recmd_digest,
            pecmd_expected_tree_sha256=m.unheld_tree_digest(ez_dir),
            mftecmd_expected_tree_sha256=m.unheld_tree_digest(ez_dir),
            recmd_expected_tree_sha256=m.unheld_tree_digest(ez_dir),
            rule_roots=(rules_root,),
            static_timeout=30,
            max_file_bytes=1024,
            max_archive_bytes=1024 * 1024,
            max_archive_member_bytes=1024,
        )

        assert m.is_under_roots(evtx, cfg.evidence_roots)
        assert not m.is_under_roots(outside, cfg.evidence_roots)
        assert m.validate_input_path(str(evtx), cfg) == (evtx.resolve(), "file")
        assert m.validate_input_path(str(evidence), cfg) == (evidence.resolve(), "directory")
        expect_value_error(m.validate_input_path, str(other), cfg)
        expect_value_error(m.validate_input_path, str(empty), cfg)
        expect_value_error(m.validate_input_path, str(outside), cfg)
        expect_value_error(m.validate_input_path, str(evtx), m.Config(exe_path=exe))
        assert m.validate_artifact_file(str(other), cfg) == other.resolve()
        assert m.validate_evidence_path(str(evidence), cfg) == evidence.resolve()
        expect_value_error(m.validate_artifact_file, str(outside), cfg)
        assert m.validate_rule_files(str(rule_file), cfg) == [rule_file.resolve()]
        assert m.validate_rule_files(str(rules_root), cfg) == [rule_file.resolve()]
        expect_value_error(m.validate_rule_files, str(outside), cfg)

        inventory = m.inventory_evidence_path_impl(cfg, str(evidence), True, True, 2)
        assert inventory["discovered_file_count"] == 6
        assert inventory["returned_file_count"] == 2
        assert inventory["truncated"] is True
        assert inventory["status"] == "DEGRADED"
        assert all(row["sha256"] for row in inventory["files"])
        # Candidate counts cover every discovered file, and artifact candidates are
        # listed first, so truncating the file list cannot hide an artifact type.
        assert inventory["artifact_candidate_counts"] == {"evtx": 1, "prefetch": 1}, inventory
        assert inventory["artifact_coverage"]["amcache"]["collection_status"] == "NOT_OBSERVED"
        assert sorted(row["relative_path"] for row in inventory["files"]) == [
            "Security.evtx",
            "TESTAPP.EXE-12345678.pf",
        ], inventory["files"]
        # Entries that were never examined leave absence undetermined.
        incomplete = sys.modules["artifact_forensic.inventory"]._folder_artifact_coverage({"evtx": 1}, True)
        assert incomplete["evtx"]["collection_status"] == "PRESENT"
        assert incomplete["amcache"]["collection_status"] == "NOT_DETERMINED"

        full_inventory = m.inventory_evidence_path_impl(cfg, str(evidence), True, True, 1000)
        assert full_inventory["truncated"] is False
        assert full_inventory["artifact_candidate_counts"] == {"evtx": 1, "prefetch": 1}, full_inventory
        assert full_inventory["artifact_coverage"]["evtx"]["collection_status"] == "PRESENT"
        assert full_inventory["artifact_coverage"]["prefetch"]["candidate_count"] == 1
        assert full_inventory["artifact_coverage"]["amcache"]["collection_status"] == "NOT_OBSERVED"
        by_name = {row["relative_path"]: row for row in full_inventory["files"]}
        assert by_name["Security.evtx"]["candidate_artifact_types"] == ["evtx"]
        assert by_name["notes.txt"]["candidate_artifact_types"] == []

        archive_inventory = m.inventory_archive_members_impl(cfg, str(archive), 100, True)
        assert archive_inventory["status"] == "SUCCESS"
        assert archive_inventory["member_count"] == 2
        assert archive_inventory["artifact_candidate_counts"] == {"evtx": 1, "ntfs": 1}
        assert archive_inventory["artifact_coverage"]["evtx"]["collection_status"] == "PRESENT"
        assert archive_inventory["artifact_coverage"]["ntfs"]["parse_eligible_count"] == 1
        assert archive_inventory["artifact_coverage"]["amcache"]["collection_status"] == "NOT_OBSERVED"
        assert archive_inventory["input"]["sha256_before"] == archive_inventory["input"]["sha256_after"]
        mft_rows = [
            row
            for row in archive_inventory["members"]
            if row["member_path"].endswith("MFT_Dump.bin")
        ]
        assert len(mft_rows) == 1 and mft_rows[0]["candidate_artifact_types"] == ["ntfs"]

        unsafe_inventory = m.inventory_archive_members_impl(
            cfg, str(unsafe_archive), 100, True
        )
        assert unsafe_inventory["status"] == "DEGRADED"
        assert unsafe_inventory["unsafe_member_count"] == 1
        oversized_inventory = m.inventory_archive_members_impl(
            cfg, str(oversized_archive), 100, True
        )
        assert oversized_inventory["status"] == "DEGRADED"
        assert oversized_inventory["oversized_member_count"] == 1
        assert oversized_inventory["members"][0]["parse_eligible"] is False

        pe_file = evidence / "fixture.exe"
        write_minimal_pe(pe_file)
        enrichment_archive = evidence / "enrichment.zip"
        with zipfile.ZipFile(enrichment_archive, "w", zipfile.ZIP_DEFLATED) as handle:
            handle.write(pe_file, "ANON/Files/fixture.exe")
            handle.writestr("ANON/EVTX/Security.evtx", b"ElfFile\x00mock")
            handle.writestr("ANON/Registry/SYSTEM", b"regf" + b"\x00" * 60)
            handle.writestr("ANON/Registry/SYSTEM.LOG1", b"HvLE" + b"\x00" * 60)
            handle.writestr("ANON/Registry/SYSTEM.LOG2", b"HvLE" + b"\x00" * 60)
            handle.writestr("ANON/Registry/UNRELATED.LOG1", b"not-a-companion")
        enrichment_inventory = m.inventory_archive_members_impl(
            cfg, str(enrichment_archive), 100, True
        )
        assert enrichment_inventory["artifact_candidate_counts"]["executable"] == 1
        assert enrichment_inventory["artifact_candidate_counts"]["registry_log"] == 3
        inspection = m.inspect_binary_file_impl(cfg, str(pe_file), True, 20)
        check_overlapping_sections_bounded(m, cfg, evidence)
        assert inspection["status"] == "SUCCESS"
        assert inspection["detected_format"] == "windows_pe"
        assert inspection["pe"]["machine"] == "x64"
        assert inspection["pe"]["entrypoint_section"] == ".text"
        assert inspection["pe"]["overlay_size"] > 0
        assert inspection["input"]["hashes"]["sha256"] == inspection["input"]["sha256_after"]
        assert any(
            "MyIRTeam harmless PE fixture" in row["value"]
            for row in inspection["string_summary"]["strings"]
        )

        sidecar = evidence / "fixture.exe.sha256"
        sidecar.write_text(inspection["input"]["hashes"]["sha256"] + "\n", encoding="utf-8")
        verified = m.verify_sha256_manifest_impl(cfg, str(sidecar), 10)
        assert verified["status"] == "SUCCESS"
        assert verified["status_counts"]["MATCH"] == 1

        # deep-analysis discovers a ZIP sidecar with a non-recursive inventory of
        # the ZIP's parent directory, then verifies the ZIP against it.
        sidecar_case = evidence / "sidecar_case"
        sidecar_case.mkdir()
        case_archive = sidecar_case / "triage.zip"
        case_archive.write_bytes(archive.read_bytes())
        case_sidecar = sidecar_case / "triage.zip.sha256"
        case_sidecar.write_text(m.sha256_file(case_archive) + "\n", encoding="utf-8")
        (sidecar_case / "nested").mkdir()
        (sidecar_case / "nested" / "triage.zip.sha256").write_text("0" * 64 + "\n", encoding="utf-8")
        parent_inventory = m.inventory_evidence_path_impl(cfg, str(sidecar_case), False, False, 1000)
        parent_paths = {row["relative_path"] for row in parent_inventory["files"]}
        assert parent_inventory["status"] == "SUCCESS"
        assert parent_paths == {"triage.zip", "triage.zip.sha256"}
        assert parent_inventory["truncated"] is False
        assert all(row["sha256"] is None for row in parent_inventory["files"])
        case_verified = m.verify_sha256_manifest_impl(cfg, str(case_sidecar), 10)
        assert case_verified["status"] == "SUCCESS"
        assert case_verified["status_counts"]["MATCH"] == 1
        assert case_verified["truncated"] is False
        assert case_verified["manifest"]["invalid_lines"] == []
        assert all(
            case_verified["status_counts"][status] == 0
            for status in ("MISMATCH", "MISSING", "INVALID", "SKIPPED")
        )
        assert case_verified["results"][0]["resolved_path"] == str(case_archive.resolve())
        case_archive.write_bytes(archive.read_bytes() + b"tampered")
        tampered = m.verify_sha256_manifest_impl(cfg, str(case_sidecar), 10)
        assert tampered["status"] == "DEGRADED"
        assert tampered["status_counts"]["MISMATCH"] == 1

        utf16_sidecar = evidence / "fixture.exe.utf16.sha256"
        utf16_sidecar.write_text(
            inspection["input"]["hashes"]["sha256"] + " *fixture.exe\n",
            encoding="utf-16",
        )
        utf16_verified = m.verify_sha256_manifest_impl(cfg, str(utf16_sidecar), 10)
        assert utf16_verified["status_counts"]["MATCH"] == 1

        mixed_manifest = evidence / "mixed.sha256"
        mixed_manifest.write_text(
            "0" * 64 + " *fixture.exe\n"
            + inspection["input"]["hashes"]["sha256"] + " *missing.bin\n"
            + inspection["input"]["hashes"]["sha256"] + " *..\\outside.evtx\n",
            encoding="utf-8",
        )
        mixed = m.verify_sha256_manifest_impl(cfg, str(mixed_manifest), 10)
        assert mixed["status"] == "DEGRADED"
        assert mixed["status_counts"]["MISMATCH"] == 1
        assert mixed["status_counts"]["MISSING"] == 1
        assert mixed["status_counts"]["INVALID"] == 1

        # Windows-style separators resolve on every platform; on POSIX a file whose
        # name really contains a backslash is still verified by its literal name.
        (evidence / "sub").mkdir()
        (evidence / "sub" / "nested.bin").write_bytes(b"nested")
        nested_sha = hashlib.sha256(b"nested").hexdigest()
        lines = nested_sha + " *sub\\nested.bin\n"
        if os.sep == "/":
            (evidence / "odd\\name.bin").write_bytes(b"odd")
            lines += hashlib.sha256(b"odd").hexdigest() + " *odd\\name.bin\n"
        separators = evidence / "separators.sha256"
        separators.write_text(lines, encoding="utf-8")
        separated = m.verify_sha256_manifest_impl(cfg, str(separators), 10)
        assert separated["status_counts"]["MATCH"] == len(lines.splitlines()), separated

        integrity = m.integrity_status(cfg)
        assert integrity["status"] == "SUCCESS" and integrity["verified"] is True
        mismatch = m.integrity_status(
            m.Config(exe_path=exe, evidence_roots=(evidence,), expected_sha256="0" * 64)
        )
        assert mismatch["status"] == "FAILED"
        assert m.select_yara_backend(cfg, "auto")[0] == "yara_x"
        cfg_without_yarax_pin = m.Config(
            exe_path=exe,
            evidence_roots=(evidence,),
            expected_sha256=digest,
            yara_exe_path=yara_exe,
            yara_expected_sha256=yara_digest,
            yarax_exe_path=yarax_exe,
            yarax_expected_sha256=None,
        )
        assert m.select_yara_backend(cfg_without_yarax_pin, "auto")[0] == "yara"

        capa_document = {
            "meta": {
                "version": "7.1.0",
                "sample": {"hashes": {"sha256": "abc"}},
                "analysis": {"format": "pe", "os": "windows", "arch": "amd64"},
            },
            "rules": {
                "cap-a": {
                    "meta": {
                        "name": "create process",
                        "namespace": "host-interaction/process/create",
                        "att&ck": ["Execution::Command and Scripting Interpreter [T1059]"],
                    },
                    "matches": {"0x401000": {}},
                },
                "cap-b": {
                    "meta": {"name": "connect TCP", "namespace": "communication/tcp"},
                    "matches": [1, 2],
                },
            },
        }
        shaped_capa = m.shape_capa_document(capa_document, 1)
        assert shaped_capa["capability_count"] == 2
        assert shaped_capa["returned_capability_count"] == 1
        assert shaped_capa["truncated"] is True
        assert shaped_capa["capa_result_meta"]["format"] == "pe"

        shaped_yarax = m.shape_yarax_document(
            {
                "path": str(other),
                "rules": [
                    {"identifier": "rule_a", "namespace": "default", "tags": ["test"]},
                    {"identifier": "rule_b", "metadata": {"author": "analyst"}},
                ],
            },
            1,
        )
        assert shaped_yarax["match_count"] == 2
        assert shaped_yarax["returned_match_count"] == 1
        assert shaped_yarax["truncated"] is True
        actual_shape = m.shape_yarax_document(
            {
                "version": "1.19.0",
                "matches": [
                    {
                        "rule": "actual_rule",
                        "file": str(other),
                        "meta": {"purpose": "test"},
                        "tags": [],
                    }
                ],
            },
            10,
        )
        assert actual_shape["match_count"] == 1
        assert actual_shape["matches"][0]["identifier"] == "actual_rule"

        seen_args: list[list[str]] = []

        def fake_run(_cfg, args, *, timeout=None, run_dir=None, pins=None, observed_outputs=None):
            seen_args.append(list(args))
            if args == ["help"]:
                return 0, "Hayabusa v3.10.0 - Test", ""
            output = Path(args[args.index("-o") + 1])
            output.parent.mkdir(parents=True, exist_ok=True)
            rows = [
                {"Timestamp": "2026-01-01T00:00:00Z", "Level": "high", "RuleTitle": "Lead A"},
                {"Timestamp": "2026-01-01T00:01:00Z", "Level": "medium", "RuleTitle": "Lead B"},
                {"Timestamp": "2026-01-01T00:02:00Z", "Level": "low", "RuleTitle": "Lead C"},
            ]
            with open(output, "w", encoding="utf-8") as handle:
                for row in rows:
                    handle.write(json.dumps(row) + "\n")
                handle.write("not-json\n")
            return 0, "", ""

        original_run = m.run_hayabusa
        original_static_run = m.run_static_tool
        original_config = m.CONFIG
        original_rec_cmd_batch_dir = m.DEFAULT_RECMD_BATCH_DIR
        original_rec_cmd_profiles = m.RECMD_PROFILES
        m.run_hayabusa = fake_run
        m.DEFAULT_RECMD_BATCH_DIR = recmd_profiles
        m.RECMD_PROFILES = {
            **m.RECMD_PROFILES,
            "system_aseps": ("SystemASEPs.reb", system_aseps_digest),
        }

        static_args: list[tuple[str, list[str]]] = []
        registry_companion_observations: list[tuple[bool, bool]] = []

        def fake_static_run(path, args, run_dir, timeout, **_kwargs):
            static_args.append((path.name, list(args)))
            if path.name == "PECmd.exe":
                run_dir.mkdir(parents=True, exist_ok=False)
                (run_dir / "result.csv").write_text(
                    "ExecutableName,RunCount,LastRun\nTESTAPP.EXE,3,2026-07-21 01:02:03\n",
                    encoding="utf-8",
                )
                return {
                    "exit_code": 0,
                    "stdout": "",
                    "stderr": "",
                    "timed_out": False,
                    "output_limited": False,
                }
            if path.name == "MFTECmd.exe":
                run_dir.mkdir(parents=True, exist_ok=False)
                (run_dir / "result.csv").write_text(
                    "EntryNumber,InUse,FileName\n42,True,ANON-FILE.txt\n",
                    encoding="utf-8",
                )
                return {
                    "exit_code": 0,
                    "stdout": "",
                    "stderr": "",
                    "timed_out": False,
                    "output_limited": False,
                }
            if path.name == "RECmd.exe":
                source_hive = Path(args[1])
                assert source_hive.name == "hive.dat", source_hive
                registry_companion_observations.append(
                    (
                        (source_hive.parent / f"{source_hive.name}.LOG1").is_file(),
                        (source_hive.parent / f"{source_hive.name}.LOG2").is_file(),
                    )
                )
                run_dir.mkdir(parents=True, exist_ok=False)
                (run_dir / "result.csv").write_text(
                    f"HivePath,Hive,KeyPath,ValueName\n{source_hive},SYSTEM,ControlSet001\\Services,AnonValue\n",
                    encoding="utf-8",
                )
                return {
                    "exit_code": 0,
                    "stdout": "",
                    "stderr": "",
                    "timed_out": False,
                    "output_limited": False,
                }
            if path.name == "capa.exe":
                return {
                    "exit_code": 0,
                    "stdout": json.dumps(capa_document),
                    "stderr": "packed-file limitation",
                    "timed_out": False,
                    "output_limited": False,
                }
            if path.name == "yr.exe":
                return {
                    "exit_code": 0,
                    "stdout": json.dumps(
                        {"path": str(other), "rules": [{"identifier": "yarax_hit"}]}
                    ),
                    "stderr": "",
                    "timed_out": False,
                    "output_limited": False,
                }
            return {
                "exit_code": 0,
                "stdout": f"default:test [] [] {other}\n",
                "stderr": "",
                "timed_out": False,
                "output_limited": False,
            }

        m.run_static_tool = fake_static_run
        m.CONFIG = cfg
        try:
            info = m.get_artifact_forensic_info_impl(cfg)
            assert info["analyzers"]["hayabusa"]["version"] == "3.10.0"
            assert info["analysis_mode"] == "offline_artifacts_only"
            assert info["limits"]["live_analysis_exposed"] is False
            assert info["limits"]["sample_execution_exposed"] is False
            assert info["analyzers"]["pecmd"]["available"] is True

            ez_result = m.parse_windows_artifact_with_eztools_impl(
                cfg, str(prefetch), "prefetch", "dfir", 10
            )
            assert ez_result["status"] == "SUCCESS"
            assert ez_result["artifact_type"] == "prefetch"
            assert ez_result["record_count"] == 1
            assert ez_result["records"][0]["ExecutableName"] == "TESTAPP.EXE"
            assert ez_result["input"]["sha256_before"] == ez_result["input"]["sha256_after"]
            assert static_args[-1][0] == "PECmd.exe"
            assert static_args[-1][1][:3] == ["-f", str(prefetch.resolve()), "-q"]

            archive_result = m.parse_archive_member_with_eztools_impl(
                cfg,
                str(archive),
                "ANON/NTFS/MFT_Dump.bin",
                "ntfs",
                "dfir",
                10,
            )
            assert archive_result["status"] == "SUCCESS", archive_result
            assert archive_result["artifact_type"] == "ntfs"
            assert archive_result["record_count"] == 1
            assert archive_result["records"][0]["EntryNumber"] == "42"
            assert archive_result["input"]["member_path"] == "ANON/NTFS/MFT_Dump.bin"
            assert archive_result["input"]["archive_sha256_before"] == archive_result["input"]["archive_sha256_after"]
            assert archive_result["input"]["member_sha256_before"] == archive_result["input"]["member_sha256_after"]
            assert archive_result["provenance"]["analyzed_copy"] is True
            assert archive_result["provenance"]["source_member"] == "ANON/NTFS/MFT_Dump.bin"
            assert static_args[-1][0] == "MFTECmd.exe"
            assert Path(static_args[-1][1][1]).name == "MFT_Dump.bin"
            assert "internal work directory" not in json.dumps(archive_result)
            assert not cfg.work_dir.exists() or not any(cfg.work_dir.iterdir())

            registry_result = m.parse_archive_member_with_eztools_impl(
                cfg,
                str(enrichment_archive),
                "ANON/Registry/SYSTEM",
                "registry",
                "system_aseps",
                10,
                [
                    "ANON/Registry/SYSTEM.LOG1",
                    "ANON/Registry/SYSTEM.LOG2",
                ],
            )
            assert registry_result["status"] == "SUCCESS", registry_result
            assert registry_result["record_count"] == 1
            assert registry_result["records"][0]["HivePath"] == (
                f"{enrichment_archive.resolve()}::ANON/Registry/SYSTEM"
            ), registry_result["records"]
            assert registry_result["registry_transaction_logs_requested"] is True
            assert registry_result["registry_transaction_logs_applied"] is False
            assert registry_result["provenance"]["registry_transaction_logs_applied"] is False
            assert registry_result["provenance"]["analyzed_copy_sha256"] == (
                registry_result["input"]["member_sha256_before"]
            )
            assert [
                row["path"] for row in registry_result["input"]["transaction_logs"]
            ] == [
                f"{enrichment_archive.resolve()}::ANON/Registry/SYSTEM.LOG1",
                f"{enrichment_archive.resolve()}::ANON/Registry/SYSTEM.LOG2",
            ]
            assert [
                row["path"] for row in registry_result["provenance"]["transaction_logs"]
            ] == [
                f"{enrichment_archive.resolve()}::ANON/Registry/SYSTEM.LOG1",
                f"{enrichment_archive.resolve()}::ANON/Registry/SYSTEM.LOG2",
            ]
            assert str(cfg.work_dir) not in json.dumps(registry_result)
            assert "internal work directory" not in json.dumps(registry_result)
            assert "--nl" not in static_args[-1][1]
            assert registry_result["artifact_coverage"]["registry"]["parse_status"] == "PARSED"
            assert registry_result["artifact_coverage"]["registry"]["companion_member_count"] == 2
            assert registry_companion_observations[-1] == (True, True)
            assert [
                row["member_path"] for row in registry_result["input"]["companion_members"]
            ] == ["ANON/Registry/SYSTEM.LOG1", "ANON/Registry/SYSTEM.LOG2"]
            assert all(
                row["member_sha256"] for row in registry_result["input"]["companion_members"]
            )
            assert not cfg.work_dir.exists() or not any(cfg.work_dir.iterdir())

            invalid_companion = m.parse_archive_member_with_eztools_impl(
                cfg,
                str(enrichment_archive),
                "ANON/Registry/SYSTEM",
                "registry",
                "dfir",
                10,
                ["ANON/Registry/UNRELATED.LOG1"],
            )
            assert "error" in invalid_companion
            assert "same-directory .LOG1/.LOG2" in invalid_companion["error"]

            wrong_type_companion = m.parse_archive_member_with_eztools_impl(
                cfg,
                str(enrichment_archive),
                "ANON/EVTX/Security.evtx",
                "evtx",
                "dfir",
                10,
                ["ANON/Registry/SYSTEM.LOG1"],
            )
            assert "error" in wrong_type_companion
            assert "artifact_type=registry" in wrong_type_companion["error"]

            unsafe_result = m.parse_archive_member_with_eztools_impl(
                cfg, str(unsafe_archive), "../escape.bin", "ntfs", "dfir", 10
            )
            assert "error" in unsafe_result and "unsafe" in unsafe_result["error"]

            oversized_result = m.parse_archive_member_with_eztools_impl(
                cfg,
                str(oversized_archive),
                "ANON/NTFS/MFT_Dump.bin",
                "ntfs",
                "dfir",
                10,
            )
            assert "error" in oversized_result
            assert "ARTIFACT_MAX_ARCHIVE_MEMBER_BYTES" in oversized_result["error"]

            ez_envelope = m.parse_windows_artifact_with_eztools(
                str(prefetch),
                "prefetch",
                response_format="evidence_v1",
            )
            assert ez_envelope["tool"] == "artifact-forensic/parse_windows_artifact_with_eztools"
            assert ez_envelope["target"]["type"] == "artifact_file"

            inventory_envelope = m.inventory_evidence_path(
                str(evidence), max_files=2, response_format="evidence_v1"
            )
            assert inventory_envelope["tool"] == "artifact-forensic/inventory_evidence_path"
            assert inventory_envelope["status"] == "DEGRADED"

            archive_inventory_envelope = m.inventory_archive_members(
                str(archive), max_members=100, response_format="evidence_v1"
            )
            assert archive_inventory_envelope["tool"] == "artifact-forensic/inventory_archive_members"
            assert archive_inventory_envelope["target"]["type"] == "artifact_archive"

            archive_parse_envelope = m.parse_archive_member_with_eztools(
                str(archive),
                "ANON/NTFS/MFT_Dump.bin",
                "ntfs",
                max_records=10,
                response_format="evidence_v1",
            )
            assert archive_parse_envelope["tool"] == "artifact-forensic/parse_archive_member_with_eztools"
            assert archive_parse_envelope["target"]["type"] == "archive_member"
            assert archive_parse_envelope["data"]["record_count"] == 1

            inspect_member = m.inspect_archive_member_binary_impl(
                cfg,
                str(enrichment_archive),
                "ANON/Files/fixture.exe",
                True,
                20,
            )
            assert inspect_member["detected_format"] == "windows_pe", inspect_member
            assert inspect_member["input"]["member_sha256_before"] == inspect_member["input"]["member_sha256_after"]
            assert inspect_member["provenance"]["analyzed_copy"] is True
            assert inspect_member["artifact_coverage"]["file"]["parse_status"] == "PARSED"

            inspect_member_envelope = m.inspect_archive_member_binary(
                str(enrichment_archive),
                "ANON/Files/fixture.exe",
                max_strings=20,
                response_format="evidence_v1",
            )
            assert inspect_member_envelope["tool"] == "artifact-forensic/inspect_archive_member_binary"
            assert inspect_member_envelope["target"]["type"] == "archive_member"

            inspection_envelope = m.inspect_binary_file(
                str(pe_file), max_strings=20, response_format="evidence_v1"
            )
            assert inspection_envelope["tool"] == "artifact-forensic/inspect_binary_file"
            assert inspection_envelope["data"]["detected_format"] == "windows_pe"

            manifest_envelope = m.verify_sha256_manifest(
                str(sidecar), response_format="evidence_v1"
            )
            assert manifest_envelope["tool"] == "artifact-forensic/verify_sha256_manifest"
            assert manifest_envelope["data"]["status_counts"]["MATCH"] == 1

            result = m.analyze_evtx_with_hayabusa_impl(cfg, str(evtx), "medium", 2)
            assert result["record_count"] == 3
            assert result["returned_record_count"] == 2
            assert result["truncated"] is True
            assert result["status"] == "DEGRADED"
            assert len(result["parse_errors"]) == 1
            assert "leads" in result["disclaimer"]
            analysis_args = seen_args[-1]
            assert analysis_args[0] == "json-timeline"
            assert "-f" in analysis_args and "-l" not in analysis_args
            assert "-L" in analysis_args and "standard" in analysis_args
            assert "-A" in analysis_args
            assert "-n" not in analysis_args
            assert "-D" not in analysis_args
            assert "-u" not in analysis_args
            assert result["provenance"]["rule_channel_filter"] == "disabled"
            assert result["provenance"]["evidence_digest"] == hashlib.sha256(b"mock").hexdigest()
            assert result["provenance"]["analyzer_sha256"] == digest
            assert not cfg.work_dir.exists() or not any(cfg.work_dir.iterdir())

            archive_hayabusa = m.analyze_evtx_archive_member_with_hayabusa_impl(
                cfg,
                str(enrichment_archive),
                "ANON/EVTX/Security.evtx",
                "medium",
                2,
            )
            assert archive_hayabusa["record_count"] == 3, archive_hayabusa
            assert archive_hayabusa["provenance"]["analyzed_copy"] is True
            assert archive_hayabusa["provenance"]["evidence_digest"] == archive_hayabusa["input"]["member_sha256_before"]
            assert archive_hayabusa["input"]["archive_sha256_before"] == archive_hayabusa["input"]["archive_sha256_after"]
            assert archive_hayabusa["artifact_coverage"]["evtx"]["parse_status"] == "PARSED_WITH_LIMITATIONS"

            archive_hayabusa_envelope = m.analyze_evtx_archive_member_with_hayabusa(
                str(enrichment_archive),
                "ANON/EVTX/Security.evtx",
                max_records=2,
                response_format="evidence_v1",
            )
            assert archive_hayabusa_envelope["tool"] == "artifact-forensic/analyze_evtx_archive_member_with_hayabusa"
            assert archive_hayabusa_envelope["target"]["type"] == "archive_member"

            with legacy_switch(None):
                refused = m.analyze_evtx_with_hayabusa(
                    str(evtx), max_records=2, response_format="legacy"
                )
                assert refused["data"]["code"] == "LEGACY_RESPONSE_FORMAT_DISABLED"
            with legacy_switch("on"):
                legacy = m.analyze_evtx_with_hayabusa(
                    str(evtx),
                    max_records=2,
                    response_format="legacy",
                )
            assert legacy["record_count"] == 3 and "evidence_id" not in legacy
            envelope = m.analyze_evtx_with_hayabusa(
                str(evtx), max_records=2
            )
            assert envelope["schema_version"] == "1.0"
            assert envelope["tool"] == "artifact-forensic/analyze_evtx_with_hayabusa"
            assert envelope["target"]["type"] == "artifact_file"
            assert envelope["status"] == "DEGRADED"
            assert envelope["data"]["record_count"] == 3
            assert envelope["limitations"]

            info_envelope = m.get_artifact_forensic_info()
            assert info_envelope["tool"] == "artifact-forensic/get_artifact_forensic_info"
            assert info_envelope["target"]["type"] == "project_contract"

            capa_result = m.analyze_file_with_capa_impl(cfg, str(other), 1)
            assert capa_result["capability_count"] == 2
            assert capa_result["returned_capability_count"] == 1
            assert capa_result["status"] == "DEGRADED"
            assert capa_result["input"]["sha256_before"] == capa_result["input"]["sha256_after"]
            assert static_args[-1][1][:3] == ["-j", "--color", "never"]

            archive_capa = m.analyze_archive_member_with_capa_impl(
                cfg,
                str(enrichment_archive),
                "ANON/Files/fixture.exe",
                1,
            )
            assert archive_capa["capability_count"] == 2, archive_capa
            assert archive_capa["provenance"]["analyzed_copy"] is True
            assert archive_capa["input"]["archive_sha256_before"] == archive_capa["input"]["archive_sha256_after"]

            archive_capa_envelope = m.analyze_archive_member_with_capa(
                str(enrichment_archive),
                "ANON/Files/fixture.exe",
                max_capabilities=1,
                response_format="evidence_v1",
            )
            assert archive_capa_envelope["tool"] == "artifact-forensic/analyze_archive_member_with_capa"

            capa_envelope = m.analyze_file_with_capa(
                str(other), max_capabilities=1, response_format="evidence_v1"
            )
            assert capa_envelope["tool"] == "artifact-forensic/analyze_file_with_capa"
            assert capa_envelope["target"]["type"] == "artifact_file"
            assert capa_envelope["limitations"]

            yarax_result = m.scan_file_with_yara_impl(
                cfg, str(other), str(rule_file), "auto", 10
            )
            assert yarax_result["backend"] == "yara_x"
            assert yarax_result["match_count"] == 1
            assert static_args[-1][1][0] == "scan"
            assert "--output-format" in static_args[-1][1]
            assert "--no-mmap" in static_args[-1][1]

            archive_yara = m.scan_archive_member_with_yara_impl(
                cfg,
                str(enrichment_archive),
                "ANON/Files/fixture.exe",
                str(rule_file),
                "auto",
                10,
            )
            assert archive_yara["backend"] == "yara_x", archive_yara
            assert archive_yara["match_count"] == 1
            assert archive_yara["input"]["member_sha256_before"] == archive_yara["input"]["member_sha256_after"]

            archive_yara_envelope = m.scan_archive_member_with_yara(
                str(enrichment_archive),
                "ANON/Files/fixture.exe",
                str(rule_file),
                response_format="evidence_v1",
            )
            assert archive_yara_envelope["tool"] == "artifact-forensic/scan_archive_member_with_yara"
            assert archive_yara_envelope["target"]["type"] == "archive_member"

            yara_result = m.scan_file_with_yara_impl(
                cfg, str(other), str(rule_file), "yara", 10
            )
            assert yara_result["backend"] == "yara"
            assert yara_result["match_count"] == 1
            assert "-l" in static_args[-1][1] and "-s" not in static_args[-1][1]

            yara_envelope = m.scan_file_with_yara(
                str(other),
                str(rule_file),
                backend="yara",
                response_format="evidence_v1",
            )
            assert yara_envelope["tool"] == "artifact-forensic/scan_file_with_yara"
            assert yara_envelope["status"] == "SUCCESS"
        finally:
            m.run_hayabusa = original_run
            m.run_static_tool = original_static_run
            m.CONFIG = original_config
            m.DEFAULT_RECMD_BATCH_DIR = original_rec_cmd_batch_dir
            m.RECMD_PROFILES = original_rec_cmd_profiles

    with tempfile.TemporaryDirectory() as temp_dir:
        source = Path(temp_dir) / "timeline.jsonl"
        source.write_text('{"a":1}\n[1,2]\n', encoding="utf-8")
        parsed = m.read_jsonl(source, 10)
        assert parsed["record_count"] == 1
        assert parsed["returned_record_count"] == 1
        assert len(parsed["parse_errors"]) == 1

    print("artifact-forensic helper tests passed.")


if __name__ == "__main__":
    main()

"""Safe runtime smoke test for the bundled YARA-X CLI and MCP integration."""
from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
import struct
import sys
import tempfile
import types
import zipfile


MCP_ROOT = Path(__file__).resolve().parent.parent
PROJECT_ROOT = MCP_ROOT.parent
MODULE_PATH = MCP_ROOT / "server.py"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def write_minimal_mft(path: Path) -> None:
    """Write one synthetic 1 KiB NTFS FILE record with a resident filename."""
    record = bytearray(1024)
    record[:4] = b"FILE"
    struct.pack_into("<HH", record, 0x04, 0x30, 3)
    struct.pack_into("<HH", record, 0x10, 1, 1)
    struct.pack_into("<H", record, 0x14, 0x38)
    struct.pack_into("<H", record, 0x16, 0x0001)
    struct.pack_into("<I", record, 0x1C, len(record))
    struct.pack_into("<H", record, 0x28, 3)
    struct.pack_into("<I", record, 0x2C, 42)

    update_sequence = 0xA55A
    struct.pack_into("<HHH", record, 0x30, update_sequence, 0, 0)

    standard_offset = 0x38
    standard_length = 0x60
    struct.pack_into(
        "<IIBBHHH",
        record,
        standard_offset,
        0x10,
        standard_length,
        0,
        0,
        0,
        0,
        1,
    )
    struct.pack_into("<IHBB", record, standard_offset + 0x10, 72, 0x18, 0, 0)
    filetime = 132537600000000000
    for index in range(4):
        struct.pack_into("<Q", record, standard_offset + 0x18 + index * 8, filetime)

    filename = "ANON-FILE.txt".encode("utf-16le")
    filename_content_length = 66 + len(filename)
    filename_length = (24 + filename_content_length + 7) & ~7
    filename_offset = standard_offset + standard_length
    struct.pack_into(
        "<IIBBHHH",
        record,
        filename_offset,
        0x30,
        filename_length,
        0,
        0,
        0,
        0,
        2,
    )
    struct.pack_into(
        "<IHBB",
        record,
        filename_offset + 0x10,
        filename_content_length,
        0x18,
        1,
        0,
    )
    content_offset = filename_offset + 0x18
    struct.pack_into("<Q", record, content_offset, 5 | (1 << 48))
    for index in range(4):
        struct.pack_into("<Q", record, content_offset + 8 + index * 8, filetime)
    struct.pack_into("<QQII", record, content_offset + 40, 0, 0, 0x20, 0)
    record[content_offset + 64] = len(filename) // 2
    record[content_offset + 65] = 1
    record[content_offset + 66:content_offset + 66 + len(filename)] = filename

    end_offset = filename_offset + filename_length
    struct.pack_into("<I", record, end_offset, 0xFFFFFFFF)
    struct.pack_into("<I", record, 0x18, end_offset + 4)
    struct.pack_into("<H", record, 510, update_sequence)
    struct.pack_into("<H", record, 1022, update_sequence)
    path.write_bytes(record)


def load_server():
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
    spec = importlib.util.spec_from_file_location("artifact_forensic_e2e", MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def main() -> None:
    server = load_server()
    required_tools = {
        "hayabusa": server.DEFAULT_HAYABUSA_EXE,
        "capa": server.DEFAULT_CAPA_EXE,
        "yara_x": server.DEFAULT_YARAX_EXE,
        "evtxecmd": server.DEFAULT_EVTXECMD_EXE,
        "pecmd": server.DEFAULT_PECMD_EXE,
        "amcacheparser": server.DEFAULT_AMCACHEPARSER_EXE,
        "recmd": server.DEFAULT_RECMD_EXE,
        "mftecmd": server.DEFAULT_MFTECMD_EXE,
    }
    missing = [name for name, path in required_tools.items() if not path.is_file()]
    if missing:
        print(
            "SKIP: optional external tools are not installed: "
            + ", ".join(sorted(missing))
        )
        return
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_root = Path(temp_dir).resolve()
        sidecar_target = temp_root / "evidence.bin"
        sidecar_target.write_bytes(b"MyIRTeam chain-of-custody fixture\n")
        sidecar_digest = hashlib.sha256(sidecar_target.read_bytes()).hexdigest()
        sidecar = temp_root / "evidence.bin.sha256"
        sidecar.write_text(sidecar_digest + "\n", encoding="utf-8")
        mft_file = temp_root / "MFT_Dump.bin"
        write_minimal_mft(mft_file)
        triage_zip = temp_root / "synthetic-triage.zip"
        with zipfile.ZipFile(triage_zip, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.write(mft_file, "ANON/NTFS/MFT_Dump.bin")
            archive.write(FIXTURES / "sample.txt", "ANON/Files/sample.txt")
        cfg = server.Config(
            exe_path=server.DEFAULT_HAYABUSA_EXE,
            expected_sha256=server.BUNDLED_HAYABUSA_SHA256,
            hayabusa_companion_sha256=dict(server.BUNDLED_HAYABUSA_COMPANION_SHA256),
            evidence_roots=(
                FIXTURES.resolve(),
                temp_root,
                server.DEFAULT_YARAX_EXE.parent.resolve(),
            ),
            work_dir=temp_root / "work",
            capa_exe_path=server.DEFAULT_CAPA_EXE,
            capa_expected_sha256=server.BUNDLED_CAPA_SHA256,
            yarax_exe_path=server.DEFAULT_YARAX_EXE,
            yarax_expected_sha256=server.BUNDLED_YARAX_SHA256,
            evtxecmd_exe_path=server.DEFAULT_EVTXECMD_EXE,
            evtxecmd_expected_sha256=server.BUNDLED_EVTXECMD_SHA256,
            evtxecmd_expected_tree_sha256=server.BUNDLED_EZTOOLS_TREE_SHA256["EvtxECmd"],
            pecmd_exe_path=server.DEFAULT_PECMD_EXE,
            pecmd_expected_sha256=server.BUNDLED_PECMD_SHA256,
            pecmd_expected_tree_sha256=server.BUNDLED_EZTOOLS_TREE_SHA256["PECmd"],
            amcacheparser_exe_path=server.DEFAULT_AMCACHEPARSER_EXE,
            amcacheparser_expected_sha256=server.BUNDLED_AMCACHEPARSER_SHA256,
            amcacheparser_expected_tree_sha256=server.BUNDLED_EZTOOLS_TREE_SHA256["AmcacheParser"],
            recmd_exe_path=server.DEFAULT_RECMD_EXE,
            recmd_expected_sha256=server.BUNDLED_RECMD_SHA256,
            recmd_expected_tree_sha256=server.BUNDLED_EZTOOLS_TREE_SHA256["RECmd"],
            mftecmd_exe_path=server.DEFAULT_MFTECMD_EXE,
            mftecmd_expected_sha256=server.BUNDLED_MFTECMD_SHA256,
            mftecmd_expected_tree_sha256=server.BUNDLED_EZTOOLS_TREE_SHA256["MFTECmd"],
            rule_roots=(FIXTURES.resolve(),),
            static_timeout=30,
            max_file_bytes=256 * 1024 * 1024,
        )
        result = server.scan_file_with_yara_impl(
            cfg,
            str(FIXTURES / "sample.txt"),
            str(FIXTURES / "myirteam_fixture.yar"),
            "auto",
            10,
        )
        info = server.get_artifact_forensic_info_impl(cfg)
        inspection = server.inspect_binary_file_impl(
            cfg,
            str(server.DEFAULT_YARAX_EXE),
            include_strings=False,
            max_strings=10,
        )
        verification = server.verify_sha256_manifest_impl(cfg, str(sidecar), 10)
        archive_inventory = server.inventory_archive_members_impl(
            cfg, str(triage_zip), 100, True
        )
        archive_parse = server.parse_archive_member_with_eztools_impl(
            cfg,
            str(triage_zip),
            "ANON/NTFS/MFT_Dump.bin",
            "ntfs",
            "dfir",
            10,
        )
        archive_yara = server.scan_archive_member_with_yara_impl(
            cfg,
            str(triage_zip),
            "ANON/Files/sample.txt",
            str(FIXTURES / "myirteam_fixture.yar"),
            "auto",
            10,
        )
    assert "error" not in result, result
    assert result["backend"] == "yara_x", result
    assert result["match_count"] == 1, result
    assert result["matches"][0]["identifier"] == "MyIRTeam_Static_Fixture", result
    assert result["input"]["sha256_before"] == result["input"]["sha256_after"]
    assert info["analyzers"]["hayabusa"]["version"] == "3.10.0", info
    assert info["analyzers"]["capa"]["version"] == "7.1.0", info
    assert info["analyzers"]["yara_x"]["version"] == "1.19.0", info
    assert info["analyzers"]["yara_x"]["integrity"]["verified"] is True
    for analyzer, label in (
        ("evtxecmd", "EvtxECmd"),
        ("pecmd", "PECmd"),
        ("amcacheparser", "AmcacheParser"),
        ("recmd", "RECmd"),
        ("mftecmd", "MFTECmd"),
    ):
        row = info["analyzers"][analyzer]
        assert row["version"] == server.BUNDLED_EZTOOLS_VERSIONS[label], info
        assert row["tested_version"] == server.BUNDLED_EZTOOLS_VERSIONS[label], info
        assert row["tested_build"] is True, info
        assert row["integrity"]["verified"] is True
    assert info["limits"]["sample_execution_exposed"] is False
    assert inspection["detected_format"] == "windows_pe", inspection
    assert inspection["pe"]["is_pe"] is True, inspection
    assert inspection["input"]["hashes"]["sha256"] == server.BUNDLED_YARAX_SHA256
    assert verification["status_counts"]["MATCH"] == 1, verification
    assert archive_inventory["artifact_candidate_counts"]["ntfs"] == 1, archive_inventory
    assert "error" not in archive_parse, archive_parse
    assert archive_parse["record_count"] >= 1, archive_parse
    assert archive_parse["input"]["archive_sha256_before"] == archive_parse["input"]["archive_sha256_after"]
    assert archive_parse["input"]["member_sha256_before"] == archive_parse["input"]["member_sha256_after"]
    assert archive_parse["provenance"]["analyzed_copy"] is True
    assert "error" not in archive_yara, archive_yara
    assert archive_yara["backend"] == "yara_x", archive_yara
    assert archive_yara["match_count"] == 1, archive_yara
    assert archive_yara["input"]["archive_sha256_before"] == archive_yara["input"]["archive_sha256_after"]
    assert archive_yara["input"]["member_sha256_before"] == archive_yara["input"]["member_sha256_after"]
    assert archive_yara["provenance"]["analyzed_copy"] is True
    print(
        "artifact-forensic integrity, PE, sidecar, YARA-X, ZIP-member YARA-X, and MFTECmd "
        "e2e smoke test passed."
    )


if __name__ == "__main__":
    main()

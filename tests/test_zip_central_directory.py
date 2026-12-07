"""GHSA-gxv7-28pj-jx52: a ZIP declaring huge numbers of members is refused before zipfile parses it.

1. The reporter's construction (empty central-directory entries plus ZIP64 end
   records), scaled to 300,000 members, is refused by every evidence ZIP entry
   point while peak Python allocation stays small. Unguarded, zipfile builds
   one ZipInfo per entry first.
2. Valid ZIPs still open with the right member list: plain, with an archive
   comment, with prepended data, and ZIP64 with more than 65,535 members.
3. The guard module is identical in ir_collect and artifact_forensic.
"""

from __future__ import annotations

from pathlib import Path
import struct
import sys
import tempfile
import tracemalloc
import zipfile

ROOT = Path(__file__).resolve().parent.parent
for package_dir in ("ir-collect-mcp", "artifact-forensic-mcp"):
    sys.path.insert(0, str(ROOT / package_dir))

from artifact_forensic import zipguard as af_zipguard  # noqa: E402
from artifact_forensic.archive import extract_archive_member_copies  # noqa: E402
from artifact_forensic.config import Config as ArtifactConfig  # noqa: E402
from artifact_forensic.inventory import inventory_archive_members_impl  # noqa: E402
from ir_collect import zipguard as ir_zipguard  # noqa: E402
from ir_collect.layout import classify_zip_layout  # noqa: E402
from ir_collect.workspace import _safe_extract_zip  # noqa: E402

CRAFTED_MEMBERS = 300_000
# Unguarded, 300,000 ZipInfo objects cost well over 100 MB; the guard needs a
# few kilobytes. The bound leaves room for interpreter noise.
MAX_PEAK_BYTES = 16 * 1024 * 1024


def build_crafted(path: Path, count: int) -> None:
    """The reporter's construction: empty central-directory entries, ZIP64 end records."""
    directory = bytearray()
    for index in range(count):
        name = (b"%06d" % index)[:6]
        directory += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, 20, 20, 0, 0, 0, 0, 0, 0, 0, len(name), 0, 0, 0, 0, 0x20, 0,
        ) + name
    zip64_end = struct.pack("<IQHHIIQQQQ", 0x06064B50, 44, 20, 20, 0, 0, count, count, len(directory), 0)
    locator = struct.pack("<IIQI", 0x07064B50, 0, len(directory), 1)
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    path.write_bytes(bytes(directory) + zip64_end + locator + end)


def peak_of(call) -> tuple[object, int]:
    tracemalloc.start()
    try:
        result = call()
    except Exception as exc:  # noqa: BLE001 - the refusal itself is the result here
        result = exc
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return result, peak


def check_crafted_refused(root: Path) -> None:
    crafted = root / "evidence" / "crafted.zip"
    crafted.parent.mkdir()
    build_crafted(crafted, CRAFTED_MEMBERS)

    layout, peak = peak_of(lambda: classify_zip_layout(crafted))
    assert isinstance(layout, dict) and layout["scan_errors"], layout
    assert "refused before reading its central directory" in layout["scan_errors"][0], layout
    assert peak < MAX_PEAK_BYTES, ("classify_zip_layout", peak)

    refused, peak = peak_of(lambda: _safe_extract_zip(crafted, root / "out"))
    assert isinstance(refused, ValueError), refused
    assert "refused before reading its central directory" in str(refused)
    assert peak < MAX_PEAK_BYTES, ("_safe_extract_zip", peak)

    cfg = ArtifactConfig(evidence_roots=(crafted.parent.resolve(),), work_dir=root / "work")
    inventory, peak = peak_of(lambda: inventory_archive_members_impl(cfg, str(crafted)))
    assert isinstance(inventory, dict) and "refused before reading" in inventory.get("error", ""), inventory
    assert peak < MAX_PEAK_BYTES, ("inventory_archive_members", peak)

    member, peak = peak_of(lambda: extract_archive_member_copies(cfg, crafted, "000001"))
    assert isinstance(member, ValueError) and "refused before reading" in str(member), member
    assert peak < MAX_PEAK_BYTES, ("extract_archive_member_copies", peak)


def check_valid_archives(root: Path) -> None:
    plain = root / "plain.zip"
    with zipfile.ZipFile(plain, "w") as archive:
        for index in range(30):
            archive.writestr(f"dir/file{index}.txt", "x" * index)
        archive.comment = b"collector comment"
    many = root / "many.zip"
    with zipfile.ZipFile(many, "w") as archive:
        for index in range(70_000):  # past 65,535: ZIP64 end records
            archive.writestr(f"m/{index}", b"")
    prepended = root / "prepended.zip"
    prepended.write_bytes(b"MZ stub " * 1000 + many.read_bytes())

    for guard in (ir_zipguard, af_zipguard):
        for path, expected in ((plain, 30), (many, 70_000), (prepended, 70_000)):
            with guard.open_bounded_zip(path, max_members=100_000) as archive:
                names = archive.namelist()
            with zipfile.ZipFile(path) as reference:
                assert names == reference.namelist(), path
            assert len(names) == expected, (path, len(names))
        with guard.open_bounded_zip(plain, max_members=100) as archive:
            assert archive.read("dir/file3.txt") == b"xxx", "members stay readable"
        try:
            with guard.open_bounded_zip(many, max_members=69_999):
                raise AssertionError("a ZIP64 archive over the member limit must be refused")
        except ValueError as exc:
            assert "more than 69999" in str(exc)
        try:
            with guard.open_bounded_zip(many, max_members=100_000, max_directory_bytes=200_000):
                raise AssertionError("an oversized central directory must be refused")
        except ValueError as exc:
            assert "central directory is" in str(exc)


def main() -> None:
    first = (ROOT / "ir-collect-mcp" / "ir_collect" / "zipguard.py").read_bytes()
    second = (ROOT / "artifact-forensic-mcp" / "artifact_forensic" / "zipguard.py").read_bytes()
    assert first == second, "the two zipguard copies must stay identical"
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        check_crafted_refused(root)
        check_valid_archives(root)
    print("ZIP central-directory bound tests passed.")


if __name__ == "__main__":
    main()

"""ZIP members named with backslashes read the same on Windows and on Linux.

IR_Collect collection ZIPs up to v0.33.0 (and other Windows ZIP writers) store
``JumpLists\\x.lnk`` and the folder entry ``JumpLists\\``. ``zipfile`` turns
``\\`` into ``/`` only on Windows, so every reader goes through zipnames.py.

1. The name rule itself, on plain strings, for both package copies (this is the
   main proof on Windows, where ``zipfile`` already rewrites the names).
2. A ZIP whose stored names hold backslashes extracts into the nested layout,
   its folder entries are folders, and the layout scan and the inventory agree.
   A name that ends with a backslash and has content is a file on every OS.
3. Traversal, absolute, drive, and UNC names written with backslashes are
   refused by extraction and marked unsafe by the inventory.
4. The two zipnames.py copies are identical.
"""

from __future__ import annotations

from pathlib import Path
import struct
import sys
import tempfile
import zipfile
import zlib

ROOT = Path(__file__).resolve().parent.parent
for package_dir in ("ir-collect-mcp", "artifact-forensic-mcp"):
    sys.path.insert(0, str(ROOT / package_dir))

from artifact_forensic import zipnames as af_zipnames  # noqa: E402
from artifact_forensic.archive import extract_archive_member_copies  # noqa: E402
from artifact_forensic.config import Config as ArtifactConfig  # noqa: E402
from artifact_forensic.hive_copy import remove_private_dir  # noqa: E402
from artifact_forensic.inventory import inventory_archive_members_impl  # noqa: E402
from artifact_forensic.paths import validate_zip_member_info  # noqa: E402
from ir_collect import zipnames as ir_zipnames  # noqa: E402
from ir_collect.layout import classify_zip_layout  # noqa: E402
from ir_collect.workspace import _safe_extract_zip  # noqa: E402

BS = chr(92)  # a backslash, spelled so no shell or editor can collapse it
PLACEHOLDER = "|"

# (stored name with "|" for a backslash, content); None marks a folder entry.
NESTED_MEMBERS: tuple[tuple[str, bytes | None], ...] = (
    ("collection_coverage.json", b"{}"),
    ("JumpLists|", None),
    ("JumpLists|a.automaticDestinations-ms", b"jump"),
    ("EventLogs|", None),
    ("EventLogs|Security.evtx", b"ElfFile-mock"),
    ("Deep|Empty|", None),
    ("notes|", b"linux file name"),
)
UNSAFE_NAMES = (
    "a|..|..|outside.txt",
    "..|outside.txt",
    "C:|outside.txt",
    "||host|data|outside.txt",
    "|outside.txt",
)


def raw(name: str) -> str:
    return name.replace(PLACEHOLDER, BS)


def build_backslash_zip(path: Path, members: tuple[tuple[str, bytes | None], ...]) -> None:
    """Write a ZIP whose stored names hold real backslashes, on any OS.

    ``zipfile`` on Windows writes ``/`` for ``\\``, so the names are written with
    a placeholder and patched afterwards; each patch has the same length.
    """
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as archive:
        for name, content in members:
            archive.writestr(zipfile.ZipInfo(name), content or b"")
    data = path.read_bytes()
    for name, _ in members:
        data = data.replace(name.encode("ascii"), raw(name).encode("ascii"))
    path.write_bytes(data)
    with zipfile.ZipFile(path) as archive:
        stored = [info.orig_filename for info in archive.infolist()]
    assert stored == [raw(name) for name, _ in members], stored


def check_name_rule() -> None:
    cases = (
        # (stored name, file size, expected name, expected folder)
        (f"JumpLists{BS}x.lnk", 4, "JumpLists/x.lnk", False),
        (f"JumpLists{BS}", 0, "JumpLists/", True),
        ("JumpLists/", 0, "JumpLists/", True),
        ("JumpLists/", 7, "JumpLists/", True),
        (f"a{BS}b/c{BS}d.txt", 1, "a/b/c/d.txt", False),
        (f"notes{BS}", 3, f"notes{BS}", False),
        (f"dir{BS}notes{BS}", 3, f"dir{BS}notes{BS}", False),
        # Reading "\" as "/" here would create "..": the stored name stays.
        (f"a{BS}..{BS}..{BS}outside", 1, f"a{BS}..{BS}..{BS}outside", False),
        (f"..{BS}x", 1, f"..{BS}x", False),
        (f"a{BS}..{BS}", 0, f"a{BS}..{BS}", True),
        # ".." was already a segment: the "/" reading adds nothing new.
        (f"../a{BS}b", 1, "../a/b", False),
        (f"C:{BS}x", 1, "C:/x", False),
        (f"{BS}{BS}server{BS}x", 1, "//server/x", False),
        (f"{BS}x", 1, "/x", False),
        ("plain.txt", 1, "plain.txt", False),
        ("..data", 1, "..data", False),
    )
    for module in (ir_zipnames, af_zipnames):
        for stored, size, expected_name, expected_folder in cases:
            folder = module.zip_name_is_directory(stored, size)
            assert folder is expected_folder, (module.__name__, stored, size, folder)
            name = module.normalize_zip_name(stored, folder)
            assert name == expected_name, (module.__name__, stored, name)


def member_info(stored: str, size: int) -> zipfile.ZipInfo:
    """A ZipInfo as ``zipfile`` builds it on this OS from a stored name."""
    info = zipfile.ZipInfo(stored)
    info.orig_filename = stored
    info.file_size = size
    return info


def check_zip_member_name() -> None:
    """``zip_member_name`` reads the stored name, not the Windows-rewritten one."""
    for module in (ir_zipnames, af_zipnames):
        info = member_info(f"EventLogs{BS}Security.evtx", 10)
        assert module.zip_member_name(info) == ("EventLogs/Security.evtx", False)
        # zipfile shows "notes/" on Windows and "notes\" on Linux; the answer is the same.
        assert module.zip_member_name(member_info(f"notes{BS}", 3)) == (f"notes{BS}", False)
        assert module.zip_member_name(member_info(f"notes{BS}", 0)) == ("notes/", True)
        info = member_info("a.txt\x00/../../outside", 1)
        assert module.zip_member_name(info) == ("a.txt", False), "the name ends at NUL, as in zipfile"
        # A Unicode Path extra field (0x7075) gave zipfile another name: that name is used.
        info = member_info(f"Reg{BS}caf\u00c3\u00a9.dat", 1)
        info.filename = "Reg/caf\u00e9.dat"
        assert module.zip_member_name(info) == ("Reg/caf\u00e9.dat", False), module.__name__
        info = member_info(f"Reg{BS}x{BS}", 0)
        info.filename = "Reg/caf\u00e9/"
        assert module.zip_member_name(info) == ("Reg/caf\u00e9/", True), module.__name__


def unicode_path_member(root: Path, placeholder_name: str, unicode_name: str, content: bytes) -> zipfile.ZipInfo:
    """Read back a one-member ZIP whose member has a Unicode Path extra field (0x7075)."""
    stored = raw(placeholder_name)
    field = struct.pack("<BL", 1, zlib.crc32(stored.encode("ascii"))) + unicode_name.encode("utf-8")
    info = zipfile.ZipInfo(placeholder_name)
    info.extra = struct.pack("<HH", 0x7075, len(field)) + field
    archive = root / "upath.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as handle:
        handle.writestr(info, content)
    archive.write_bytes(archive.read_bytes().replace(placeholder_name.encode("ascii"), stored.encode("ascii")))
    with zipfile.ZipFile(archive) as handle:
        (read,) = handle.infolist()
    archive.unlink()
    return read


def check_unicode_path_field(root: Path) -> None:
    """A real ZIP with a Unicode Path extra field: the name zipfile accepted is used.

    Python 3.12 and later read the field; 3.11 ignores it and the stored name is used.
    """
    cases = (
        # (stored name with "|", Unicode Path name, content, expected with field, expected without)
        ("Reg|cafe.dat", "Reg/caf\u00e9.dat", b"x", ("Reg/caf\u00e9.dat", False), ("Reg/cafe.dat", False)),
        ("cafe|", f"caf\u00e9{BS}", b"x", (f"caf\u00e9{BS}", False), (f"cafe{BS}", False)),
        ("cafe|", f"caf\u00e9{BS}", b"", ("caf\u00e9/", True), ("cafe/", True)),
        ("Reg|a.dat", f"Reg{BS}caf\u00e9.dat", b"x", ("Reg/caf\u00e9.dat", False), ("Reg/a.dat", False)),
    )
    for placeholder_name, unicode_name, content, with_field, without_field in cases:
        read = unicode_path_member(root, placeholder_name, unicode_name, content)
        honoured = read.filename != zipfile.ZipInfo(read.orig_filename).filename
        expected = with_field if honoured else without_field
        for module in (ir_zipnames, af_zipnames):
            assert module.zip_member_name(read) == expected, (module.__name__, unicode_name, read.filename)


def check_extraction(root: Path, archive: Path) -> None:
    dest = root / "extracted"
    summary = _safe_extract_zip(archive, dest)
    assert summary["member_count"] == len(NESTED_MEMBERS), summary
    assert summary["extracted_file_count"] == 4, summary
    assert summary["renamed_member_count"] == 0, summary
    assert (dest / "JumpLists" / "a.automaticDestinations-ms").read_bytes() == b"jump"
    assert (dest / "EventLogs" / "Security.evtx").read_bytes() == b"ElfFile-mock"
    assert (dest / "Deep" / "Empty").is_dir(), "a folder-only entry creates its folder"
    assert (dest / "notes").read_bytes() == b"linux file name", "a trailing backslash with content is a file"
    names = sorted(item.relative_to(dest).as_posix() for item in dest.rglob("*"))
    assert all(BS not in name and "~dup" not in name for name in names), names
    assert {"JumpLists", "EventLogs", "Deep"} <= {item.name for item in dest.iterdir() if item.is_dir()}


def check_layout(archive: Path) -> None:
    layout = classify_zip_layout(archive)
    assert layout["kind"] == "ir_collect", layout
    assert layout["scanned_file_count"] == 4, layout
    assert layout["scan_errors"] == [], layout


def check_inventory(root: Path, archive: Path) -> ArtifactConfig:
    cfg = ArtifactConfig(evidence_roots=(archive.parent.resolve(),), work_dir=root / "work")
    inventory = inventory_archive_members_impl(cfg, str(archive), 100, False)
    rows = {row["member_path"]: row for row in inventory["members"]}
    evtx = rows["EventLogs/Security.evtx"]
    assert evtx["safe_path"] and evtx["parse_eligible"] and not evtx["is_directory"], evtx
    assert evtx["candidate_artifact_types"] == ["evtx"], evtx
    assert rows["JumpLists/a.automaticDestinations-ms"]["is_directory"] is False
    for folder in ("JumpLists/", "EventLogs/", "Deep/Empty/"):
        assert rows[folder]["is_directory"] is True, rows[folder]
        assert rows[folder]["parse_eligible"] is False, rows[folder]
    # A Linux file name that ends with a backslash is a file, but artifact-forensic
    # cannot name it safely: it is listed as unsafe and cannot be selected.
    notes = rows["notes/"]
    assert notes["is_directory"] is False and notes["safe_path"] is False, notes
    assert notes["parse_eligible"] is False, notes
    with zipfile.ZipFile(archive) as handle:
        folder = next(info for info in handle.infolist() if info.orig_filename == raw("JumpLists|"))
        try:
            validate_zip_member_info(folder, cfg)
            raise AssertionError("a folder entry must fail member validation")
        except ValueError as exc:
            # The trailing "/" already fails the name check; the folder check backs it up.
            assert "traversal" in str(exc) or "directory" in str(exc), exc
    assert inventory["artifact_candidate_counts"] == {"evtx": 1}, inventory
    copies = extract_archive_member_copies(cfg, archive, "EventLogs/Security.evtx", work_dir=root / "member")
    try:
        assert copies["primary"]["member_path"] == "EventLogs/Security.evtx"
        assert Path(copies["primary"]["extracted_path"]).read_bytes() == b"ElfFile-mock"
    finally:
        remove_private_dir(copies["work"])
    try:
        extract_archive_member_copies(cfg, archive, "JumpLists", work_dir=root / "folder")
        raise AssertionError("a folder entry must not be selectable as a member")
    except ValueError as exc:
        assert "not found" in str(exc) or "directory" in str(exc), exc
    return cfg


def check_unsafe_names(root: Path, cfg: ArtifactConfig) -> None:
    evidence = root / "evidence"
    for index, name in enumerate(UNSAFE_NAMES):
        archive = evidence / f"unsafe{index}.zip"
        build_backslash_zip(archive, ((name, b"payload"),))
        try:
            _safe_extract_zip(archive, root / f"unsafe-out{index}")
            raise AssertionError(f"extraction must refuse {raw(name)!r}")
        except ValueError as exc:
            assert "unsafe archive member path" in str(exc), (raw(name), exc)
        assert not (root / "outside.txt").exists() and not (evidence / "outside.txt").exists()
        inventory = inventory_archive_members_impl(cfg, str(archive), 100, False)
        assert inventory["unsafe_member_count"] == 1, (raw(name), inventory)
        row = inventory["members"][0]
        assert row["safe_path"] is False and row["parse_eligible"] is False, (raw(name), row)
        try:
            extract_archive_member_copies(cfg, archive, "outside.txt", work_dir=root / f"unsafe-member{index}")
            raise AssertionError(f"member selection must not reach {raw(name)!r}")
        except ValueError as exc:
            assert "not found" in str(exc), (raw(name), exc)
    leftovers = sorted(path.name for path in root.rglob("outside.txt"))
    assert leftovers == [], leftovers


def main() -> None:
    first = (ROOT / "ir-collect-mcp" / "ir_collect" / "zipnames.py").read_bytes()
    second = (ROOT / "artifact-forensic-mcp" / "artifact_forensic" / "zipnames.py").read_bytes()
    assert first == second, "the two zipnames copies must stay identical"
    check_name_rule()
    check_zip_member_name()
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        (root / "evidence").mkdir()
        archive = root / "evidence" / "collection.zip"
        build_backslash_zip(archive, NESTED_MEMBERS)
        check_unicode_path_field(root)
        check_extraction(root, archive)
        check_layout(archive)
        cfg = check_inventory(root, archive)
        check_unsafe_names(root, cfg)
    print("ZIP backslash member name tests passed.")


if __name__ == "__main__":
    main()

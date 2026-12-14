"""Unit tests for the name-based input layout classification. No engine required."""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ir_collect.layout import (  # noqa: E402
    LAYOUT_IR_COLLECT,
    LAYOUT_MIXED,
    LAYOUT_UAC,
    LAYOUT_UNDETERMINED,
    LAYOUT_UNRECOGNIZED,
    LAYOUT_WINDOWS_TREE,
    MAX_REPORTED_MARKERS,
    classify_input_layout,
    classify_zip_layout,
)


def write(path: Path, text: str = "x") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def main() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        temp = Path(temp_dir)
        for index, marker in enumerate(("system_info.txt", "collection_coverage.json", "uac.log")):
            for prefix in ("C/", ""):
                mixed = temp / f"root_marker_{index}_{bool(prefix)}"
                write(mixed / marker)
                write(mixed / prefix / "Windows/System32/config/SYSTEM")
                result = classify_input_layout(mixed)
                assert result["kind"] == LAYOUT_MIXED, result
                assert result["unmarked_subtrees"] == ["C" if prefix else "Windows"], result
                archive_path = temp / f"root_marker_{index}_{bool(prefix)}.zip"
                with zipfile.ZipFile(archive_path, "w") as archive:
                    archive.writestr(marker, "synthetic")
                    archive.writestr(prefix + "Windows/System32/config/SYSTEM", "synthetic")
                assert classify_zip_layout(archive_path)["kind"] == LAYOUT_MIXED
        uac = temp / "uac_windows_names"
        write(uac / "uac.log")
        write(uac / "[root]/Windows/System32/config/SYSTEM")
        assert classify_input_layout(uac)["kind"] == LAYOUT_UAC

        # IR_Collect output, nested one level as in a triage ZIP, matched case-insensitively.
        ir_case = temp / "ir"
        write(ir_case / "IR_Output_CASE" / "Collection_Coverage.JSON", "{}")
        write(ir_case / "IR_Output_CASE" / "process_list.csv")
        result = classify_input_layout(ir_case)
        assert result["kind"] == LAYOUT_IR_COLLECT, result
        assert result["ir_collect_markers"] == ["IR_Output_CASE/Collection_Coverage.JSON"], result
        assert result["truncated"] is False and result["scan_errors"] == []
        assert "contents were not read" in result["basis"]

        # A UAC collection.
        uac_case = temp / "uac"
        write(uac_case / "uac-host-linux-20260101" / "uac.log", "Unix-like Artifacts Collector")
        write(uac_case / "uac-host-linux-20260101" / "live_response" / "process" / "ps.txt")
        result = classify_input_layout(uac_case)
        assert result["kind"] == LAYOUT_UAC, result
        assert result["uac_markers"] == ["uac-host-linux-20260101/uac.log"]

        # IR_Collect wins when both kinds of marker cover the same files.
        write(uac_case / "uac-host-linux-20260101" / "system_info.txt")
        assert classify_input_layout(uac_case)["kind"] == LAYOUT_IR_COLLECT

        # A KAPE-style raw collection is recognized by its original Windows paths.
        kape = temp / "kape"
        write(kape / "C" / "Windows" / "System32" / "winevt" / "Logs" / "Security.evtx")
        write(kape / "C" / "Windows" / "System32" / "config" / "SYSTEM")
        write(kape / "C" / "Windows" / "prefetch" / "CMD.EXE-12345678.pf")
        result = classify_input_layout(kape)
        assert result["kind"] == LAYOUT_WINDOWS_TREE, result
        assert result["scanned_file_count"] == 3
        assert "artifact-forensic" in result["note"]
        velociraptor = temp / "velociraptor"
        write(velociraptor / "uploads" / "auto" / "C%3A" / "Windows" / "System32" / "winevt" / "Logs" / "System.evtx")
        assert classify_input_layout(velociraptor)["kind"] == LAYOUT_WINDOWS_TREE

        # Loose files without their original paths carry neither a marker nor a tree.
        loose = temp / "loose"
        for name in ("Security.evtx", "logs/System.evtx", "Windows/notes.evtx"):
            write(loose / name)
        result = classify_input_layout(loose)
        assert result["kind"] == LAYOUT_UNRECOGNIZED, result
        assert "not evidence that activity did not occur" in result["note"]

        # Truncation without a marker cannot show the layout is unrecognized.
        result = classify_input_layout(loose, max_files=2)
        assert result["kind"] == LAYOUT_UNDETERMINED, result
        assert result["truncated"] is True and result["scanned_file_count"] == 2

        # A marker found before truncation still classifies the input.
        marker_first = temp / "marker-first"
        write(marker_first / "system_info.txt")
        write(marker_first / "zz" / "extra.csv")
        result = classify_input_layout(marker_first, max_files=1)
        assert result["kind"] == LAYOUT_IR_COLLECT and result["truncated"] is True, result

        # A missing root is reported as a scan error, not as an unrecognized layout.
        result = classify_input_layout(temp / "missing")
        assert result["kind"] == LAYOUT_UNDETERMINED and result["scan_errors"], result

        # Reported markers are capped.
        many = temp / "many"
        for index in range(MAX_REPORTED_MARKERS + 5):
            write(many / f"host{index:02d}" / "system_info.txt")
        result = classify_input_layout(many)
        assert result["kind"] == LAYOUT_IR_COLLECT
        assert len(result["ir_collect_markers"]) == MAX_REPORTED_MARKERS

        # Several IR_Collect hosts under one case, with a loose README at the case root:
        # the README sits in an ancestor of the marked folders and is not unmarked.
        case = temp / "case"
        for host in ("FILE-SRV01", "WKSTN-07"):
            write(case / host / "system_info.txt")
            write(case / host / "EventLogs" / "Security_filtered.csv")
        write(case / "README.md")
        result = classify_input_layout(case)
        assert result["kind"] == LAYOUT_IR_COLLECT, result
        assert result["unmarked_subtrees"] == [] and result["unmarked_file_count"] == 0

        # The same case plus a KAPE collection beside it is mixed; only the KAPE subtree is reported.
        write(case / "KAPE" / "C" / "Windows" / "System32" / "winevt" / "Logs" / "System.evtx")
        write(case / "KAPE" / "C" / "Windows" / "System32" / "config" / "SOFTWARE")
        result = classify_input_layout(case)
        assert result["kind"] == LAYOUT_MIXED, result
        assert result["unmarked_subtrees"] == ["KAPE"], result
        assert result["unmarked_file_count"] == 2
        assert "unmarked_subtrees" in result["note"]

        # A ZIP is classified from its member names without extraction; backslash names count.
        zip_path = temp / "triage.zip"
        with zipfile.ZipFile(zip_path, "w") as archive:
            archive.writestr("system_info.txt", "Hostname: X")
            archive.writestr("EventLogs/Security_filtered.csv", "x")
            archive.writestr("raw/", "")
        result = classify_zip_layout(zip_path)
        assert result["kind"] == LAYOUT_IR_COLLECT and result["scanned_file_count"] == 2, result
        kape_zip = temp / "kape.zip"
        with zipfile.ZipFile(kape_zip, "w") as archive:
            archive.writestr(r"C\Windows\prefetch\CMD.EXE-12345678.pf", "x")
            archive.writestr("C/Windows/System32/winevt/Logs/Security.evtx", "x")
        result = classify_zip_layout(kape_zip)
        assert result["kind"] == LAYOUT_WINDOWS_TREE, result
        assert classify_zip_layout(kape_zip, max_files=1)["kind"] == LAYOUT_WINDOWS_TREE
        loose_zip = temp / "loose.zip"
        with zipfile.ZipFile(loose_zip, "w") as archive:
            archive.writestr("a/Security.evtx", "x")
            archive.writestr("b/System.evtx", "x")
        assert classify_zip_layout(loose_zip)["kind"] == LAYOUT_UNRECOGNIZED
        assert classify_zip_layout(loose_zip, max_files=1)["kind"] == LAYOUT_UNDETERMINED
        mixed_zip = temp / "mixed.zip"
        with zipfile.ZipFile(mixed_zip, "w") as archive:
            archive.writestr("HOST/system_info.txt", "x")
            archive.writestr("KAPE/C/Windows/System32/config/SYSTEM", "x")
        result = classify_zip_layout(mixed_zip)
        assert result["kind"] == LAYOUT_MIXED and result["unmarked_subtrees"] == ["KAPE"], result
        broken = temp / "broken.zip"
        broken.write_bytes(b"not a zip")
        result = classify_zip_layout(broken)
        assert result["kind"] == LAYOUT_UNDETERMINED and result["scan_errors"], result

        # Symbolic-link directories are not followed (skipped where links cannot be made).
        linked = temp / "linked"
        linked.mkdir()
        try:
            (linked / "elsewhere").symlink_to(ir_case, target_is_directory=True)
        except (OSError, NotImplementedError):
            pass
        else:
            assert classify_input_layout(linked)["kind"] == LAYOUT_UNRECOGNIZED

    print("input layout tests passed.")


if __name__ == "__main__":
    main()

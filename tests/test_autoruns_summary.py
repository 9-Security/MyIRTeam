"""Autoruns summary/paging tests: pure parser and local-forensic tools (SDK stubbed)."""

from __future__ import annotations

import hashlib
import importlib.util
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "autorunsc-ct-sample.tsv"
MODULE_PATH = ROOT / "mcp-server" / "autoruns_mcp.py"
sys.path.insert(0, str(ROOT))

from myirteam_common import autoruns  # noqa: E402
from myirteam_common import autoruns_xml as xml  # noqa: E402
from autoruns_xml_fixture import item, xml_output  # noqa: E402


def load_server():
    os.environ.setdefault("MYIRTEAM_LEDGER", "off")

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
    spec = importlib.util.spec_from_file_location("autoruns_summary_server_test", MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_parser() -> str:
    raw = FIXTURE.read_text(encoding="utf-8")
    parsed = autoruns.parse_autoruns_tsv(raw)
    assert parsed["columns"][1] == "Entry Location"
    assert parsed["quoted_fields"] is False
    rows = parsed["rows"]
    assert len(rows) == 7
    by_entry = {row["entry"]: row for row in rows}

    # Values are preserved exactly, including embedded quotes in launch strings.
    assert by_entry["Updater"]["launch_string"] == '"C:\\Users\\alice\\AppData\\Roaming\\upd\\upd.exe" -silent'
    assert by_entry["Updater"]["values"]["Image Path"].endswith("upd.exe")

    assert by_entry["Spooler"]["flags"] == []
    assert set(by_entry["Updater"]["flags"]) == {"empty_company", "user_or_shared_data_path"}
    assert {"script_host_launcher", "encoded_or_remote_reference"} <= set(
        by_entry["\\Maintenance\\Sync"]["flags"]
    )
    assert by_entry["OldTool"]["flags"] == ["image_file_not_found", "disabled"]
    assert {"script_host_launcher", "script_file_target", "encoded_or_remote_reference"} <= set(
        by_entry["ConsumerX"]["flags"]
    )
    assert parsed["parse_errors"] == ["line 8: 2 field(s), header has 11"]

    # A fully quoted variant is unquoted without touching inner content.
    quoted_lines = []
    for line in raw.strip().split("\n")[:3]:
        quoted_lines.append("\t".join('"' + field.replace('"', '""') + '"' for field in line.split("\t")))
    quoted = autoruns.parse_autoruns_tsv("banner text\n" + "\n".join(quoted_lines))
    assert quoted["quoted_fields"] is True
    assert quoted["rows"][1]["launch_string"] == by_entry["Updater"]["launch_string"]

    def flags(launch: str, image: str = "C:\\Windows\\x.exe") -> list[str]:
        return autoruns.row_flags({"launch_string": launch, "image_path": image, "company": "X"})

    for launch in (
        "powershell.exe -e SQBFAFgA",
        "powershell.exe -en SQBFAFgA",
        "powershell.exe /enc SQBFAFgA",
        "pwsh -EncodedCommand SQBFAFgA",
        "powershell -ec SQBFAFgA",
    ):
        assert "encoded_or_remote_reference" in flags(launch), launch
    for launch in ("reg.exe -EnableLUA 1", "app.exe -ExecutionPolicy Bypass", "xcopy -exclude a"):
        assert "encoded_or_remote_reference" not in flags(launch), launch
    assert "user_or_shared_data_path" in flags("%APPDATA%\\upd\\upd.exe", image="File not found: x")
    assert "user_or_shared_data_path" in flags('"%LocalAppData%\\a.exe" /min')

    missing = autoruns.parse_autoruns_tsv("no header here\n")
    assert missing["columns"] == [] and missing["parse_errors"]
    check_shifted_rows_stay_flagged(raw)
    return raw


def check_shifted_rows_stay_flagged(raw: str) -> None:
    """F-08: embedded tabs or line breaks must not hide a persistence entry from review."""
    header = raw.split("\n")[0].rstrip("\r")
    width = len(header.split("\t"))
    # A forged, well-formed benign first half, then the real entry pushed left.
    forged = "\t".join(
        ["20240101-000000", "Task Scheduler", "\\Update", "enabled", "Scheduled Tasks", "System-wide",
         "Update", "Microsoft Corporation", "c:\\windows\\system32\\svchost.exe", "10.0",
         "c:\\windows\\system32\\svchost.exe"]
    )
    shifted = "20260101\tMicrosoft\tc:\\users\\bob\\appdata\\evil.exe\t1.0\tpowershell -enc SQBFAFgA"
    parsed = autoruns.parse_autoruns_tsv(header + "\n" + forged + "\n" + shifted + "\n")
    rows = parsed["rows"]
    assert len(rows) == 2, rows
    assert autoruns.review_flags(rows[0]) == [], "the forged half is well formed and benign"
    hidden = rows[1]
    assert {"field_count_mismatch", "user_or_shared_data_path", "script_host_launcher",
            "encoded_or_remote_reference"} <= set(hidden["flags"]), hidden["flags"]

    # A line break with no tab: the tail is kept with the row and still checked.
    first = "\t".join(["t", "HKLM\\Run", "Upd", "enabled", "Logon", "System-wide", "desc"] + [""] * (width - 7))
    tail = "c:\\users\\bob\\appdata\\x.exe /run"
    parsed = autoruns.parse_autoruns_tsv(header + "\n" + first + "\n" + tail + "\n")
    (row,) = parsed["rows"]
    assert {"line_continuation", "user_or_shared_data_path"} <= set(row["flags"]), row["flags"]
    assert row["values"]["_continuation_lines"] == [tail]
    projected = autoruns.project_row(row)
    assert projected["continuation_lines"] == [tail] and projected["continuation_line_count"] == 1

    # Extra fields are reported with their count, capped in number and length.
    wide = first + "\t" * 5000 + "\t" + "z" * 5000
    (row,) = autoruns.parse_autoruns_tsv(header + "\n" + wide + "\n")["rows"]
    projected = autoruns.project_row(row)
    assert projected["extra_field_count"] == 5001
    assert len(projected["extra_fields"]) == autoruns.MAX_EXTRA_FIELDS_SHOWN
    wide_tail = autoruns.project_row(
        autoruns.parse_autoruns_tsv(header + "\n" + first + "\t" + "z" * 5000 + "\n")["rows"][0]
    )
    assert len(wide_tail["extra_fields"][0]) == autoruns.MAX_EXTRA_FIELD_CHARS

    # A long continuation tail is still scanned past the kept excerpt.
    long_tail = "a" * 3000 + " c:\\users\\bob\\appdata\\late.exe"
    (row,) = autoruns.parse_autoruns_tsv(header + "\n" + first + "\n" + long_tail + "\n")["rows"]
    assert "user_or_shared_data_path" in row["flags"], row["flags"]
    assert "_scan_parts" not in row and "_scan_size" not in row

    # Padding with tab-less lines no longer uses up the row limit: later rows are parsed.
    padding = "\n".join("x" for _ in range(60_000))
    later = "\t".join(["t", "WMI", "Late", "enabled", "WMI", "System-wide", "", "", "", "", "cmd.exe /c x.bat"])
    parsed = autoruns.parse_autoruns_tsv(header + "\n" + first + "\n" + padding + "\n" + later + "\n")
    assert parsed["truncated"] is False
    assert [row["entry"] for row in parsed["rows"]] == ["Upd", "Late"]
    assert parsed["rows"][0]["continuation_line_count"] == 60_000
    assert len(parsed["rows"][0]["values"]["_continuation_lines"]) == autoruns.MAX_CONTINUATION_LINES_KEPT

    # Quoted output is read quote-aware: a quoted tab or line break stays inside its value.
    def quote(fields: list[str]) -> str:
        return "\t".join('"' + field.replace('"', '""') + '"' for field in fields)

    columns = header.split("\t")
    values = ["t", "HKLM\\Run", "Q", "enabled", "Logon", "System-wide", "line one\nline\ttwo"] + [""] * (width - 7)
    values[-1] = '"c:\\users\\bob\\q.exe" -x'
    parsed = autoruns.parse_autoruns_tsv(quote(columns) + "\n" + quote(values) + "\n" + quote(values) + "\n")
    assert parsed["quoted_fields"] is True and parsed["parse_errors"] == [], parsed["parse_errors"]
    assert len(parsed["rows"]) == 2
    assert parsed["rows"][0]["description"] == "line one\nline\ttwo"
    assert parsed["rows"][0]["launch_string"] == '"c:\\users\\bob\\q.exe" -x'
    assert [row["line_number"] for row in parsed["rows"]] == [2, 4], "line numbers count physical lines"

    # A quoted value past the csv field size limit must not fail the whole parse.
    huge = list(values)
    huge[-1] = "C:\\Windows\\System32\\svchost.exe " + "A" * 140_000
    later = list(values)
    later[2] = "Later"
    later[-1] = "powershell -enc SQBFAFgA"
    parsed = autoruns.parse_autoruns_tsv(quote(columns) + "\n" + quote(huge) + "\n" + quote(later) + "\n")
    assert any("Quoted parsing failed" in error for error in parsed["parse_errors"]), parsed["parse_errors"]
    # The fallback splits on tabs, so the quoted line break in the description
    # splits rows again; every fragment stays flagged and the command is caught.
    assert all(autoruns.review_flags(row) for row in parsed["rows"]), parsed["rows"]
    assert any("encoded_or_remote_reference" in row["flags"] for row in parsed["rows"])

    # Malformed quoting (text after a closing quote) must not absorb later lines
    # into one field: the parser falls back to tab splitting and flags them.
    malformed = list(values)
    malformed[6] = 'desc'
    bad_line = quote(malformed).replace('"desc"', '"desc"x', 1)
    hidden = "powershell -enc SQBFAFgA"
    parsed = autoruns.parse_autoruns_tsv(quote(columns) + "\n" + bad_line + "\n" + hidden + "\n")
    assert any("Quoted parsing failed" in error for error in parsed["parse_errors"]), parsed["parse_errors"]
    assert any("encoded_or_remote_reference" in row["flags"] for row in parsed["rows"]), parsed["rows"]
    unterminated = quote(columns) + "\n" + quote(values)[:-1] + "\n" + hidden + "\n"
    parsed = autoruns.parse_autoruns_tsv(unterminated)
    assert any("Quoted parsing failed" in error for error in parsed["parse_errors"]), parsed["parse_errors"]
    assert any("encoded_or_remote_reference" in row["flags"] for row in parsed["rows"]), parsed["rows"]

    # Quoted output made of blank lines is consumed lazily.
    import tracemalloc

    blank_body = quote(columns) + "\n" + quote(values) + "\n" * 400_000
    tracemalloc.start()
    parsed = autoruns.parse_autoruns_tsv(blank_body)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert len(parsed["rows"]) == 1
    # About 21x here (the split line list); a list of records costs about 150x.
    assert peak < 40 * len(blank_body), (peak, len(blank_body))


def test_summary_and_pages(raw: str) -> None:
    parsed = autoruns.parse_autoruns_tsv(raw)
    snapshot_id = autoruns.new_snapshot_id()
    summary = autoruns.build_summary(
        parsed,
        snapshot_id=snapshot_id,
        raw=raw,
        category_selector="*",
        collected_at_utc="2026-01-01T00:00:00+00:00",
        max_flagged_rows=2,
    )
    assert summary["row_count"] == 7
    assert summary["counts_by_category"]["Services"] == 2
    assert summary["output_text_sha256"] == hashlib.sha256(raw.encode("utf-8")).hexdigest()
    # disabled is counted but does not make a row "flagged".
    assert summary["flag_counts"]["disabled"] == 1
    # The malformed last line ("truncated<TAB>line") is flagged as field_count_mismatch.
    assert summary["flagged_row_count"] == 6
    assert summary["flagged_rows_truncated"] is True
    # With two slots, the first two flags keep one each, for the row with the fewest flags.
    assert [(row["entry"], row.get("shown_for_flag")) for row in summary["flagged_rows"]] == [
        ("Updater", "empty_company"),
        ("OldTool", "image_file_not_found"),
    ]
    assert summary["flagged_rows_paging_required"] is True
    assert "flagged_only=true" in summary["note"]
    assert summary["unflagged_counts_by_category"] == {"Services": 1}
    assert "verdict" in summary["note"]

    snapshot = {
        "snapshot_id": snapshot_id,
        "collected_at_utc": "2026-01-01T00:00:00+00:00",
        "category_selector": "*",
        "output_text_sha256": summary["output_text_sha256"],
        "parsed": parsed,
    }
    page = autoruns.build_page(snapshot, offset=0, limit=1, category="services")
    assert page["total_matching"] == 2 and page["returned"] == 1 and page["next_offset"] == 1
    assert page["collected_at_utc"] == "2026-01-01T00:00:00+00:00"
    last = autoruns.build_page(snapshot, offset=1, limit=1, category="services")
    assert last["next_offset"] is None
    # Category filtering is an exact (case-insensitive) match, not a substring:
    # "Logon" must not also return "Winlogon" rows.
    logon_source = parsed["rows"][1]
    winlogon_row = {
        **logon_source,
        "row_index": len(parsed["rows"]),
        "category": "Winlogon",
        "values": {**logon_source["values"], "Category": "Winlogon"},
    }
    mixed = {**snapshot, "parsed": {**parsed, "rows": [*parsed["rows"], winlogon_row]}}
    logon = autoruns.build_page(mixed, offset=0, limit=50, category="LOGON")
    assert logon["total_matching"] == 2
    assert {row["values"]["Category"] for row in logon["rows"]} == {"Logon"}
    assert autoruns.build_page(mixed, offset=0, limit=50, category="winlogon")["total_matching"] == 1
    assert autoruns.build_page(mixed, offset=0, limit=50, category="log")["total_matching"] == 0
    assert autoruns.build_page(snapshot, offset=0, limit=50, category="(no category)")["total_matching"] == 1
    assert page["rows_truncated"] is False
    flagged = autoruns.build_page(snapshot, offset=0, limit=50, flagged_only=True)
    assert flagged["total_matching"] == 6
    assert all(row["values"] for row in flagged["rows"])

    store = autoruns.AutorunsSnapshotStore(capacity=2)
    ids = [autoruns.new_snapshot_id() for _ in range(3)]
    for snapshot_key in ids:
        store.put({**snapshot, "snapshot_id": snapshot_key})
    assert store.get(ids[0]) is None and store.get(ids[2]) is not None

    # The cache is also bounded by total parsed rows (7 per fixture snapshot).
    small = autoruns.AutorunsSnapshotStore(capacity=8, max_rows=10)
    first, second = autoruns.new_snapshot_id(), autoruns.new_snapshot_id()
    small.put({**snapshot, "snapshot_id": first})
    small.put({**snapshot, "snapshot_id": second})
    assert small.get(first) is None and small.get(second) is not None
    assert summary["summary_available"] is True
    assert summary["rows_truncated"] is False
    assert summary["row_limit"] == autoruns.MAX_SNAPSHOT_ROWS
    assert "UTF-8" in summary["output_text_sha256_basis"]


def by_name(category: str):
    return lambda selector, row: xml.SELECTOR_CATEGORIES[selector] if selector != "s" else category


def test_xml_parser() -> None:
    assert xml.selector_letters("*") == xml.SELECTOR_ORDER
    assert xml.selector_letters("tl") == "lt"

    clean = item("Spooler", "c:\\windows\\system32\\spoolsv.exe", "c:\\windows\\system32\\spoolsv.exe")
    updater = item(
        "Updater",
        '"C:\\Users\\alice\\AppData\\Roaming\\upd\\upd.exe" -silent & <b>',
        "c:\\users\\alice\\appdata\\roaming\\upd\\upd.exe",
        company=None,
    )
    # A value holding a line break, a tab and a complete, correctly sized "row"
    # stays one value of one row: XML escapes it, nothing is shifted or forged.
    forged_tail = "\t".join(["20240101", "HKLM\\Run", "Benign", "enabled", "Logon"] + ["x"] * 6)
    injected = item(
        "Sync",
        "c:\\windows\\system32\\svchost.exe\n" + forged_tail + "\npowershell -enc SQBFAFgA",
        "c:\\windows\\system32\\svchost.exe",
    )
    parsed = xml.parse_autoruns_xml([("l", xml_output([clean, updater, injected]))], by_name("Services"))
    assert parsed["columns"][0] == "Category" and parsed["parse_errors"] == [], parsed["parse_errors"]
    rows = {row["entry"]: row for row in parsed["rows"]}
    assert len(parsed["rows"]) == 3
    assert rows["Spooler"]["flags"] == [] and rows["Spooler"]["category"] == "Logon"
    assert rows["Updater"]["launch_string"] == updater["launchstring"], "values are kept exactly"
    assert rows["Updater"]["values"]["Company"] == "" and rows["Updater"]["values"]["Category"] == "Logon"
    assert set(rows["Updater"]["flags"]) == {"empty_company", "user_or_shared_data_path"}
    assert rows["Sync"]["launch_string"] == injected["launchstring"]
    assert {"script_host_launcher", "encoded_or_remote_reference"} <= set(rows["Sync"]["flags"])

    # Characters XML forbids, raw or as references, are replaced and flagged.
    control = xml_output([item("Ctl", "c:\\windows\\x.exe", "c:\\windows\\x.exe")]).replace(
        ">desc<".encode("utf-16-le"), ">d&#1;e\x02<".encode("utf-16-le"), 1
    )
    parsed = xml.parse_autoruns_xml([("t", control)], by_name("Services"))
    (row,) = parsed["rows"]
    assert "invalid_xml_characters" in row["flags"] and row["description"] == "d\ufffde\ufffd"
    assert parsed["parse_errors"] and parsed["failed_selectors"] == []

    # A DOCTYPE or a wrong root fails only its own selector.
    doctype = '<?xml version="1.0"?><!DOCTYPE autoruns [<!ENTITY x "y">]><autoruns></autoruns>'
    parsed = xml.parse_autoruns_xml(
        [
            ("b", doctype.encode("utf-8")),
            ("c", xml_output([], root="other")),
            ("e", b"\xff\xfe" + "<autoruns><item>".encode("utf-16-le")),
            ("t", xml_output([clean])),
        ],
        by_name("Services"),
    )
    assert parsed["failed_selectors"] == ["b", "c", "e"], parsed
    assert [row["category"] for row in parsed["rows"]] == ["Tasks"]

    # Unknown or repeated elements stay with the row and are checked by the flags.
    odd = item("Odd", "c:\\windows\\x.exe", "c:\\windows\\x.exe")
    raw = xml_output([odd], extra="<note>ignored</note>").replace(
        "<launchstring>".encode("utf-16-le"),
        "<launchstring>mshta.exe http://example.invalid/a</launchstring><launchstring>".encode("utf-16-le"),
        1,
    )
    parsed = xml.parse_autoruns_xml([("l", raw)], by_name("Services"))
    (row,) = parsed["rows"]
    assert row["launch_string"] == "mshta.exe http://example.invalid/a"
    assert "unexpected_fields" in row["flags"], row["flags"]
    assert any("1 element(s) other than <item>" in note for note in parsed["parse_errors"])

    # The flags read the whole text of unexpected elements, not the display copy.
    padded = xml_output([odd]).replace(
        "<launchstring>".encode("utf-16-le"),
        ("<launchstring>c:\\windows\\ok.exe</launchstring><launchstring>" + " " * 1000
         + "mshta.exe https://example.invalid/a</launchstring><launchstring>").encode("utf-16-le"),
        1,
    )
    (row,) = xml.parse_autoruns_xml([("l", padded)], by_name("Services"))["rows"]
    assert {"script_host_launcher", "encoded_or_remote_reference"} <= set(row["flags"]), row["flags"]
    many = "".join("<extra>safe</extra>" for _ in range(20)) + "<extra>mshta.exe http://x.invalid</extra>"
    crowded = xml_output([odd]).replace("<time>".encode("utf-16-le"), (many + "<time>").encode("utf-16-le"), 1)
    (row,) = xml.parse_autoruns_xml([("l", crowded)], by_name("Services"))["rows"]
    assert "script_host_launcher" in row["flags"] and row["unexpected_fields"] == 21
    assert len(row["values"]["_extra_fields"]) == xml.MAX_UNEXPECTED_FIELDS_KEPT
    huge_extra = xml_output([odd]).replace(
        "<time>".encode("utf-16-le"),
        ("<extra>" + "x" * (autoruns.MAX_SCAN_CHARS + 10) + "</extra><time>").encode("utf-16-le"),
        1,
    )
    (row,) = xml.parse_autoruns_xml([("l", huge_extra)], by_name("Services"))["rows"]
    assert "scan_incomplete" in row["flags"], row["flags"]

    # A very long value is checked whole, then kept shortened and returned shorter still.
    long_launch = "c:\\windows\\x.exe " + "A" * 40000 + " powershell -enc SQBFAFgA"
    (row,) = xml.parse_autoruns_xml(
        [("l", xml_output([item("Long", long_launch, "c:\\windows\\x.exe", description="D" * 4_000_000)]))],
        by_name("Services"),
    )["rows"]
    assert {"encoded_or_remote_reference", "value_clipped"} <= set(row["flags"]), row["flags"]
    assert len(row["launch_string"]) < xml.MAX_VALUE_CHARS + 40 and row["clipped_values"] == 2
    projected = autoruns.project_row(row)
    assert len(projected["launch_string"]) < autoruns.MAX_RETURNED_VALUE_CHARS + 40

    # Surrogate and U+FFFF character references are replaced too.
    refs = xml_output([item("Ref", "c:\\windows\\x.exe", "c:\\windows\\x.exe")]).replace(
        ">desc<".encode("utf-16-le"), ">&#xD800;&#55296;&#65535;<".encode("utf-16-le"), 1
    )
    (row,) = xml.parse_autoruns_xml([("t", refs)], by_name("Services"))["rows"]
    assert row["description"] == "\ufffd" * 3 and "invalid_xml_characters" in row["flags"]

    # A character written as a surrogate-pair reference, or past U+10FFFF, does not
    # fail its selector: a pair is joined, anything else is replaced and flagged.
    emoji = xml_output([
        item("Emoji", "c:\\windows\\x.exe", "c:\\windows\\x.exe"),
        item("Next", "powershell -enc SQBFAFgA", "c:\\windows\\x.exe"),
    ]).replace(">desc<".encode("utf-16-le"), ">&#55357;&#56832;&#1114112;<".encode("utf-16-le"), 1)
    parsed = xml.parse_autoruns_xml([("l", emoji)], by_name("Services"))
    assert parsed["failed_selectors"] == [] and len(parsed["rows"]) == 2, parsed["parse_errors"]
    assert parsed["rows"][0]["description"] == "\U0001f600\ufffd"
    preceded = xml_output([item("Tab", "c:\\windows\\x.exe", "c:\\windows\\x.exe")]).replace(
        ">desc<".encode("utf-16-le"), ">&#9;&#55357;&#56832;&#xD83D;x&#56832;<".encode("utf-16-le"), 1
    )
    (row,) = xml.parse_autoruns_xml([("l", preceded)], by_name("Services"))["rows"]
    assert row["description"] == "\t\U0001f600\ufffdx\ufffd", ascii(row["description"])
    assert "encoded_or_remote_reference" in parsed["rows"][1]["flags"]

    # Optional elements autorunsc writes (WMI query, hashes) are columns, and the
    # WMI query is checked by the flags.
    wmi = xml_output([item("Consumer", "", "", **{
        "wmi-query": "SELECT * FROM __InstanceModificationEvent",
        "script-language": "VBScript",
        "sha256hash": "00" * 32,
    })]).replace("VBScript".encode("utf-16-le"), "mshta.exe http://x.invalid".encode("utf-16-le"), 1)
    (row,) = xml.parse_autoruns_xml([("m", wmi)], by_name("Services"))["rows"]
    assert "unexpected_fields" not in row["flags"] and "script_host_launcher" in row["flags"], row["flags"]
    assert row["values"]["SHA-256"] == "00" * 32 and row["category"] == "WMI"
    assert xml.SELECTOR_CATEGORIES["d"] == "AppInit DLLs"
    assert xml.SELECTOR_ORDER.startswith("lstmw") and sorted(xml.SELECTOR_ORDER) == sorted(xml.SELECTOR_CATEGORIES)

    # Parsing stops at the row limit instead of building every element.
    flood = b"\xff\xfe" + ("<autoruns>" + "<item/>" * 100_000 + "</autoruns>").encode("utf-16-le")
    original = autoruns.MAX_SNAPSHOT_ROWS
    autoruns.MAX_SNAPSHOT_ROWS = 2
    try:
        parsed = xml.parse_autoruns_xml([("l", flood)], by_name("Services"))
    finally:
        autoruns.MAX_SNAPSHOT_ROWS = original
    assert parsed["truncated"] is True and len(parsed["rows"]) == 2
    assert parsed["incomplete_selectors"] == ["l"]

    # The row limit spans all selectors.
    original = autoruns.MAX_SNAPSHOT_ROWS
    autoruns.MAX_SNAPSHOT_ROWS = 2
    try:
        parsed = xml.parse_autoruns_xml(
            [("l", xml_output([clean, clean])), ("t", xml_output([clean]))], by_name("Services")
        )
    finally:
        autoruns.MAX_SNAPSHOT_ROWS = original
    assert parsed["truncated"] is True and len(parsed["rows"]) == 2
    assert parsed["incomplete_selectors"], parsed["incomplete_selectors"]


def fake_autorunsc(outputs: dict[str, bytes | str], calls: list[list[str]]):
    def run(name: str, args: list[str], timeout_seconds: int = 180, max_bytes: int = 0) -> bytes | str:
        calls.append(args)
        return outputs.get(args[1], xml_output([]))

    return run


def test_server_tools(raw: str) -> None:
    module = load_server()
    calls: list[list[str]] = []
    original_bytes = module.run_sysinternals_bytes
    original_text = module.run_sysinternals_tool
    original_kind = module._service_kind
    logon = [
        item("Updater", "c:\\users\\alice\\appdata\\upd.exe", "c:\\users\\alice\\appdata\\upd.exe", company=None),
        item("Helper", "c:\\program files\\h\\h.exe", "c:\\program files\\h\\h.exe"),
    ]
    services = [
        item("Spooler", "c:\\windows\\system32\\spoolsv.exe", "c:\\windows\\system32\\spoolsv.exe"),
        item("evil", "c:\\windows\\system32\\drivers\\evil.sys", "c:\\windows\\system32\\drivers\\evil.sys"),
    ]
    outputs: dict[str, bytes | str] = {"l": xml_output(logon), "s": xml_output(services)}
    module.run_sysinternals_bytes = fake_autorunsc(outputs, calls)
    module.run_sysinternals_tool = lambda name, args, timeout_seconds=180: raw
    module._service_kind = lambda name: "Drivers" if name == "evil" else "Services"
    try:
        evidence = module.collect_autoruns("*", view="summary")
        assert [args[1] for args in calls] == list(xml.SELECTOR_ORDER), calls
        assert all(args == ["-a", args[1], "-x", "-nobanner"] for args in calls)
        data = evidence["data"]
        assert evidence["status"] == "SUCCESS", data.get("message")
        assert data["collection_format"] == "xml" and data["failed_selectors"] == []
        assert data["row_count"] == 4
        assert data["counts_by_category"] == {"Drivers": 1, "Logon": 2, "Services": 1}
        assert len(data["collected_selectors"]) == len(xml.SELECTOR_ORDER)
        assert "XML byte streams" in data["output_text_sha256_basis"]
        snapshot_id = data["autoruns_snapshot_id"]
        assert evidence["snapshot_id"] == snapshot_id

        page = module.read_autoruns_snapshot(snapshot_id, offset=0, limit=3, category="logon")
        assert page["status"] == "SUCCESS"
        assert page["collected_at_utc"] == data["collected_at_utc"], "page time is collection time"
        assert page["data"]["total_matching"] == 2
        assert len(calls) == len(xml.SELECTOR_ORDER), "paging must not run Autorunsc again"

        full = module.collect_autoruns("*")
        assert full["data"] == raw, "view='full' keeps the historical raw output"

        for bad in (
            module.collect_autoruns("*", view="everything"),
            module.read_autoruns_snapshot("not-an-id"),
            module.read_autoruns_snapshot(snapshot_id, limit=0),
            module.read_autoruns_snapshot(snapshot_id, limit=501),
            module.read_autoruns_snapshot(snapshot_id, offset=-1),
        ):
            assert bad["status"] == "FAILED", bad
        gone = module.read_autoruns_snapshot(autoruns.new_snapshot_id())
        assert gone["status"] == "FAILED"
        assert gone["data"]["code"] == "AUTORUNS_SNAPSHOT_NOT_FOUND"

        # One selector failing or unparseable leaves the others: DEGRADED, named.
        outputs["t"] = "Error: autorunsc64.exe exited with code 5."
        outputs["e"] = b"\xff\xfe" + "<autoruns><item>".encode("utf-16-le")
        partial = module.collect_autoruns("*", view="summary")
        assert partial["status"] == "DEGRADED"
        assert sorted(partial["data"]["failed_selectors"]) == ["e", "t"]
        assert partial["data"]["row_count"] == 4 and "Re-collect" in partial["data"]["message"]

        # Every run failing is a failed collection.
        module.run_sysinternals_bytes = lambda name, args, timeout_seconds=180, max_bytes=0: "Error: autorunsc64.exe exited with code 5."
        failed = module.collect_autoruns("*", view="summary")
        assert failed["status"] == "FAILED"

        # Every output unparseable: DEGRADED, summary unavailable, fall back to view='full'.
        module.run_sysinternals_bytes = lambda name, args, timeout_seconds=180, max_bytes=0: b"not xml"
        unparsed = module.collect_autoruns("lt", view="summary")
        assert unparsed["status"] == "DEGRADED"
        assert unparsed["data"]["summary_available"] is False
        assert unparsed["data"]["fallback"]["view"] == "full"
        assert unparsed["data"]["autoruns_snapshot_id"] is None and unparsed["data"]["drilldown"] is None
        assert not unparsed["snapshot_id"].startswith("ars_"), "no Autoruns snapshot is advertised"

        # Hitting the row limit leaves a partial snapshot: DEGRADED, flagged as
        # truncated, and the message says to re-collect per category selector.
        outputs.pop("t")
        outputs.pop("e")
        module.run_sysinternals_bytes = fake_autorunsc(outputs, calls)
        original_limit = module.autoruns_view.MAX_SNAPSHOT_ROWS
        module.autoruns_view.MAX_SNAPSHOT_ROWS = 3
        try:
            capped = module.collect_autoruns("*", view="summary")
        finally:
            module.autoruns_view.MAX_SNAPSHOT_ROWS = original_limit
        assert capped["status"] == "DEGRADED"
        assert capped["data"]["rows_truncated"] is True
        assert capped["data"]["row_count"] == 3
        assert "category selector" in capped["data"]["message"]
        assert capped["data"]["incomplete_selectors"] == list(xml.SELECTOR_ORDER[1:]), capped["data"]["incomplete_selectors"]
        capped_page = module.read_autoruns_snapshot(capped["data"]["autoruns_snapshot_id"])
        assert capped_page["data"]["rows_truncated"] is True

        # The output budget spans all selectors: later ones are not run once it is spent.
        big = xml_output([item("Big", "c:\\windows\\x.exe", "c:\\windows\\x.exe")])
        module.run_sysinternals_bytes = lambda name, args, timeout_seconds=180, max_bytes=0: big
        original_total = module.MAX_AUTORUNS_TOTAL_XML_BYTES
        module.MAX_AUTORUNS_TOTAL_XML_BYTES = len(big) * 2
        try:
            budgeted = module.collect_autoruns("*", view="summary")
        finally:
            module.MAX_AUTORUNS_TOTAL_XML_BYTES = original_total
        assert budgeted["status"] == "DEGRADED"
        assert len(budgeted["data"]["failed_selectors"]) == len(xml.SELECTOR_ORDER) - 2
        assert any("byte output budget" in note for note in budgeted["data"]["parse_errors"])

        # A real child process: output past the limit is cut and the run stopped.
        flood = "import sys; sys.stdout.buffer.write(b'x' * (8 * 1024 * 1024))"
        captured = module.bounded_capture([sys.executable, "-I", "-c", flood], 30, 1024 * 1024)
        assert captured["output_limited"] is True and len(captured["stdout"]) == 1024 * 1024
        slow = module.bounded_capture([sys.executable, "-I", "-c", "import time; time.sleep(30)"], 0.5, 1024)
        assert slow["timed_out"] is True
        done = module.bounded_capture([sys.executable, "-I", "-c", "print('ok')"], 30, 1024)
        assert done["returncode"] == 0 and done["stdout"].strip() == b"ok" and not done["output_limited"]

        # Service names that cannot be a registry key name stay in the combined category.
        assert original_kind("a\\b") == xml.SELECTOR_CATEGORIES["s"]
        assert original_kind("") == xml.SELECTOR_CATEGORIES["s"]
        font = {"entry_location": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Font Drivers"}
        assert module._autoruns_category("s", font) == "Drivers"
    finally:
        module.run_sysinternals_bytes = original_bytes
        module.run_sysinternals_tool = original_text
        module._service_kind = original_kind


def test_decoy_rows_cannot_fill_the_summary() -> None:
    """Planted rows with every cheap flag must not push out a row with one rarer flag."""
    decoy_flags = [
        "empty_company",
        "user_or_shared_data_path",
        "script_host_launcher",
        "script_file_target",
        "encoded_or_remote_reference",
    ]
    rows = [
        {"row_index": index, "category": "Logon", "entry": f"decoy{index}", "flags": list(decoy_flags), "values": {}}
        for index in range(500)
    ]
    rows.append({"row_index": 500, "category": "Services", "entry": "real", "flags": ["image_file_not_found"], "values": {}})
    rows.append({"row_index": 501, "category": "Logon", "entry": "quiet", "flags": ["empty_company"], "values": {}})
    parsed = {"rows": rows, "columns": [], "parse_errors": [], "truncated": False}
    summary = autoruns.build_summary(
        parsed, snapshot_id="s", raw="x", category_selector="*", collected_at_utc="t"
    )
    shown = {row["entry"]: row for row in summary["flagged_rows"]}
    assert len(summary["flagged_rows"]) == autoruns.MAX_FLAGGED_ROWS
    assert shown["real"]["shown_for_flag"] == "image_file_not_found"
    # A one-flag row wins its flag's reservation over the many-flag decoys.
    assert shown["quiet"]["shown_for_flag"] == "empty_company"
    assert summary["flagged_rows_truncated"] is True and summary["flagged_rows_paging_required"] is True
    # Review order is kept: many-flag rows first, reserved rows by their own flag count.
    assert summary["flagged_rows"][-1]["entry"] in {"real", "quiet"}

    # Below the cap nothing is reserved and every flagged row is shown.
    few = {"rows": rows[495:], "columns": [], "parse_errors": [], "truncated": False}
    small = autoruns.build_summary(few, snapshot_id="s", raw="x", category_selector="*", collected_at_utc="t")
    assert len(small["flagged_rows"]) == 7 and not any("shown_for_flag" in row for row in small["flagged_rows"])
    assert small["flagged_rows_paging_required"] is False

    # Same-flag decoys can still hide a row from the summary; paging every flagged
    # row from offset 0 recovers it, each row exactly once.
    hidden = [
        {"row_index": index, "category": "Logon", "entry": f"d{index}", "flags": ["empty_company"], "values": {}}
        for index in range(300)
    ]
    hidden.append({"row_index": 300, "category": "Logon", "entry": "target", "flags": ["empty_company"], "values": {}})
    flood = {"rows": hidden, "columns": [], "parse_errors": [], "truncated": False}
    crowded = autoruns.build_summary(flood, snapshot_id="s", raw="x", category_selector="*", collected_at_utc="t")
    assert "target" not in {row["entry"] for row in crowded["flagged_rows"]}
    assert crowded["flagged_rows_paging_required"] is True
    snapshot = {
        "snapshot_id": "s",
        "collected_at_utc": "t",
        "category_selector": "*",
        "output_text_sha256": crowded["output_text_sha256"],
        "parsed": flood,
    }
    seen: list[int] = []
    offset: int | None = 0
    while offset is not None:
        page = autoruns.build_page(snapshot, offset=offset, limit=autoruns.MAX_PAGE_LIMIT // 2, flagged_only=True)
        seen.extend(row["row_index"] for row in page["rows"])
        offset = page["next_offset"]
    assert sorted(seen) == list(range(301))


def main() -> None:
    raw = test_parser()
    test_summary_and_pages(raw)
    test_decoy_rows_cannot_fill_the_summary()
    test_xml_parser()
    test_server_tools(raw)
    print("Autoruns summary and snapshot paging tests passed.")


if __name__ == "__main__":
    main()

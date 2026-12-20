"""Tool-level tests for the local-forensic MCP server (mcp-server/autoruns_mcp.py).

Every public tool is called with its runner replaced by a recorder, so no
Sysinternals binary is executed. On Windows, the fixed PowerShell scripts also
run for real with their evidence queries replaced. The tests check that:
- invalid arguments are refused before any runner is called;
- each tool passes its fixed script and only FORENSIC_* inputs to the runner;
- results come back as Evidence Envelopes with the right tool name and target;
- the runners map process failures, timeouts and bad output to error results.

Source-only: the MCP SDK is replaced by a stub, and the ledger is off.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import types
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = ROOT / "mcp-server" / "autoruns_mcp.py"


def load_module() -> types.ModuleType:
    os.environ["MYIRTEAM_LEDGER"] = "off"
    os.environ.pop("MYIRTEAM_LEGACY_RESPONSE_FORMAT", None)
    import importlib.util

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
    spec = importlib.util.spec_from_file_location("local_forensic_tools_test", MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Recorder:
    """Stands in for run_powershell_json / run_sysinternals_tool."""

    def __init__(self, result: Any) -> None:
        self.result = result
        self.calls: list[tuple[Any, ...]] = []

    def powershell(self, script: str, env_overrides: dict[str, str] | None = None, timeout_seconds: int = 120) -> Any:
        self.calls.append((script, dict(env_overrides or {}), timeout_seconds))
        return self.result

    def sysinternals(
        self, tool_name: str, args: list[str], timeout_seconds: int = 180, ok_exit_codes: Any = None
    ) -> Any:
        self.calls.append((tool_name, list(args), timeout_seconds))
        self.ok_exit_codes = ok_exit_codes
        return self.result


def assert_envelope(envelope: Any, tool: str, target_type: str, target_identifier: str | None = None) -> dict:
    assert isinstance(envelope, dict) and envelope.get("schema_version") == "1.0", envelope
    assert envelope["tool"] == f"local-forensic/{tool}", envelope["tool"]
    assert envelope["target"]["type"] == target_type, envelope["target"]
    if target_identifier is not None:
        assert envelope["target"]["identifier"] == target_identifier, envelope["target"]
    return envelope


def assert_only_forensic_inputs(env: dict[str, str]) -> None:
    assert all(key.startswith("FORENSIC_") for key in env), env


def check_powershell_tools(m: types.ModuleType) -> None:
    original = m.run_powershell_json
    try:
        # --- list_running_processes
        rec = Recorder([{"ProcessId": 4, "Name": "System"}])
        m.run_powershell_json = rec.powershell
        env = assert_envelope(m.list_running_processes(["4", " 4 ", ""]), "list_running_processes", "live_process", "4")
        assert env["status"] == "SUCCESS" and env["data"]["matched_processes"] == 1
        script, overrides, _ = rec.calls[-1]
        assert script == m.PS_LIST_RUNNING_PROCESSES
        assert json.loads(overrides["FORENSIC_PROCESS_FILTERS_JSON"]) == ["4"]
        rec.result = {"ProcessId": 8, "Name": "single"}  # PowerShell 5.1 single-object shape
        assert m.list_running_processes()["data"]["processes"] == [{"ProcessId": 8, "Name": "single"}]
        rec.result = {"error": "PowerShell command failed."}
        assert m.list_running_processes()["status"] == "FAILED"
        calls = len(rec.calls)
        refused = m.list_running_processes([str(i) for i in range(m.MAX_IDENTIFIER_COUNT + 1)])
        assert refused["status"] == "FAILED" and len(rec.calls) == calls, "validation must precede the query"

        # --- build_process_tree_snapshot: parents resolved from one unfiltered snapshot
        rec.result = [
            {"ProcessId": 4, "Name": "System", "ParentProcessId": 0},
            {"ProcessId": 100, "Name": "cmd.exe", "ParentProcessId": 4, "ExecutablePath": "C:\\W\\cmd.exe"},
            {"ProcessId": 200, "Name": "orphan.exe", "ParentProcessId": 999},
        ]
        calls = len(rec.calls)
        tree = assert_envelope(m.build_process_tree_snapshot(), "build_process_tree_snapshot", "live_process")
        assert tree["status"] == "SUCCESS" and tree["data"]["process_count"] == 3, tree["data"]
        by_pid = {row["ProcessId"]: row for row in tree["data"]["processes"]}
        assert by_pid[100]["ParentObserved"] is True and by_pid[100]["ParentName"] == "System"
        assert by_pid[200]["ParentObserved"] is False and by_pid[200]["ParentName"] is None
        assert len(rec.calls) == calls + 1
        assert json.loads(rec.calls[-1][1]["FORENSIC_PROCESS_FILTERS_JSON"]) == []
        filtered = m.build_process_tree_snapshot(["CMD.EXE"])
        assert [row["ProcessId"] for row in filtered["data"]["processes"]] == [100]
        assert filtered["data"]["processes"][0]["ParentName"] == "System"
        assert filtered["target"]["identifier"] == "CMD.EXE"
        assert [row["ProcessId"] for row in m.build_process_tree_snapshot(["c:\\w\\cmd.exe"])["data"]["processes"]] == [100]
        calls = len(rec.calls)
        refused = m.build_process_tree_snapshot([str(i) for i in range(m.MAX_IDENTIFIER_COUNT + 1)])
        assert refused["status"] == "FAILED" and len(rec.calls) == calls
        # Malformed rows are counted, never raised on (null rows, non-numeric PIDs).
        rec.result = [
            None,
            "text",
            {"ProcessId": "N/A", "Name": "odd.exe", "ParentProcessId": "x"},
            {"ProcessId": 4, "Name": "System", "ParentProcessId": 0},
            {"ProcessId": 300, "Name": "child.exe", "ParentProcessId": "4"},
            {"ProcessId": True, "Name": "bool.exe", "ParentProcessId": None},
        ]
        messy = m.build_process_tree_snapshot()
        assert messy["status"] == "SUCCESS", messy["data"]
        assert messy["data"]["malformed_row_count"] == 2 and messy["data"]["process_count"] == 4
        messy_rows = {row["Name"]: row for row in messy["data"]["processes"]}
        assert messy_rows["child.exe"]["ParentName"] == "System", "string parent IDs still resolve"
        assert messy_rows["System"]["ParentObserved"] is False, "PID 0 is not an observable parent"
        assert messy_rows["odd.exe"]["ParentObserved"] is False
        assert [row["Name"] for row in m.build_process_tree_snapshot(["odd.exe"])["data"]["processes"]] == ["odd.exe"]
        assert m._as_pid(True) is None and m._as_pid(-1) is None and m._as_pid("12") == 12

        rec.result = {"error": "PowerShell executable was not found."}
        assert m.build_process_tree_snapshot()["status"] == "FAILED"

        # --- list_loaded_dlls
        rec.result = {"ModuleName": "ntdll.dll"}
        dlls = assert_envelope(m.list_loaded_dlls(' "1234" '), "list_loaded_dlls", "live_process", "1234")
        assert dlls["data"]["results"] == [{"ModuleName": "ntdll.dll"}]
        assert rec.calls[-1][0] == m.PS_LIST_LOADED_DLLS
        assert rec.calls[-1][1] == {"FORENSIC_PROCESS_IDENTIFIER": "1234"}
        calls = len(rec.calls)
        for bad in ("", "a;b", "x" * 261, "name with space"):
            assert m.list_loaded_dlls(bad)["status"] == "FAILED", bad
        assert len(rec.calls) == calls

        # --- list_services / list_scheduled_tasks
        rec.result = [{"Name": "svc"}]
        services = assert_envelope(m.list_services(["svc", "svc"]), "list_services", "live_host")
        assert services["data"]["service_count"] == 1
        assert rec.calls[-1][0] == m.PS_LIST_SERVICES
        assert json.loads(rec.calls[-1][1]["FORENSIC_SERVICE_FILTERS_JSON"]) == ["svc"]
        calls = len(rec.calls)
        assert m.list_services(["bad\nname"])["status"] == "FAILED" and len(rec.calls) == calls

        tasks = assert_envelope(m.list_scheduled_tasks(["\\T"], max_tasks=7), "list_scheduled_tasks", "live_host")
        assert tasks["data"]["task_count"] == 1
        script, overrides, timeout = rec.calls[-1]
        assert script == m.PS_LIST_SCHEDULED_TASKS and overrides["FORENSIC_MAX_TASKS"] == "7" and timeout == 180
        calls = len(rec.calls)
        assert m.list_scheduled_tasks(max_tasks=m.MAX_TASK_COUNT + 1)["status"] == "FAILED"
        assert m.list_scheduled_tasks(max_tasks=0)["status"] == "FAILED"
        assert len(rec.calls) == calls

        # --- fixed-query tools without inputs
        rec.result = {"Filters": []}
        for tool, script_name in (
            ("list_wmi_subscriptions", "PS_LIST_WMI_SUBSCRIPTIONS"),
            ("list_local_users_and_admins", "PS_LIST_LOCAL_USERS_AND_ADMINS"),
        ):
            envelope = assert_envelope(getattr(m, tool)(), tool, "live_host")
            assert envelope["data"]["result"] == {"Filters": []}
            assert rec.calls[-1][0] == getattr(m, script_name) and rec.calls[-1][1] == {}

        # --- bounded tools
        defender = assert_envelope(m.collect_defender_context(max_detections=5), "collect_defender_context", "live_host")
        assert rec.calls[-1][0] == m.PS_COLLECT_DEFENDER_CONTEXT and rec.calls[-1][1] == {"FORENSIC_MAX_DETECTIONS": "5"}
        assert defender["status"] == "SUCCESS"
        network = assert_envelope(m.collect_network_context(max_entries=9), "collect_network_context", "live_host")
        assert rec.calls[-1][0] == m.PS_COLLECT_NETWORK_CONTEXT and rec.calls[-1][1] == {"FORENSIC_MAX_ENTRIES": "9"}
        assert network["status"] == "SUCCESS"
        calls = len(rec.calls)
        assert m.collect_defender_context(max_detections=501)["status"] == "FAILED"
        assert m.collect_network_context(max_entries="many")["status"] == "FAILED"
        assert len(rec.calls) == calls

        # --- get_file_metadata
        metadata = m.get_file_metadata(' "C:\\Temp\\a.exe" ', include_hashes=False)
        assert_envelope(metadata, "get_file_metadata", "live_file")
        script, overrides, timeout = rec.calls[-1]
        assert script == m.PS_GET_FILE_METADATA and timeout == 300
        assert overrides["FORENSIC_INCLUDE_HASHES"] == "0" and overrides["FORENSIC_FILE_PATH"].endswith("a.exe")
        calls = len(rec.calls)
        assert m.get_file_metadata("   ")["status"] == "FAILED" and len(rec.calls) == calls

        for call in rec.calls:
            assert_only_forensic_inputs(call[1])
    finally:
        m.run_powershell_json = original


def check_event_log_tools(m: types.ModuleType) -> None:
    original = m.run_powershell_json
    rec = Recorder([{"Id": 4624}])
    m.run_powershell_json = rec.powershell
    try:
        events = m.collect_event_log_events(
            " Security ", [4624, "4625", 4624], "2026-07-18T00:00:00Z", "2026-07-18T02:00:00+01:00", 50
        )
        assert_envelope(events, "collect_event_log_events", "live_event_log", "Security")
        data = events["data"]
        assert data["resolved_channel"] == "Security" and data["event_ids"] == [4624, 4625]
        assert data["end_time_utc"] == "2026-07-18T01:00:00+00:00"
        script, overrides, timeout = rec.calls[-1]
        assert script == m.PS_COLLECT_EVENT_LOG_INTERNAL and timeout == 180
        assert overrides["FORENSIC_EVENT_CHANNEL"] == "Security" and overrides["FORENSIC_MAX_EVENTS"] == "50"
        assert json.loads(overrides["FORENSIC_EVENT_IDS_JSON"]) == [4624, 4625]

        calls = len(rec.calls)
        for kwargs in (
            {"channel": "Application"},
            {"channel": "security", "event_ids": [70000]},
            {"channel": "security", "start_time_utc": "2026-07-18T00:00:00"},  # no offset
            {"channel": "security", "start_time_utc": "2026-07-18T02:00:00Z", "end_time_utc": "2026-07-18T01:00:00Z"},
            {"channel": "security", "max_events": m.MAX_EVENT_COUNT + 1},
        ):
            refused = m.collect_event_log_events(**kwargs)
            assert refused["status"] == "FAILED", kwargs
        assert len(rec.calls) == calls, "invalid event queries must not run PowerShell"

        bundle = m.collect_ir_event_bundle(max_events_per_channel=3)
        assert_envelope(bundle, "collect_ir_event_bundle", "live_event_log", "IR_EVENT_BUNDLE")
        queried = [call[1]["FORENSIC_EVENT_CHANNEL"] for call in rec.calls[calls:]]
        assert queried == [
            m.ALLOWED_EVENT_CHANNELS[name]
            for name in (
                "security", "system", "powershell", "defender",
                "taskscheduler", "rdp_connection", "rdp_session", "wmi",
            )
        ]
        assert all(call[1]["FORENSIC_MAX_EVENTS"] == "3" for call in rec.calls[calls:])
        calls = len(rec.calls)
        assert m.collect_ir_event_bundle(start_time_utc="yesterday")["status"] == "FAILED"
        assert len(rec.calls) == calls
    finally:
        m.run_powershell_json = original


def check_sysinternals_tools(m: types.ModuleType, temp: Path) -> None:
    original = m.run_sysinternals_tool
    rec = Recorder("c:\\x\\sample.bin:\n\tVerified:\tSigned\n")
    m.run_sysinternals_tool = rec.sysinternals
    try:
        sample = temp / "sample.bin"
        sample.write_bytes(b"MZ")
        signature = assert_envelope(m.check_file_signatures(str(sample)), "check_file_signatures", "live_file", str(sample))
        assert signature["data"]["output"] == rec.result and signature["data"]["verified"] == "Signed"
        tool_name, args, _ = rec.calls[-1]
        assert tool_name == "sigcheck" and args[-1] == str(sample.resolve()) and "-h" in args
        # Sigcheck refuses -i (signers) with CSV output, so the call must not ask for CSV.
        assert "-i" in args and not any(arg.startswith("-c") for arg in args), args
        # With -i sigcheck exits 1 for signed and unsigned files alike.
        assert rec.ok_exit_codes == frozenset({0, 1}), rec.ok_exit_codes

        # verified comes only from the line right after the path line; a forged
        # "Verified:" in a later value taken from the file is not read.
        rec.result = (
            "c:\\x\\sample.bin:\n\tVerified:\tUnsigned\n\tCompany:\tEvil\n\tVerified:\tSigned\n"
        )
        assert m.check_file_signatures(str(sample))["data"]["verified"] == "Unsigned"
        # Without a Verified record on the expected line the call fails, since exit
        # code 1 is accepted: no result without a signature state.
        for output in ("c:\\x\\sample.bin:\n\tCompany:\tx\n\tVerified:\tSigned\n", "", "Access is denied.\n"):
            rec.result = output
            assert str(m.check_file_signatures(str(sample))["data"]).startswith(
                "Error: sigcheck returned no signature result"
            ), output
        # U+2028 in the path line does not move the line verified is read from.
        rec.result = "c:\\x\\a\u2028b:\n\tVerified:\tUnsigned\n"
        assert m.parse_sigcheck_verified(rec.result) == "Unsigned"
        assert str(m.check_file_signatures(str(sample) + "\u2028")["data"]).startswith(
            "Error: file_path contains control"
        )
        rec.result = "Path,Verified\nx,Signed\n"
        calls = len(rec.calls)
        assert str(m.check_file_signatures(str(sample) + "\n")["data"]).startswith("Error: file_path contains control")
        assert len(rec.calls) == calls
        calls = len(rec.calls)
        missing = m.check_file_signatures(str(temp / "missing.bin"))
        assert str(missing["data"]).startswith("File not found") and len(rec.calls) == calls

        batch = m.check_file_signatures_batch([str(sample), str(sample), " "])
        assert_envelope(batch, "check_file_signatures_batch", "live_host")
        assert batch["data"]["requested_count"] == 1 and len(rec.calls) == calls + 1
        calls = len(rec.calls)
        assert m.check_file_signatures_batch([])["status"] == "FAILED"
        too_many = [str(temp / f"f{i}") for i in range(m.MAX_BATCH_FILES + 1)]
        assert m.check_file_signatures_batch(too_many)["status"] == "FAILED"
        assert len(rec.calls) == calls

        connections = m.list_network_connections("svchost.exe")
        assert_envelope(connections, "list_network_connections", "live_process", "svchost.exe")
        assert rec.calls[-1] == ("tcpvcon", ["-a", "-c", "-n", "svchost.exe"], 180)
        assert_envelope(m.list_network_connections(), "list_network_connections", "live_host")
        assert rec.calls[-1][1] == ["-a", "-c", "-n"]

        handles = m.list_open_handles("1234")
        assert_envelope(handles, "list_open_handles", "live_process", "1234")
        assert rec.calls[-1] == ("handle", ["-nobanner", "-p", "1234"], 600)
        assert_envelope(m.list_open_handles("notepad"), "list_open_handles", "live_host", "notepad")
        assert rec.calls[-1][1] == ["-nobanner", "notepad"]
        original_bytes, m.run_sysinternals_bytes = m.run_sysinternals_bytes, rec.sysinternals
        for path in ("C:/data/sample one.txt", "C:\\", "C:\\data\\-a", "C:/data/-a"):
            m.list_open_handles(path)
            assert rec.calls[-1][:2] == ("handle", ["-nobanner", "\\"])
        m.run_sysinternals_bytes = original_bytes
        calls = len(rec.calls)
        for bad in ("", "  ", "a\nb", "x" * (m.MAX_HANDLE_TARGET_LENGTH + 1)):
            assert m.list_open_handles(bad)["status"] == "FAILED", bad
        assert len(rec.calls) == calls

        # A tool error string is a FAILED envelope, not a success.
        rec.result = "Error: required tool not found: X"
        assert m.list_network_connections()["status"] == "FAILED"
    finally:
        m.run_sysinternals_tool = original


class FakeCompleted:
    def __init__(self, returncode: int, stdout: Any, stderr: Any) -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def check_runners(m: types.ModuleType, temp: Path) -> None:
    original_run = m.subprocess.run
    original_tools_dir = m.TOOLS_DIR
    original_find = m.find_powershell
    seen: list[dict[str, Any]] = []
    outcome: dict[str, Any] = {}

    def fake_run(cmd, **kwargs):
        seen.append({"cmd": cmd, **kwargs})
        if "raise" in outcome:
            raise outcome["raise"]
        return outcome["result"]

    m.subprocess.run = fake_run
    try:
        # --- run_sysinternals_tool
        m.TOOLS_DIR = temp / "Sysinternals Suite"
        m.TOOLS_DIR.mkdir()
        assert m.run_sysinternals_tool("evil", []).startswith("Error: Unsupported bundled tool")
        assert m.run_sysinternals_tool("autorunsc", []).startswith(
            "Error: Sysinternals autorunsc64.exe executable not found"
        )
        assert seen == [], "a missing or unknown tool must not be executed"
        exe = m.TOOLS_DIR / "autorunsc64.exe"
        exe.write_bytes(b"MZ")
        # Not the tested build and no pin of its own: refused before it runs.
        refused = m.run_sysinternals_tool("autorunsc", [])
        assert "SHA-256 does not match" in refused and seen == [], refused
        os.environ["AUTORUNSC_EXPECTED_SHA256"] = hashlib.sha256(b"MZ").hexdigest().upper()

        # A DLL (or anything else a tool could load) next to the tools: refused.
        (m.TOOLS_DIR / "version.dll").write_bytes(b"planted")
        refused = m.run_sysinternals_tool("autorunsc", [])
        assert "version.dll" in refused and seen == [], refused
        assert "version.dll" in m.run_sysinternals_bytes("autorunsc", []) and seen == []
        (m.TOOLS_DIR / "version.dll").unlink()
        (m.TOOLS_DIR / "Eula.txt").write_text("eula", encoding="utf-8")
        (m.TOOLS_DIR / "procexp64.exe").write_bytes(b"other suite tool")

        outcome["result"] = FakeCompleted(0, "ok".encode("utf-16"), b"banner")
        assert m.run_sysinternals_tool("autorunsc", ["-a", "*"], timeout_seconds=9) == "ok"
        # It runs from the real path of the file that was checked.
        assert Path(seen[-1]["cmd"][0]).samefile(exe)
        assert seen[-1]["cmd"][1:] == ["-accepteula", "-a", "*"] and seen[-1]["timeout"] == 9
        assert seen[-1]["check"] is False and seen[-1]["capture_output"] is True
        outcome["result"] = FakeCompleted(0, b"", b"stderr only")
        assert m.run_sysinternals_tool("autorunsc", []) == "stderr only"
        outcome["result"] = FakeCompleted(1, b"accepted", b"")
        assert m.run_sysinternals_tool("autorunsc", [], ok_exit_codes=frozenset({0, 1})) == "accepted"
        outcome["result"] = FakeCompleted(5, b"", b"")
        assert m.run_sysinternals_tool("autorunsc", []) == (
            "Error: autorunsc64.exe exited with code 5.\nNo tool output was returned."
        )
        outcome["raise"] = subprocess.TimeoutExpired("x", 1)
        assert "timed out after" in m.run_sysinternals_tool("autorunsc", [], timeout_seconds=1)
        outcome["raise"] = OSError("denied")
        assert m.run_sysinternals_tool("autorunsc", []).startswith("Error executing autorunsc64.exe")
        outcome.pop("raise")

        # A file that appears next to the tool while it runs: its output is not used.
        def plant_during_run(cmd, **kwargs):
            (m.TOOLS_DIR / "late.dll").write_bytes(b"planted")
            return FakeCompleted(0, b"ok", b"")

        m.subprocess.run = plant_during_run
        late = m.run_sysinternals_tool("autorunsc", [])
        assert late.startswith("Error:") and "appeared in its folder" in late, late
        m.subprocess.run = fake_run
        (m.TOOLS_DIR / "late.dll").unlink()

        # --- run_powershell_json
        m.find_powershell = lambda: None
        calls = len(seen)
        assert m.run_powershell_json("x") == {"error": "PowerShell executable was not found."}
        assert len(seen) == calls
        m.find_powershell = lambda: "pwsh"
        os.environ["MYIRTEAM_TEST_INHERITED"] = "kept"
        outcome["result"] = FakeCompleted(0, '\ufeff[{"a": 1}]\n', "")
        assert m.run_powershell_json("SCRIPT", {"FORENSIC_X": "1"}, timeout_seconds=7) == [{"a": 1}]
        call = seen[-1]
        assert call["cmd"] == ["pwsh", "-NoProfile", "-NonInteractive", "-Command", "SCRIPT"]
        assert call["env"]["FORENSIC_X"] == "1" and call["env"]["MYIRTEAM_TEST_INHERITED"] == "kept"
        # A module planted in a user module folder must not load (GHSA-363q-244p-66m2).
        assert call["env"]["PSModulePath"] == str(Path("pwsh").parent / "Modules"), call["env"]
        assert call["timeout"] == 7 and "FORENSIC_X" not in os.environ, "overrides must not leak"
        outcome["result"] = FakeCompleted(0, "  \n", "")
        assert m.run_powershell_json("x") == []
        outcome["result"] = FakeCompleted(0, "not json", "")
        assert m.run_powershell_json("x") == {"error": "PowerShell returned invalid JSON.", "raw_output": "not json"}
        outcome["result"] = FakeCompleted(1, "", "Access denied")
        assert m.run_powershell_json("x") == {"error": "PowerShell command failed.", "details": "Access denied"}
        outcome["raise"] = subprocess.TimeoutExpired("x", 2)
        assert m.run_powershell_json("x", timeout_seconds=2)["error"].startswith("PowerShell command timed out")
        outcome["raise"] = OSError("nope")
        assert m.run_powershell_json("x")["error"].startswith("Unable to start PowerShell")
    finally:
        m.subprocess.run = original_run
        m.TOOLS_DIR = original_tools_dir
        m.find_powershell = original_find
        os.environ.pop("AUTORUNSC_EXPECTED_SHA256", None)
        os.environ.pop("MYIRTEAM_TEST_INHERITED", None)


def check_inventory_tools(m: types.ModuleType, temp: Path) -> None:
    original_ps = m.run_powershell_json
    original_tools_dir = m.TOOLS_DIR
    original_base = m.BASE_DIR
    try:
        # --- get_forensic_context: bundled tool inventory with version rows
        m.TOOLS_DIR = temp / "tools"
        m.TOOLS_DIR.mkdir()
        autorunsc = m.TOOLS_DIR / "autorunsc64.exe"
        autorunsc.write_bytes(b"autoruns")
        responses = [
            {"ComputerName": "HOST"},
            {"tools": [{"path": str(autorunsc.resolve()).upper(), "file_version": "14.1", "product_version": "14.1"}]},
        ]
        seen: list[tuple[str, dict]] = []

        def fake_ps(script, env_overrides=None, timeout_seconds=120):
            seen.append((script, dict(env_overrides or {})))
            return responses[len(seen) - 1]

        m.run_powershell_json = fake_ps
        context = assert_envelope(m.get_forensic_context(), "get_forensic_context", "live_host")
        assert [script for script, _ in seen] == [m.PS_GET_FORENSIC_CONTEXT_HOST, m.PS_GET_FORENSIC_CONTEXT_VERSION]
        assert len(json.loads(seen[1][1]["FORENSIC_TOOL_PATHS_JSON"])) == len(m.TOOL_NAMES)
        rows = {row["name"]: row for row in context["data"]["bundled_tools"]}
        assert rows["autorunsc64.exe"]["sha256"] == hashlib.sha256(b"autoruns").hexdigest()
        assert rows["autorunsc64.exe"]["file_version"] == "14.1", "version lookup is case-insensitive"
        assert rows["sigcheck64.exe"]["exists"] is False and "sha256" not in rows["sigcheck64.exe"]
        # The inventory reports the same pin check a run makes.
        assert rows["autorunsc64.exe"]["pin_verified"] is False
        assert "SHA-256 does not match" in rows["autorunsc64.exe"]["pin_error"]

        # --- get_external_tool_inventory
        base = temp / "base"
        (base / "External Tools" / "Demo").mkdir(parents=True)
        m.BASE_DIR = base
        missing = assert_envelope(m.get_external_tool_inventory(), "get_external_tool_inventory", "project_contract")
        assert missing["data"]["status"] == "MANIFEST_NOT_FOUND"
        manifest_path = base / "External Tools" / "external_tools_manifest.json"
        manifest_path.write_text("{broken", encoding="utf-8")
        assert m.get_external_tool_inventory()["status"] == "FAILED"
        tool_file = base / "External Tools" / "Demo" / "demo.exe"
        tool_file.write_bytes(b"demo")
        manifest_path.write_text(
            json.dumps(
                {
                    "tools": [
                        {"id": "demo", "stable_relative_path": "External Tools/Demo/demo.exe",
                         "sha256": hashlib.sha256(b"demo").hexdigest().upper()},
                        {"id": "drifted", "stable_relative_path": "External Tools/Demo/demo.exe", "sha256": "00"},
                        {"id": "absent", "stable_relative_path": "External Tools/Demo/none.exe", "sha256": "00"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        inventory = m.get_external_tool_inventory()
        tools = {row["id"]: row for row in inventory["data"]["tools"]}
        assert tools["demo"]["sha256_matches_manifest"] is True
        assert tools["drifted"]["sha256_matches_manifest"] is False
        assert tools["absent"]["exists"] is False and "sha256" not in tools["absent"]
    finally:
        m.run_powershell_json = original_ps
        m.TOOLS_DIR = original_tools_dir
        m.BASE_DIR = original_base


def check_tool_call_guard(temp: Path) -> None:
    """static_validate's tools_calling_tools guard catches sync and async offenders."""
    spec = importlib.util.spec_from_file_location("static_validate_for_tools", ROOT / "tests" / "static_validate.py")
    assert spec and spec.loader
    validator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(validator)
    assert validator.tools_calling_tools(MODULE_PATH) == []
    offender = temp / "server" / "server.py"
    offender.parent.mkdir()
    offender.write_text(
        "@mcp.tool()\n"
        "def a():\n    return 1\n\n"
        "@mcp.tool()\n"
        "async def b():\n    return a()\n\n"
        "def helper():\n    return 2\n\n"
        "@mcp.tool()\n"
        "def c():\n    return helper()\n",
        encoding="utf-8",
    )
    assert validator.tools_calling_tools(offender) == ["server/b -> a"]


def check_untrusted_host_paths(m: types.ModuleType, temp: Path) -> None:
    """Paths read from a triaged host must not reach the network or PATH."""
    original = m.run_sysinternals_tool
    rec = Recorder("unused")
    m.run_sysinternals_tool = rec.sysinternals
    try:
        for path in (
            "\\\\attacker.invalid\\share\\upd.exe",
            "//attacker.invalid/share/upd.exe",
            "\\\\attacker.invalid@SSL\\DavWWWRoot\\upd.exe",
            "\\\\?\\UNC\\attacker.invalid\\share\\upd.exe",
            "\\\\.\\pipe\\x",
        ):
            try:
                m.normalize_file_path(path)
            except ValueError as exc:
                assert "network" in str(exc), exc
            else:
                raise AssertionError(f"network path accepted: {path}")
            result = m.check_file_signatures(path)
            assert "network" in json.dumps(result), result
        assert rec.calls == [], "sigcheck must not run for a network path"
        for option in ("-a", "/s", "-u"):
            refused = m.list_open_handles(option)
            assert "not an option" in json.dumps(refused), refused
        refused = m.list_network_connections("-a")
        assert "PID or simple process name" in json.dumps(refused), refused
        assert rec.calls == [], "no Sysinternals tool may run for an option-like argument"
        local = temp / "local.bin"
        local.write_bytes(b"MZ")
        assert m.normalize_file_path(str(local)) == local.resolve()
        # Only well-known path variables expand, so a host-supplied path cannot
        # echo a secret from the server's environment.
        os.environ["MYIRTEAM_TEST_SECRET"] = "sk-not-real"
        try:
            echoed = m.normalize_file_path("C:\\%MYIRTEAM_TEST_SECRET%\\x.exe")
            assert "sk-not-real" not in str(echoed), echoed
        finally:
            os.environ.pop("MYIRTEAM_TEST_SECRET", None)
    finally:
        m.run_sysinternals_tool = original

    planted = temp / "planted"
    planted.mkdir()
    for name in ("pwsh.exe", "powershell.exe"):
        (planted / name).write_bytes(b"MZ")
    saved_path = os.environ.get("PATH", "")
    saved_cwd = os.getcwd()
    os.environ["PATH"] = str(planted) + os.pathsep + saved_path
    os.chdir(planted)
    try:
        found = m.find_powershell()
    finally:
        os.chdir(saved_cwd)
        os.environ["PATH"] = saved_path
    if os.name == "nt":
        assert found is not None
        resolved = Path(found)
        assert resolved.parts[-3:] == ("WindowsPowerShell", "v1.0", "powershell.exe"), found
        assert resolved.parent.parent.parent.name.casefold() == "system32", found
        assert not resolved.is_relative_to(planted), found
    else:
        assert found is None, found


def check_synthetic_live_scripts(m: types.ModuleType) -> None:
    """Run the fixed scripts with every evidence query replaced by synthetic functions."""
    if not m.find_powershell():
        return
    services = m.run_powershell_json(
        "function Get-CimInstance { 1..501 | ForEach-Object { [PSCustomObject]@{ Name = 'Synthetic' } } }\n"
        + m.PS_LIST_SERVICES, {"FORENSIC_SERVICE_FILTERS_JSON": "[]"},
    )
    assert services["total_count"] == 501 and services["truncated"] and len(services["services"]) == 500
    # Windows PowerShell 5.1 does not unroll a JSON array: no filter meant no rows, and several matched nothing.
    rows = "function Get-CimInstance { 'alpha', 'beta', 'gamma' | ForEach-Object { [PSCustomObject]@{ Name = $_; ProcessId = 1 } } }\n"
    for filters, total in (("[]", 3), ('["alpha"]', 1), ('["alpha", "gamma"]', 2), ('["none"]', 0)):
        found = m.run_powershell_json(rows + m.PS_LIST_SERVICES, {"FORENSIC_SERVICE_FILTERS_JSON": filters})
        assert found["total_count"] == total, (filters, found)
        found = m.run_powershell_json(rows + m.PS_LIST_RUNNING_PROCESSES, {"FORENSIC_PROCESS_FILTERS_JSON": filters})
        found = [found] if isinstance(found, dict) else found or []
        assert len(found) == total, (filters, found)
    event_env = {"FORENSIC_EVENT_CHANNEL": "Synthetic", "FORENSIC_START_TIME_UTC": "", "FORENSIC_END_TIME_UTC": "",
                 "FORENSIC_MAX_EVENTS": "5"}
    for ids, expected in (("[]", "none"), ("[4624]", "4624"), ("[4624, 4625]", "4624,4625")):
        events = m.run_powershell_json(
            "function Get-WinEvent { param($FilterHashtable, $MaxEvents, $ErrorAction) [PSCustomObject]@{ RecordId = 1; "
            "ProviderName = $(if ($FilterHashtable.Id) { $FilterHashtable.Id -join ',' } else { 'none' }) } }\n"
            + m.PS_COLLECT_EVENT_LOG_INTERNAL, {**event_env, "FORENSIC_EVENT_IDS_JSON": ids},
        )
        assert events["status"] == "SUCCESS" and events["events"][0]["provider"] == expected, events
    # A log that cannot be opened is a failure, although Get-WinEvent says that nothing matched.
    for channel, status in (("Synthetic-No-Such-Log", "FAILED"), ("Application", "SUCCESS")):
        events = m.run_powershell_json(
            "function Get-WinEvent { throw 'No events were found that match the specified selection criteria.' }\n"
            + m.PS_COLLECT_EVENT_LOG_INTERNAL,
            {**event_env, "FORENSIC_EVENT_CHANNEL": channel, "FORENSIC_EVENT_IDS_JSON": "[]"},
        )
        assert events["status"] == status, events
    tasks = m.run_powershell_json(
        "function Get-ScheduledTask { 1..3 | ForEach-Object { [PSCustomObject]@{ TaskName = 'Synthetic' } } }\n"
        "function Get-ScheduledTaskInfo { throw 'Synthetic unavailable task info' }\n"
        + m.PS_LIST_SCHEDULED_TASKS, {"FORENSIC_TASK_FILTERS_JSON": "[]", "FORENSIC_MAX_TASKS": "2"},
    )
    assert tasks["total_count"] == 3 and tasks["truncated"] and len(tasks["tasks"]) == 2 and tasks["errors"]
    defender = m.run_powershell_json(
        "function Get-MpComputerStatus { return $null }\nfunction Get-MpPreference { return $null }\n"
        "function Get-MpThreatDetection { 1..3 | ForEach-Object { [PSCustomObject]@{ ThreatID = $_ } } }\n"
        + m.PS_COLLECT_DEFENDER_CONTEXT, {"FORENSIC_MAX_DETECTIONS": "2"},
    )
    assert defender["total_detection_count"] == 3 and defender["truncated"] and len(defender["detections"]) == 2
    network = m.run_powershell_json(
        "function Get-DnsClientCache { 1..3 }\nfunction Get-NetRoute { 1..4 }\n"
        "function Get-NetNeighbor { 1..5 }\nfunction Get-ItemProperty { return $null }\n"
        + m.PS_COLLECT_NETWORK_CONTEXT, {"FORENSIC_MAX_ENTRIES": "2"},
    )
    for key, total in (("dns_cache", 3), ("routes", 4), ("neighbors", 5)):
        assert network[key + "_total_count"] == total and network[key + "_truncated"]
        assert len(network[key]) == 2
    for failed in ("__EventFilter", "CommandLineEventConsumer", "ActiveScriptEventConsumer", "__FilterToConsumerBinding"):
        result = m.run_powershell_json(
            "function Get-CimInstance { param($Namespace, $ClassName, $ErrorAction) "
            "if ($ClassName -eq $env:FORENSIC_TEST_FAILURE) { throw 'Synthetic query failure' }; "
            "[PSCustomObject]@{ Name = 'Synthetic'; Filter = 'Synthetic' } }\n"
            + m.PS_LIST_WMI_SUBSCRIPTIONS, {"FORENSIC_TEST_FAILURE": failed},
        )
        assert len(result["errors"]) == 1
        assert sum(len(result[key]) for key in ("filters", "command_line_consumers", "active_script_consumers", "bindings")) == 3


def check_paging(m: types.ModuleType) -> None:
    """Large responses stay small, and paging returns every row exactly once."""
    limit = m.paging.MAX_RESPONSE_CHARS
    processes = [{"ProcessId": number, "Name": f"p{number}.exe", "CommandLine": "x" * 300} for number in range(900)]
    events = [{"event_id": 4104, "record_id": number, "message": "s" * 12000, "properties": [1] * 5000}
              for number in range(30)]
    original = m.run_powershell_json
    try:
        m.run_powershell_json = Recorder(processes).powershell
        result = m.list_running_processes()
        data = result["data"]
        assert result["status"] == "SUCCESS" and len(json.dumps(data)) < limit + 5000
        assert data["matched_processes"] == 900
        section = data["paging"]["incomplete_sections"][0]
        assert section["section"] == "processes" and section["total_rows"] == 900
        assert section["returned"] == len(data["processes"]) == section["next_offset"]
        snapshot_id = data["paging"]["live_snapshot_id"]
        seen, offset = list(data["processes"]), section["next_offset"]
        while offset is not None:
            page = m.read_live_snapshot(snapshot_id, "processes", offset, 500)["data"]
            assert len(json.dumps(page)) < limit + 5000
            seen += page["rows"]
            offset = page["next_offset"]
        assert seen == processes
        found = m.read_live_snapshot(snapshot_id, "processes", contains="P77.EXE")["data"]
        assert [row["ProcessId"] for row in found["rows"]] == [77] and found["total_matching"] == 1

        m.run_powershell_json = Recorder({"status": "SUCCESS", "count": 30, "events": events}).powershell
        bundle = m.collect_ir_event_bundle()["data"]
        assert len(json.dumps(bundle)) < limit + 8000, len(json.dumps(bundle))
        assert len(bundle["queries"]) == 8 and all(query["result"]["events"] for query in bundle["queries"])
        assert bundle["queries"][7]["result"]["event_id_counts"] == {"4104": 30}
        page = m.read_live_snapshot(bundle["paging"]["live_snapshot_id"], "queries[7].result.events", 29)["data"]
        assert page["rows"][0]["message"] == events[29]["message"] and page["next_offset"] is None

        # A shortened row is read again in full.
        four = [{"event_id": 1, "message": "m" * 12000} for _ in range(4)]
        m.run_powershell_json = Recorder({"status": "SUCCESS", "events": four}).powershell
        data = m.collect_event_log_events("System")["data"]
        assert len(data["result"]["events"]) == 4
        assert data["paging"]["incomplete_sections"][0]["next_offset"] == 0
        page = m.read_live_snapshot(data["paging"]["live_snapshot_id"], "result.events")["data"]
        assert page["rows"] == four[: page["returned"]]

        full_name = m.collect_event_log_events("Microsoft-Windows-Windows Defender/Operational")["data"]
        assert full_name["requested_channel"] == "defender"

        # Long single values and error texts stay small and keep their meaning.
        data, snapshot = m.paging.fit_response(m.LIVE_SNAPSHOTS, "t", {"version": {"text": "ab" * 50000}, "errors": []})
        assert len(json.dumps(data)) < limit and data["version"]["text"].endswith("more characters]")
        parts = m.paging.read_page(m.LIVE_SNAPSHOTS.get(snapshot), snapshot, "version.text", 0, 500, "")
        rest = m.paging.read_page(m.LIVE_SNAPSHOTS.get(snapshot), snapshot, "version.text", parts["next_offset"], 500, "")
        more = m.paging.read_page(m.LIVE_SNAPSHOTS.get(snapshot), snapshot, "version.text", rest["next_offset"], 500, "")
        assert "".join(parts["rows"] + rest["rows"] + more["rows"]) == "ab" * 50000
        failed = m.local_response("evidence_v1", "list_open_handles", "Error: exit code 1.\n" + "x" * 50000)
        assert failed["status"] == "FAILED" and len(json.dumps(failed)) < limit
        small_store = m.paging.LiveSnapshotStore(max_chars=50_000)
        data, snapshot = m.paging.fit_response(small_store, "t", {"rows": processes})
        assert snapshot is None and data["truncated"] and data["paging"]["truncated_sections"] == {"rows": 900}

        m.run_powershell_json = Recorder(processes[:3]).powershell
        assert "paging" not in m.list_running_processes()["data"]
        for bad in (("nope", "processes"), ("lvs_" + "0" * 32, "processes"), (snapshot_id, "other"),
                    (snapshot_id, "processes", -1), (snapshot_id, "processes", 0, 0)):
            assert m.read_live_snapshot(*bad)["status"] == "FAILED", bad
    finally:
        m.run_powershell_json = original


def check_handle_paths(m: types.ModuleType) -> None:
    original = m.run_sysinternals_bytes
    row = "app.exe            pid: 12     type: File           1A4: "
    temp, long_name, short_name, other, odd, share = (row + name for name in (
        r"C:\Users\LONGNA~1\a.txt", r"C:\Data\Secret Document.txt", r"C:\Data\SECRET~1.TXT",
        r"D:\other\a.txt", "C:\\Data\\report\u2028final.txt", r"\Device\Mup\server\share\b.txt"))
    try:
        listing = "\r\n" + "\r\n".join((temp, long_name, short_name, other, odd, share)) + "\r\n"
        m.run_sysinternals_bytes = lambda *args: listing.encode()
        for target, rows in (
            (r"C:\Users\longname01\a.txt", [temp]), (r"c:/users/LONGNA~1/a.txt", [temp]),
            (r"longname01\a.txt", [temp]), (r"C:\Users\longname01" + "\\", [temp]),
            (r"C:\Data\SECRET~1.TXT", [long_name, short_name]), (r"C:\Data\SECRET~1", [long_name, short_name]),
            (r"C:\Data\Secret Doc", [long_name, short_name]), ("//server/share/b.txt", [share]),
            (r"C:\Data\Secret Document.exe", []),
            (r"C:\Data\Secret Document.txt", [long_name, short_name]),
            ("C:/Data/", [long_name, short_name, odd]), ("C:\\Data\\report\u2028final.txt", [odd]),
            (r"C:\Users\another\a.txt", []), (r"C:\Data\-a", []),
        ):
            result = m.list_open_handles(target)
            assert result["status"] == "SUCCESS", result
            assert result["data"] == ("\n".join(rows) or m.NO_HANDLES_TEXT), (target, result["data"])
            assert ("NO_MATCHING_HANDLES" in [item["code"] for item in result["limitations"]]) is (not rows)
        for text in ("Error: handle64.exe timed out after 600 seconds.",
                     "Error: handle64.exe exited with code 2.\nNo matching handles found."):
            m.run_sysinternals_bytes = lambda *args, text=text: text
            assert m.list_open_handles(r"C:\nowhere\a.txt")["status"] == "FAILED", text
    finally:
        m.run_sysinternals_bytes = original
    assert m.handles.path_matches("C:\\\u039f\u03a3", "C:\\\u039f\u03a3\u0391")
    short = m.handles.may_be_short_name
    for pair in (("myfile~1.txt", "my file.name.txt"), ("ab12f0~1.htm", "abcdef long.html"),
                 ("config~1", ".config"), ("a_b~2", "a+b"), ("longna~10", "longname"), ("a~long~1.txt", "a~long name.txt"), ("x~1", "\u6e2c\u8a66")):
        assert short(*pair), pair
    assert short("mydocu~1.txt", "my d", True) and not short("mydocu~1.txt", "my d")
    assert not short("mydocu~1.txt", "my x", True)
    for pair in (("myfile~1.txt", "my file.exe"), ("other~1", "longname"), ("plain", "plain text"), ("a~b", "a")):
        assert not short(*pair), pair


def check_elevation_note(m: types.ModuleType) -> None:
    originals = m.run_powershell_json, m.is_elevated, m.run_sysinternals_tool
    try:
        m.run_powershell_json = Recorder({"result": 1, "tasks": [], "total_count": 0}).powershell
        for elevated in (False, True):
            m.is_elevated = lambda elevated=elevated: elevated
            for tool in (m.list_scheduled_tasks, m.collect_network_context):
                result = tool()
                codes = [item["code"] for item in result["limitations"]]
                assert ("NOT_ELEVATED" in codes) is not elevated and result["status"] == "SUCCESS", result
            for output in ("handle row", "handle row\n" * m.paging.MAX_RESPONSE_CHARS,
                           "Error: denied", "File not found: handle.exe"):
                m.run_sysinternals_tool = Recorder(output).sysinternals
                result = m.list_open_handles(target="123")
                codes = [item["code"] for item in result["limitations"]]
                failed = output.startswith(("Error:", "File not found:"))
                assert codes.count("NOT_ELEVATED") == int(not elevated and not failed)
                assert result["status"] == ("FAILED" if failed else "SUCCESS")
                if len(output) < m.paging.MAX_RESPONSE_CHARS:
                    assert result["data"] == output
                else:
                    data = result["data"]
                    assert data["lines"] and data["paging"]
                    page = m.read_live_snapshot(data["paging"]["live_snapshot_id"], "lines", 0)
                    assert page["data"]["rows"]
            # Exit code 1 is an error unless Handle only says that nothing matched.
            for text, found_nothing in (("No matching handles found.", True), ("Access is denied.", False),
                                        ("No matching handles found.\nAccess is denied.", False)):
                m.run_sysinternals_tool = Recorder(f"Error: handle64.exe exited with code 1.\n{text}").sysinternals
                result = m.list_open_handles(target="sample.txt")
                codes = [item["code"] for item in result["limitations"]]
                assert result["status"] == ("SUCCESS" if found_nothing else "FAILED"), result
                assert ("NO_MATCHING_HANDLES" in codes) is found_nothing, codes
                assert ("NOT_ELEVATED" in codes) is (found_nothing and not elevated), codes
                assert not found_nothing or (result["data"] == text and not result["errors"])
            long_text = "handle row\n" * m.paging.MAX_RESPONSE_CHARS
            m.run_sysinternals_tool = Recorder(long_text).sysinternals
            for spelling in ("EVIDENCE_V1", " evidence_v1 ", ""):
                result = m.list_open_handles("123", response_format=spelling)
                codes = [item["code"] for item in result["limitations"]]
                assert codes.count("NOT_ELEVATED") == int(not elevated) and result["data"]["paging"], spelling
            assert m.local_response("other", "list_open_handles", "handle row")["status"] == "FAILED"
            m.run_sysinternals_tool = Recorder("network row").sysinternals
            assert "NOT_ELEVATED" not in [x["code"] for x in m.list_network_connections()["limitations"]]
    finally:
        m.run_powershell_json, m.is_elevated, m.run_sysinternals_tool = originals


def main() -> None:
    m = load_module()
    check_elevation_note(m)
    check_handle_paths(m)
    check_paging(m)
    original = m.run_powershell_json
    try:
        for tool, key in ((m.list_services, "services"), (m.list_scheduled_tasks, "tasks")):
            m.run_powershell_json = Recorder({key: [{"Name": "Synthetic"}], "total_count": 501,
                                             "truncated": True, "errors": []}).powershell
            result = tool()
            assert result["status"] == "DEGRADED" and result["limitations"]
            assert result["data"]["total_count"] == 501 and len(result["data"][key]) == 1
        for tool in (m.collect_defender_context, m.collect_network_context):
            m.run_powershell_json = Recorder({"truncated": True, "errors": []}).powershell
            assert tool()["status"] == "DEGRADED"
        m.run_powershell_json = Recorder({"filters": [{"Name": "Synthetic"}],
                                         "command_line_consumers": [], "errors": ["Consumer query failed"]}).powershell
        result = m.list_wmi_subscriptions()
        assert result["status"] == "DEGRADED" and result["data"]["result"]["filters"]
        assert "SilentlyContinue" not in m.PS_LIST_WMI_SUBSCRIPTIONS
        assert m.PS_LIST_WMI_SUBSCRIPTIONS.count("-ErrorAction Stop") == 4
    finally:
        m.run_powershell_json = original
    check_synthetic_live_scripts(m)
    with tempfile.TemporaryDirectory() as temp_dir:
        temp = Path(temp_dir)
        check_powershell_tools(m)
        check_event_log_tools(m)
        check_sysinternals_tools(m, temp)
        check_runners(m, temp)
        check_inventory_tools(m, temp)
        check_tool_call_guard(temp)
        check_untrusted_host_paths(m, temp)
    print("local-forensic tool tests passed.")


if __name__ == "__main__":
    main()

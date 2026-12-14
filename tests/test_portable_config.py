"""Tests for project-root path handling and portable MCP config generation."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent.parent


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_windows_child_dies_with_launcher(launcher_path: Path) -> None:
    """A launcher killed with TerminateProcess must take its server child with it."""
    if os.name != "nt":
        return
    import time

    with tempfile.TemporaryDirectory() as temp_dir:
        pid_file = Path(temp_dir) / "child.pid"
        # Write then rename, so the test never reads a half-written PID.
        child = (
            f"import os, pathlib, time; part = pathlib.Path({str(pid_file)!r} + '.part'); "
            f"part.write_text(str(os.getpid())); part.replace({str(pid_file)!r}); time.sleep(120)"
        )
        host = (
            "import importlib.util, sys\n"
            f"spec = importlib.util.spec_from_file_location('launcher', {str(launcher_path)!r})\n"
            "module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)\n"
            f"sys.exit(module.run_windows_child([sys.executable, '-c', {child!r}]))\n"
        )
        stderr_file = Path(temp_dir) / "launcher.err"
        with open(stderr_file, "wb") as stderr_handle:
            # Files, not pipes: an orphaned child would hold a pipe open forever.
            parent = subprocess.Popen(
                [sys.executable, "-c", host],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=stderr_handle,
            )
            try:
                deadline = time.monotonic() + 30
                while not pid_file.is_file():
                    assert parent.poll() is None, "launcher exited before the server started"
                    assert time.monotonic() < deadline, "child never started"
                    time.sleep(0.1)
                while True:
                    try:
                        child_pid = int(pid_file.read_text())
                        break
                    except PermissionError:  # a virus scanner can hold a new file for a moment
                        assert time.monotonic() < deadline, "the PID file stayed locked"
                        time.sleep(0.1)
            finally:
                parent.kill()  # TerminateProcess: no Python cleanup runs in the launcher
                parent.wait(timeout=30)
        try:
            assert b"could not tie" not in stderr_file.read_bytes()
            deadline = time.monotonic() + 15
            while _windows_pid_alive(child_pid):
                assert time.monotonic() < deadline, "server child outlived the killed launcher"
                time.sleep(0.2)
        finally:
            if _windows_pid_alive(child_pid):
                subprocess.run(["taskkill", "/F", "/PID", str(child_pid)], capture_output=True, check=False)



def check_windows_child_uses_launcher_pipes(launcher_path: Path) -> None:
    """The server reads and writes the client's pipes and its exit code comes back."""
    if os.name != "nt":
        return
    child = "import sys; sys.stdout.write(sys.stdin.read().upper()); sys.stdout.flush(); sys.exit(7)"
    host = (
        "import importlib.util, sys\n"
        f"spec = importlib.util.spec_from_file_location('launcher', {str(launcher_path)!r})\n"
        "module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)\n"
        f"sys.exit(module.run_windows_child([sys.executable, '-c', {child!r}]))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", host],
        input=b'{"jsonrpc": "2.0"}',
        capture_output=True,
        timeout=60,
        check=False,
        creationflags=0x08000000,  # CREATE_NO_WINDOW: no console, as under a GUI client
    )
    assert result.returncode == 7, (result.returncode, result.stderr)
    assert result.stdout == b'{"JSONRPC": "2.0"}', result.stdout
    assert result.stderr == b"", result.stderr

def _windows_pid_alive(pid: int) -> bool:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel32.OpenProcess(0x1000 | 0x00100000, False, pid)  # QUERY_LIMITED | SYNCHRONIZE
    if not handle:
        return False
    try:
        return kernel32.WaitForSingleObject(handle, 0) == 0x102  # WAIT_TIMEOUT
    finally:
        kernel32.CloseHandle(handle)

def main() -> None:
    launcher = load_module("portable_mcp_test", ROOT / "portable_mcp.py")
    setup = load_module("portable_setup_test", ROOT / "portable_setup.py")
    manifest = json.loads((ROOT / "agent-manifest.json").read_text(encoding="utf-8"))
    assert setup.CLIENT_OUTPUTS == manifest["portable"]["generated_configs"]
    default_args = setup.parse_args([])
    assert default_args.client == "all"
    assert default_args.python_command is None

    assert launcher.PROJECT_ROOT == ROOT
    for server_id, relative in launcher.SERVER_ENTRYPOINTS.items():
        assert launcher.resolve_server_entrypoint(server_id) == (ROOT / relative).resolve()
    try:
        launcher.resolve_server_entrypoint("../../arbitrary.py")
    except ValueError:
        pass
    else:
        raise AssertionError("portable launcher accepted an arbitrary entrypoint")

    # Windows has no exec: the launcher must wait for a child on the same stdio.
    calls: list[tuple[str, list[str]]] = []
    entry = ROOT / "core-mcp" / "server.py"
    code = launcher.launch_server(
        entry,
        platform_name="nt",
        execv=lambda path, args: calls.append(("execv", list(args))),
        run_child=lambda args: calls.append(("child", list(args))) or 7,
    )
    assert code == 7 and calls == [("child", [sys.executable, "-B", "-E", "-X", "utf8", "-u", str(entry)])], calls
    calls.clear()
    launcher.launch_server(
        entry,
        platform_name="posix",
        execv=lambda path, args: calls.append(("execv", list(args))),
        run_child=lambda args: calls.append(("child", list(args))) or 0,
    )
    assert calls == [("execv", [sys.executable, "-B", "-E", "-X", "utf8", "-u", str(entry)])], calls
    check_windows_child_dies_with_launcher(ROOT / "portable_mcp.py")
    check_windows_child_uses_launcher_pipes(ROOT / "portable_mcp.py")

    assert setup.resolve_portable_path(ROOT, "evidence") == (ROOT / "evidence").resolve()
    absolute = ROOT / "absolute-case"
    assert setup.resolve_portable_path(ROOT / "ignored", absolute) == absolute.resolve()

    config = setup.build_mcp_config(ROOT, ["evidence"], ["yara-rules"])
    servers = config["mcpServers"]
    assert set(servers) == set(setup.SERVER_IDS)
    for server_id, server in servers.items():
        assert server["command"] == sys.executable
        assert server["args"] == ["-B", "-E", str((ROOT / "portable_mcp.py").resolve()), server_id]
        assert server["env"]["MYIRTEAM_ROOT"] == str(ROOT)

    ir_env = servers["ir-collect"]["env"]
    artifact_env = servers["artifact-forensic"]["env"]
    assert ir_env["IRCOLLECT_EVIDENCE_ROOTS"] == str((ROOT / "evidence").resolve())
    assert artifact_env["ARTIFACT_EVIDENCE_ROOTS"] == str((ROOT / "evidence").resolve())
    assert artifact_env["YARA_RULE_ROOTS"] == str((ROOT / "yara-rules").resolve())
    external = json.loads(
        (ROOT / "External Tools" / "external_tools_manifest.json").read_text(encoding="utf-8")
    )
    expected_pins = {
        tool["mcp_env_pin"]["env"]: (tool["mcp_env_pin"]["server"], tool["sha256"].lower())
        for tool in external["tools"]
        if "mcp_env_pin" in tool
    }
    assert len(expected_pins) == 13, sorted(expected_pins)
    # The four Sysinternals pins reach local-forensic, which runs them.
    assert {
        env for env, (server_id, _) in expected_pins.items() if server_id == "local-forensic"
    } == {"AUTORUNSC_EXPECTED_SHA256", "SIGCHECK_EXPECTED_SHA256", "TCPVCON_EXPECTED_SHA256", "HANDLE_EXPECTED_SHA256"}
    for env_name, (server_id, digest) in expected_pins.items():
        assert servers[server_id]["env"][env_name] == digest, env_name

    # Committed reference configs are generated from the same manifest.
    assert setup.check_reference_configs(ROOT) == []
    reference = setup.build_reference_config(ROOT)
    assert reference["mcpServers"]["ir-collect"]["args"] == ["-B", "-E", "portable_mcp.py", "ir-collect"]
    with tempfile.TemporaryDirectory() as temp_dir:
        fake_root = Path(temp_dir)
        (fake_root / "External Tools").mkdir()
        tampered = json.loads(json.dumps(external))
        for tool in tampered["tools"]:
            if tool["id"] == "capa":
                tool["sha256"] = "0" * 64
        (fake_root / "External Tools" / "external_tools_manifest.json").write_text(
            json.dumps(tampered), encoding="utf-8"
        )
        (fake_root / "mcp-config.example.json").write_text(
            (ROOT / "mcp-config.example.json").read_text(encoding="utf-8"), encoding="utf-8"
        )
        drift = setup.check_reference_configs(fake_root)
        assert len(drift) == 1 and "out of date" in drift[0], drift
        for tool in tampered["tools"]:
            if tool["id"] == "capa":
                tool["sha256"] = "not-a-hash"
        (fake_root / "External Tools" / "external_tools_manifest.json").write_text(
            json.dumps(tampered), encoding="utf-8"
        )
        try:
            setup.load_tool_pins(fake_root)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid SHA-256 pins must be rejected")

    # A missing manifest is a clear error (exit 2), not a traceback.
    original_root = setup.PROJECT_ROOT
    with tempfile.TemporaryDirectory() as temp_dir:
        empty_root = Path(temp_dir)
        shutil.copy2(ROOT / "portable_mcp.py", empty_root / "portable_mcp.py")
        setup.PROJECT_ROOT = empty_root
        try:
            with contextlib.redirect_stderr(io.StringIO()) as stderr:
                assert setup.main(["--stdout"]) == 2
            assert "external_tools_manifest.json" in stderr.getvalue()
        finally:
            setup.PROJECT_ROOT = original_root

    for bad in (["--write-reference", "--stdout"], ["--check-reference", "--client", "claude"]):
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                setup.parse_args(bad)
        except SystemExit as exc:
            assert exc.code == 2, bad
        else:
            raise AssertionError(f"reference flags must reject {bad}")

    rendered = json.dumps(config)
    for variable in ("IRCOLLECT_EXE", "HAYABUSA_EXE", "CAPA_EXE", "YARA_EXE", "YARAX_EXE"):
        assert variable not in rendered

    with tempfile.TemporaryDirectory() as temp_dir:
        output = Path(temp_dir) / "generated.json"
        setup.write_json_atomic(output, config)
        assert json.loads(output.read_text(encoding="utf-8")) == config
        assert not list(output.parent.glob("*.tmp"))

        codex_output = Path(temp_dir) / "generated.toml"
        codex_toml = setup.render_client_config("codex", config)
        setup.write_text_atomic(codex_output, codex_toml)
        assert '[mcp_servers."myirteam-core"]' in codex_toml
        assert f"command = {json.dumps(sys.executable)}" in codex_toml
        assert "IRCOLLECT_EXPECTED_SHA256" in codex_toml
        assert not list(codex_output.parent.glob("*.tmp"))

    for client in setup.CLIENT_OUTPUTS:
        rendered_client = setup.render_client_config(client, config)
        if client == "codex":
            assert rendered_client.startswith("# Generated by MyIRTeam")
        else:
            assert json.loads(rendered_client) == config

    with tempfile.TemporaryDirectory() as temp_dir:
        fake_root = Path(temp_dir)
        (fake_root / "External Tools").mkdir(parents=True)
        evtx = next(tool for tool in external["tools"] if tool["id"] == "evtxecmd")
        tool_path = fake_root / evtx["stable_relative_path"]
        tool_path.parent.mkdir(parents=True)
        tool_path.write_bytes(b"local-evtx-build")
        local_hash = __import__("hashlib").sha256(b"local-evtx-build").hexdigest()
        (fake_root / "External Tools" / "external_tools_manifest.json").write_text(
            json.dumps(external), encoding="utf-8"
        )
        (fake_root / "External Tools" / "local_pins.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "tools": {
                        "evtxecmd": {
                            "sha256": local_hash,
                            "version": "2099.1.0",
                            "tested": False,
                            "signer_thumbprint": "6E4DFF698F9636009E8A072D3C147EA21DF60F21",
                            "source_url": evtx["download"]["url"],
                            "installed_at_utc": "2026-01-01T00:00:00+00:00",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        with contextlib.redirect_stderr(io.StringIO()) as pin_stderr_load:
            pins = setup.load_tool_pins(fake_root, prefer_local_pins=True)
        assert pins["artifact-forensic"]["EVTXECMD_EXPECTED_SHA256"] == local_hash
        assert "local_pins.json" in pin_stderr_load.getvalue()
        # An older local pin without a tree digest adds no tree pin (the server
        # then refuses that build until bootstrap records one).
        assert "EVTXECMD_EXPECTED_TREE_SHA256" not in pins["artifact-forensic"]
        with_tree = json.loads(
            (fake_root / "External Tools" / "local_pins.json").read_text(encoding="utf-8")
        )
        with_tree["tools"]["evtxecmd"]["tree_sha256"] = "AB" * 32
        (fake_root / "External Tools" / "local_pins.json").write_text(
            json.dumps(with_tree), encoding="utf-8"
        )
        with contextlib.redirect_stderr(io.StringIO()):
            pins = setup.load_tool_pins(fake_root, prefer_local_pins=True)
        assert pins["artifact-forensic"]["EVTXECMD_EXPECTED_TREE_SHA256"] == "ab" * 32
        # The tested executable with a different recorded folder still passes that
        # folder's digest, rather than falling back to the tested folder's.
        tested_exe = evtx["sha256"].lower()
        with_tree["tools"]["evtxecmd"]["sha256"] = tested_exe
        (fake_root / "External Tools" / "local_pins.json").write_text(
            json.dumps(with_tree), encoding="utf-8"
        )
        original_hash = setup._sha256_file
        setup._sha256_file = lambda _path: tested_exe
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                pins = setup.load_tool_pins(fake_root, prefer_local_pins=True)
        finally:
            setup._sha256_file = original_hash
        assert pins["artifact-forensic"]["EVTXECMD_EXPECTED_SHA256"] == tested_exe
        assert pins["artifact-forensic"]["EVTXECMD_EXPECTED_TREE_SHA256"] == "ab" * 32
        with_tree["tools"]["evtxecmd"]["sha256"] = local_hash
        (fake_root / "External Tools" / "local_pins.json").write_text(
            json.dumps(with_tree), encoding="utf-8"
        )
        stale = json.loads(
            (fake_root / "External Tools" / "local_pins.json").read_text(encoding="utf-8")
        )
        stale["tools"]["evtxecmd"]["sha256"] = "0" * 64
        (fake_root / "External Tools" / "local_pins.json").write_text(
            json.dumps(stale), encoding="utf-8"
        )
        pins = setup.load_tool_pins(fake_root, prefer_local_pins=True)
        assert pins["artifact-forensic"]["EVTXECMD_EXPECTED_SHA256"] == evtx["sha256"].lower()
        (fake_root / "External Tools" / "local_pins.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "tools": {
                        "evtxecmd": {
                            "sha256": local_hash,
                            "version": "2099.1.0",
                            "tested": False,
                            "signer_thumbprint": "6E4DFF698F9636009E8A072D3C147EA21DF60F21",
                            "source_url": evtx["download"]["url"],
                            "installed_at_utc": "2026-01-01T00:00:00+00:00",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )

        shutil.copy2(ROOT / "portable_mcp.py", fake_root / "portable_mcp.py")
        (fake_root / "evidence").mkdir()
        (fake_root / "yara-rules").mkdir()
        original_root = setup.PROJECT_ROOT
        setup.PROJECT_ROOT = fake_root
        try:
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                assert setup.main(["--stdout", "--client", "generic"]) == 0
            payload = json.loads(stdout.getvalue())
            assert payload["mcpServers"]["artifact-forensic"]["env"]["EVTXECMD_EXPECTED_SHA256"] == local_hash
        finally:
            setup.PROJECT_ROOT = original_root

    print("Portable config tests passed.")


if __name__ == "__main__":
    main()

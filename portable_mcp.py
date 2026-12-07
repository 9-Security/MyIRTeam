"""Portable stdio launcher for every MyIRTeam MCP server.

The launcher is the single client-facing entrypoint.  It derives the project
root from its own file location, changes to that directory for compatibility
with third-party code, and starts only one fixed, allowlisted server.

On POSIX the launcher replaces itself with the server (``os.execv``).  Windows
has no such call: ``os.execv`` starts a new process and ends this one, so the
client sees its child exit and loses the stdio pipe.  There the launcher runs
the server as a child on its own stdin/stdout/stderr, waits for it, and returns
its exit code.  The launcher first joins a Job Object that kills its members
when the launcher ends, so a client that terminates the launcher never leaves an
orphaned server holding the pipes or the evidence ledger.

The server runs with ``-E``, so PYTHONPATH, PYTHONSTARTUP and other PYTHON*
variables inherited from the MCP client cannot add code to it; the generated
configs start the launcher itself with ``-E`` too. Because ``-E`` also ignores
PYTHONUTF8 and PYTHONUNBUFFERED, the server gets ``-X utf8 -u`` explicitly.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Callable

CTRL_C_GRACE_SECONDS = 5


PROJECT_ROOT = Path(__file__).resolve().parent
SERVER_ENTRYPOINTS = {
    "myirteam-core": Path("core-mcp/server.py"),
    "local-forensic": Path("mcp-server/autoruns_mcp.py"),
    "ir-collect": Path("ir-collect-mcp/server.py"),
    "artifact-forensic": Path("artifact-forensic-mcp/server.py"),
}


def resolve_server_entrypoint(server_id: str, root: Path = PROJECT_ROOT) -> Path:
    """Return one fixed server path and reject arbitrary path execution."""
    relative = SERVER_ENTRYPOINTS.get(server_id)
    if relative is None:
        choices = ", ".join(sorted(SERVER_ENTRYPOINTS))
        raise ValueError(f"Unknown server {server_id!r}. Choose one of: {choices}")

    resolved_root = root.resolve()
    entrypoint = (resolved_root / relative).resolve()
    if not entrypoint.is_relative_to(resolved_root) or not entrypoint.is_file():
        raise FileNotFoundError(f"MCP server entrypoint is missing or unsafe: {entrypoint}")
    return entrypoint


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        choices = "|".join(sorted(SERVER_ENTRYPOINTS))
        print(f"Usage: portable_mcp.py <{choices}>", file=sys.stderr)
        return 2

    try:
        entrypoint = resolve_server_entrypoint(args[0])
    except (ValueError, FileNotFoundError) as exc:
        print(str(exc), file=sys.stderr)
        return 2

    os.environ["MYIRTEAM_ROOT"] = str(PROJECT_ROOT)
    os.chdir(PROJECT_ROOT)
    return launch_server(entrypoint)


def launch_server(
    entrypoint: Path,
    *,
    platform_name: str = os.name,
    execv: Callable[[str, list[str]], object] = os.execv,
    run_child: Callable[[list[str]], int] | None = None,
) -> int:
    """Start the server on this process's stdio; see the module docstring."""
    command = [sys.executable, "-B", "-E", "-X", "utf8", "-u", str(entrypoint)]
    if platform_name != "nt":
        execv(sys.executable, command)
        return 0
    return (run_child or run_windows_child)(command)


def _std_handles() -> dict[str, Any]:
    """Pass the launcher's own standard handles explicitly, so they are inherited
    even when the launcher has no console."""
    handles: dict[str, Any] = {}
    for name in ("stdin", "stdout", "stderr"):
        stream = getattr(sys, name, None)
        try:
            descriptor = stream.fileno() if stream is not None else None
        except (AttributeError, OSError, ValueError):
            descriptor = None
        # Negative values would be read as subprocess.PIPE / STDOUT / DEVNULL.
        handles[name] = descriptor if descriptor is not None and descriptor >= 0 else None
    return handles


def _kernel32() -> Any:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    return kernel32


def _kill_on_close_job() -> Any:
    """Return a Job Object handle that kills its processes when closed, or None."""
    import ctypes
    from ctypes import wintypes

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class IoCounters(ctypes.Structure):
        _fields_ = [
            (name, ctypes.c_uint64)
            for name in (
                "ReadOperationCount",
                "WriteOperationCount",
                "OtherOperationCount",
                "ReadTransferCount",
                "WriteTransferCount",
                "OtherTransferCount",
            )
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimits),
            ("IoInfo", IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32 = _kernel32()
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        return None
    limits = ExtendedLimits()
    limits.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not kernel32.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
        kernel32.CloseHandle(job)
        return None
    return job


def _join_kill_on_close_job() -> bool:
    """Put the launcher in a kill-on-close Job Object; the server it starts joins too.

    The job handle is deliberately left open for the launcher's lifetime: closing it
    kills every process in the job, the launcher included. When the launcher ends, for
    any reason, Windows closes the handle and ends the server with it. Joining before
    the server starts leaves no moment in which the server is outside the job.
    """
    try:
        job = _kill_on_close_job()
        if job is None:
            return False
        kernel32 = _kernel32()
        if kernel32.AssignProcessToJobObject(job, kernel32.GetCurrentProcess()):
            return True
        kernel32.CloseHandle(job)
    except (AttributeError, OSError):
        pass
    return False


def _warn(message: str) -> None:
    # Never fall back to stdout: it carries the MCP protocol.
    if sys.stderr is not None:
        print(message, file=sys.stderr)


def run_windows_child(command: list[str]) -> int:
    """Run the server as a child that cannot outlive the launcher."""
    if not _join_kill_on_close_job():
        _warn("portable_mcp: could not tie the server to the launcher; it may outlive a killed client.")
    process = subprocess.Popen(command, **_std_handles())
    try:
        return process.wait()
    except KeyboardInterrupt:
        pass
    # Ctrl+C reaches the server too; give it time to finish its cleanup. A second
    # Ctrl+C, or the grace period running out, ends it at once.
    try:
        return process.wait(timeout=CTRL_C_GRACE_SECONDS)
    except (KeyboardInterrupt, subprocess.TimeoutExpired):
        process.terminate()
        return process.wait()


if __name__ == "__main__":
    raise SystemExit(main())

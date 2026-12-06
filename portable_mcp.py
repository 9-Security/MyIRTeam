"""Portable stdio launcher for every MyIRTeam MCP server.

The launcher is the single client-facing entrypoint.  It derives the project
root from its own file location, changes to that directory for compatibility
with third-party code, and starts only one fixed, allowlisted server.

On POSIX the launcher replaces itself with the server (``os.execv``).  Windows
has no such call: ``os.execv`` starts a new process and ends this one, so the
client sees its child exit and loses the stdio pipe.  There the launcher runs
the server as a child that inherits stdin/stdout/stderr, waits for it, and
returns its exit code.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
from typing import Callable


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
    run_child: Callable[[list[str]], int] = subprocess.call,
) -> int:
    """Start the server on this process's stdio; see the module docstring."""
    command = [sys.executable, "-B", str(entrypoint)]
    if platform_name != "nt":
        execv(sys.executable, command)
        return 0
    try:
        return run_child(command)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

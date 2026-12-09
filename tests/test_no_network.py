"""Static checks that MCP runtime code does not open network clients.

Scans the Python trees that ship as stdio MCP servers (and shared libraries they
import at runtime) for forbidden network modules, outbound PowerShell patterns,
and offline-only external-tool argument strings. Setup utilities
(``portable_setup.py``, ``portable_mcp.py``, and ``bootstrap_tools.py``) are out of scope
here; this script reports their network imports separately at the end.

Runs without third-party packages.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SCAN_ROOTS = (
    ROOT / "core-mcp",
    ROOT / "mcp-server",
    ROOT / "ir-collect-mcp",
    ROOT / "artifact-forensic-mcp",
    ROOT / "myirteam_common",
    ROOT / "packages" / "mcp-evidence-ledger" / "src",
)

LEDGER_FILE = ROOT / "packages" / "mcp-evidence-ledger" / "src" / "mcp_evidence_ledger" / "ledger.py"
AUTORUNS_MCP = ROOT / "mcp-server" / "autoruns_mcp.py"
POWERSHELL_SCRIPTS = ROOT / "mcp-server" / "local_forensic" / "powershell_scripts.py"
ARTIFACT_OFFLINE_PATHS = (
    ROOT / "artifact-forensic-mcp" / "server.py",
    ROOT / "artifact-forensic-mcp" / "artifact_forensic",
)
SETUP_TOOLS = (
    ROOT / "portable_setup.py",
    ROOT / "portable_mcp.py",
    ROOT / "bootstrap_tools.py",
    ROOT / "bootstrap_lib.py",
    ROOT / "bootstrap_signature.py",
    ROOT / "bootstrap_sysinternals.py",
)

FORBIDDEN_IMPORT_ROOTS = frozenset(
    {
        "bootstrap_tools",
        "bootstrap_lib",
        "bootstrap_signature",
        "bootstrap_sysinternals",
        "socket",
        "ssl",
        "http.client",
        "http.server",
        "urllib.request",
        "urllib3",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "telnetlib",
        "xmlrpc",
        "websocket",
        "websockets",
        "paramiko",
    }
)

# local-forensic names its tools by key (autoruns_mcp.SYSINTERNALS_TOOLS).
SYSINTERNALS_TOOLS = frozenset({"autorunsc", "sigcheck", "tcpvcon", "handle"})
SYSINTERNALS_FORBIDDEN_ARGS = frozenset({"-v", "-vt", "-vr", "-vs"})

PS_NETWORK_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bInvoke-WebRequest\b",
        r"\bInvoke-RestMethod\b",
        r"\bNet\.WebClient\b",
        r"\bDownloadString\b",
        r"\bDownloadFile\b",
        r"\bStart-BitsTransfer\b",
        r"\bTest-NetConnection\b",
        r"\bTest-Connection\b",
        r"\bResolve-DnsName\b",
        r"\bcurl\b",
        r"\bwget\b",
        r"\biwr\b",
        r"\birm\b",
    )
]

OFFLINE_FORBIDDEN_STRINGS = ("update-rules", "--sync")


def iter_runtime_python_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(root.rglob("*.py")):
        if "tests" in path.parts:
            continue
        files.append(path)
    return files


def forbidden_module_name(name: str) -> bool:
    return name == "socket" or any(
        name == root or name.startswith(f"{root}.") for root in FORBIDDEN_IMPORT_ROOTS if root != "socket"
    )


def check_imports(path: Path, source: str) -> list[str]:
    tree = ast.parse(source, filename=str(path))
    problems: list[str] = []
    is_ledger = path.resolve() == LEDGER_FILE.resolve()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if is_ledger and alias.name == "socket":
                    continue
                if forbidden_module_name(alias.name):
                    problems.append(f"{path}: forbidden import {alias.name!r}")
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if forbidden_module_name(module):
                problems.append(f"{path}: forbidden import from {module!r}")
            for alias in node.names:
                full_name = f"{module}.{alias.name}" if module else alias.name
                if forbidden_module_name(full_name):
                    problems.append(f"{path}: forbidden import from {full_name!r}")
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == "open_connection":
                base = func.value
                if isinstance(base, ast.Name) and base.id == "asyncio":
                    problems.append(f"{path}: forbidden asyncio.open_connection call")

    if is_ledger:
        socket_attrs = [
            node.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "socket"
        ]
        disallowed = sorted({attr for attr in socket_attrs if attr != "gethostname"})
        if disallowed:
            problems.append(
                f"{path}: ledger.py may use only socket.gethostname; found socket.{', socket.'.join(disallowed)}"
            )

    return problems


def check_sysinternals_args(path: Path, source: str) -> tuple[list[str], int]:
    tree = ast.parse(source, filename=str(path))
    problems: list[str] = []
    checked_calls = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not (isinstance(func, ast.Name) and func.id in {"run_sysinternals_tool", "run_sysinternals_bytes"}):
            continue
        if len(node.args) < 2:
            continue
        tool_arg, args_arg = node.args[0], node.args[1]
        if not isinstance(tool_arg, ast.Constant) or not isinstance(tool_arg.value, str):
            continue
        tool_name = tool_arg.value.casefold()
        if tool_name not in SYSINTERNALS_TOOLS:
            continue
        if not isinstance(args_arg, ast.List):
            continue
        checked_calls += 1
        for element in args_arg.elts:
            if isinstance(element, ast.Constant) and isinstance(element.value, str):
                if element.value in SYSINTERNALS_FORBIDDEN_ARGS:
                    problems.append(
                        f"{path}: {tool_name} passed forbidden argument {element.value!r} to run_sysinternals_tool"
                    )
    return problems, checked_calls


def check_offline_string_constants(paths: list[Path]) -> list[str]:
    problems: list[str] = []
    for path in paths:
        if path.is_dir():
            candidates = iter_runtime_python_files(path)
        else:
            candidates = [path]
        for candidate in candidates:
            source = candidate.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(candidate))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    for token in OFFLINE_FORBIDDEN_STRINGS:
                        if token in node.value:
                            problems.append(
                                f"{candidate}: forbidden string constant contains {token!r}"
                            )
    return problems


def check_powershell_scripts(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    problems: list[str] = []
    for pattern in PS_NETWORK_PATTERNS:
        if pattern.search(text):
            problems.append(f"{path}: matched outbound PowerShell pattern {pattern.pattern!r}")
    return problems


def check_setup_tools_network_imports() -> list[str]:
    problems: list[str] = []
    for path in SETUP_TOOLS:
        if not path.is_file():
            continue
        problems.extend(check_imports(path, path.read_text(encoding="utf-8")))
    return problems


def assert_scan_layout() -> None:
    for root in SCAN_ROOTS:
        assert root.is_dir(), f"missing scan root: {root}"
        assert iter_runtime_python_files(root), f"no runtime Python files under {root}"
    for path in (LEDGER_FILE, AUTORUNS_MCP, POWERSHELL_SCRIPTS):
        assert path.is_file(), f"missing required file: {path}"


def test_forbidden_import_forms_are_detected() -> None:
    samples = (
        "import socket\n",
        "from urllib import request\n",
        "from http import client\n",
        "from xmlrpc import client\n",
    )
    for index, source in enumerate(samples):
        path = Path(f"negative_sample_{index}.py")
        assert check_imports(path, source), f"expected forbidden import in {source!r}"


def test_runtime_python_has_no_network_imports() -> None:
    assert_scan_layout()
    problems: list[str] = []
    for root in SCAN_ROOTS:
        for path in iter_runtime_python_files(root):
            problems.extend(check_imports(path, path.read_text(encoding="utf-8")))
    assert not problems, "\n".join(problems)


def test_powershell_scripts_have_no_outbound_patterns() -> None:
    assert_scan_layout()
    problems = check_powershell_scripts(POWERSHELL_SCRIPTS)
    assert not problems, "\n".join(problems)


def test_sysinternals_arguments_stay_offline() -> None:
    assert_scan_layout()
    source = AUTORUNS_MCP.read_text(encoding="utf-8")
    problems, checked_calls = check_sysinternals_args(AUTORUNS_MCP, source)
    assert checked_calls >= 1, "expected at least one literal run_sysinternals_tool argument list"
    assert not problems, "\n".join(problems)


def test_artifact_forensic_external_tools_stay_offline() -> None:
    assert_scan_layout()
    problems: list[str] = []
    for target in ARTIFACT_OFFLINE_PATHS:
        problems.extend(check_offline_string_constants([target]))
    assert not problems, "\n".join(problems)


def main() -> None:
    test_forbidden_import_forms_are_detected()
    test_runtime_python_has_no_network_imports()
    test_powershell_scripts_have_no_outbound_patterns()
    test_sysinternals_arguments_stay_offline()
    test_artifact_forensic_external_tools_stay_offline()
    setup_findings = check_setup_tools_network_imports()
    if setup_findings:
        print("NOTE: setup tools (out of MCP runtime scope) use forbidden network imports:")
        for line in setup_findings:
            print(f"  {line}")
    else:
        print("NOTE: no setup tool in scope uses forbidden network imports.")
    print("no-network tests passed.")


if __name__ == "__main__":
    main()

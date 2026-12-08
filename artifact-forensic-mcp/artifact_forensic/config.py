"""Server configuration dataclass, default tool locations, and project-root path resolution."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from artifact_forensic.limits import (
    DEFAULT_MAX_ARCHIVE_BYTES,
    DEFAULT_MAX_ARCHIVE_MEMBER_BYTES,
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_STATIC_TIMEOUT,
    DEFAULT_TIMEOUT,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

DEFAULT_HAYABUSA_EXE = PROJECT_ROOT / "External Tools" / "Hayabusa" / "hayabusa.exe"
DEFAULT_CAPA_EXE = PROJECT_ROOT / "External Tools" / "Malware" / "capa" / "capa.exe"
DEFAULT_YARA_EXE = PROJECT_ROOT / "External Tools" / "Malware" / "YARA-X" / "yara64.exe"
DEFAULT_YARAX_EXE = PROJECT_ROOT / "External Tools" / "Malware" / "YARA-X" / "yr.exe"
DEFAULT_EVTXECMD_EXE = PROJECT_ROOT / "External Tools" / "EZTools" / "EvtxECmd" / "EvtxECmd.exe"
DEFAULT_PECMD_EXE = PROJECT_ROOT / "External Tools" / "EZTools" / "PECmd" / "PECmd.exe"
DEFAULT_AMCACHEPARSER_EXE = PROJECT_ROOT / "External Tools" / "EZTools" / "AmcacheParser" / "AmcacheParser.exe"
DEFAULT_RECMD_EXE = PROJECT_ROOT / "External Tools" / "EZTools" / "RECmd" / "RECmd.exe"
DEFAULT_MFTECMD_EXE = PROJECT_ROOT / "External Tools" / "EZTools" / "MFTECmd" / "MFTECmd.exe"


@dataclass
class Config:
    exe_path: Path = DEFAULT_HAYABUSA_EXE
    evidence_roots: tuple[Path, ...] = ()
    work_dir: Path = field(
        default_factory=lambda: Path(os.environ.get("TEMP", "/tmp")) / "artifact-forensic-mcp"
    )
    expected_sha256: str | None = None
    # Hayabusa's rule files, by file name next to the executable.
    hayabusa_companion_sha256: dict[str, str] = field(default_factory=dict)
    timeout: int = DEFAULT_TIMEOUT
    capa_exe_path: Path = Path("capa.exe")
    capa_expected_sha256: str | None = None
    yara_exe_path: Path = Path("yara64.exe")
    yara_expected_sha256: str | None = None
    yarax_exe_path: Path = Path("yr.exe")
    yarax_expected_sha256: str | None = None
    evtxecmd_exe_path: Path = DEFAULT_EVTXECMD_EXE
    evtxecmd_expected_sha256: str | None = None
    pecmd_exe_path: Path = DEFAULT_PECMD_EXE
    pecmd_expected_sha256: str | None = None
    amcacheparser_exe_path: Path = DEFAULT_AMCACHEPARSER_EXE
    amcacheparser_expected_sha256: str | None = None
    recmd_exe_path: Path = DEFAULT_RECMD_EXE
    recmd_expected_sha256: str | None = None
    mftecmd_exe_path: Path = DEFAULT_MFTECMD_EXE
    mftecmd_expected_sha256: str | None = None
    # SHA-256 of every file in each EZ tool's directory (bootstrap_lib.tree_digest).
    evtxecmd_expected_tree_sha256: str | None = None
    pecmd_expected_tree_sha256: str | None = None
    amcacheparser_expected_tree_sha256: str | None = None
    recmd_expected_tree_sha256: str | None = None
    mftecmd_expected_tree_sha256: str | None = None
    rule_roots: tuple[Path, ...] = ()
    static_timeout: int = DEFAULT_STATIC_TIMEOUT
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES
    max_archive_member_bytes: int = DEFAULT_MAX_ARCHIVE_MEMBER_BYTES


def _resolve(value: str | Path, base_dir: Path = PROJECT_ROOT) -> Path:
    """Resolve configured paths from the project root, not the caller's CWD.

    MCP clients commonly start stdio servers from their own working directory.
    Basing relative paths on ``PROJECT_ROOT`` keeps bundled tools and portable
    allowlist paths stable when this project is moved or run from a USB drive.
    """
    path = Path(os.path.expandvars(os.path.expanduser(str(value))))
    if not path.is_absolute():
        path = base_dir / path
    return path.resolve()


# Variables that Windows paths commonly use (autorun image paths, user profile
# folders). Any other %NAME% in a caller-, host-, or evidence-supplied path stays
# literal, so such a path cannot echo a secret from the server's environment.
KNOWN_PATH_VARIABLES = frozenset(
    {
        "ALLUSERSPROFILE", "APPDATA", "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)",
        "COMMONPROGRAMW6432", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "PROGRAMDATA",
        "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "PUBLIC", "SYSTEMDRIVE",
        "SYSTEMROOT", "TEMP", "TMP", "USERPROFILE", "WINDIR",
    }
)


def expand_known_variables(value: str) -> str:
    """Expand ``~`` and the %NAME% variables in KNOWN_PATH_VARIABLES only."""

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name.upper() not in KNOWN_PATH_VARIABLES:
            return match.group(0)
        return os.environ.get(name, match.group(0))

    return re.sub(r"%([^%\\/]+)%", replace, os.path.expanduser(value))


def is_network_path(value: str) -> bool:
    """True for UNC and device paths: \\\\server\\share, //server/share, \\\\?\\, \\\\.\\.

    Resolving such a path makes Windows open it, which can contact a remote
    SMB or WebDAV server and send the analyst's NTLM credentials. Callers
    check this before any filesystem access.
    """
    text = value.strip()
    return len(text) >= 2 and text[0] in "\\/" and text[1] in "\\/"


def _lexically_under(path_text: str, roots: tuple[Path, ...]) -> bool:
    normalized = os.path.normcase(os.path.normpath(path_text))
    for root in roots:
        root_text = os.path.normcase(os.path.normpath(str(root)))
        if normalized == root_text or normalized.startswith(root_text.rstrip("\\/") + os.sep):
            return True
    return False


def resolve_untrusted(value: str | Path, roots: tuple[Path, ...], base_dir: Path = PROJECT_ROOT) -> Path:
    """Resolve a caller- or evidence-supplied path without touching the network.

    A UNC or device path is refused before resolution unless it lies, as
    written, under a configured root on that share. Everything else resolves
    like ``_resolve``; the caller still applies the resolved allowlist check.
    """
    text = expand_known_variables(str(value))
    if is_network_path(text) and not _lexically_under(text, roots):
        raise ValueError(
            "network (UNC) and device paths are refused unless they are under a "
            "configured root on that share."
        )
    path = Path(text)
    if not path.is_absolute():
        path = base_dir / path
    return path.resolve()

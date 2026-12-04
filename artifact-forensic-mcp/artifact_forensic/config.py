"""Server configuration dataclass, default tool locations, and project-root path resolution."""

from __future__ import annotations

import os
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

"""Server configuration dataclass, default IR_Collect location, and path resolution."""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from ir_collect.limits import (
    DEFAULT_ANALYZE_TIMEOUT,
    DEFAULT_COLLECT_TIMEOUT,
    DEFAULT_MAX_ZIP_BYTES,
    DEFAULT_MAX_ZIP_MEMBER_BYTES,
    DEFAULT_MAX_ZIP_TOTAL_BYTES,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


DEFAULT_IRCOLLECT_EXE = PROJECT_ROOT / "External Tools" / "IR_Collect" / "9SEC_EvidW.exe"


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
@dataclass
class Config:
    exe_path: Path
    evidence_roots: tuple[Path, ...] = ()
    work_dir: Path = field(default_factory=lambda: Path(os.environ.get("TEMP", "/tmp")) / "ir-collect-mcp")
    expected_sha256: str | None = None
    analyze_timeout: int = DEFAULT_ANALYZE_TIMEOUT
    allow_collection: bool = False
    collect_dir: Path | None = None
    collect_timeout: int = DEFAULT_COLLECT_TIMEOUT
    max_zip_bytes: int = DEFAULT_MAX_ZIP_BYTES
    max_zip_member_bytes: int = DEFAULT_MAX_ZIP_MEMBER_BYTES
    max_zip_total_bytes: int = DEFAULT_MAX_ZIP_TOTAL_BYTES
    require_elicitation: bool = True
    # work_on_copy=False lets the engine write into the source evidence and skips
    # the link checks of the safe copy, so a model cannot choose it alone.
    allow_in_place: bool = False


def _resolve(p: str | Path, base_dir: Path = PROJECT_ROOT) -> Path:
    """Resolve relative configuration from the project root, never client CWD."""
    path = Path(os.path.expandvars(os.path.expanduser(str(p))))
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


# Reparse tags of the links Windows follows. Path.is_junction() exists only from
# Python 3.12, so the tag is read from lstat, which works on every supported version.
_LINK_REPARSE_TAGS = frozenset({0xA0000003, 0xA000000C})  # mount point (junction), symlink


def is_link_or_junction(path: Path) -> bool:
    """True for a symbolic link or a junction, checked without following it."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return True
    return getattr(info, "st_reparse_tag", 0) in _LINK_REPARSE_TAGS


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


def _truthy(value: str) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")

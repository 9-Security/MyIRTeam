"""Server configuration dataclass, default IR_Collect location, and path resolution."""

from __future__ import annotations

import os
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


DEFAULT_IRCOLLECT_EXE = PROJECT_ROOT / "External Tools" / "IR_Collect" / "IR_Collect.exe"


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


def _resolve(p: str | Path, base_dir: Path = PROJECT_ROOT) -> Path:
    """Resolve relative configuration from the project root, never client CWD."""
    path = Path(os.path.expandvars(os.path.expanduser(str(p))))
    if not path.is_absolute():
        path = base_dir / path
    return path.resolve()


def _truthy(value: str) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")

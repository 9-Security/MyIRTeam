"""Shared, dependency-free contracts used by MyIRTeam MCP servers.

The generic evidence ledger is maintained as its own package under
``packages/mcp-evidence-ledger/src`` (importable as ``mcp_evidence_ledger``).
Its in-repository copy is put first on ``sys.path`` so a portable checkout runs
without installing anything and is preferred over a separately installed
version. This cannot override a copy a host process imported before
``myirteam_common``; tests/test_mcp_evidence_ledger.py checks which copy loads.
"""

from __future__ import annotations

from pathlib import Path
import sys

LEDGER_PACKAGE_SRC = Path(__file__).resolve().parent.parent / "packages" / "mcp-evidence-ledger" / "src"

if LEDGER_PACKAGE_SRC.is_dir() and str(LEDGER_PACKAGE_SRC) not in sys.path:
    sys.path.insert(0, str(LEDGER_PACKAGE_SRC))

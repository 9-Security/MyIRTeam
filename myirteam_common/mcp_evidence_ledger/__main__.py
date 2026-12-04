"""Allow ``python -m mcp_evidence_ledger verify ...``."""

from __future__ import annotations

import sys

from .cli import main

raise SystemExit(main(sys.argv[1:]))

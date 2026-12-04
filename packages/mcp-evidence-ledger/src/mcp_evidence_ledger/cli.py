"""Command line: ``verify <ledger.jsonl> [...] [--anchor SEQ:PREV_RECORD_HASH ...]``."""

from __future__ import annotations

import json
from pathlib import Path
import sys

from .verify import parse_anchor, verify_ledger_file


DEFAULT_PROGRAM = "python -m mcp_evidence_ledger"
CONSOLE_PROGRAM = "mcp-ledger"


def usage(program: str = DEFAULT_PROGRAM) -> str:
    return (
        f"usage: {program} verify <ledger.jsonl> [...]\n"
        f"       {program} verify <ledger.jsonl> --anchor SEQ:PREV_RECORD_HASH [...]"
    )


def main(argv: list[str], program: str = DEFAULT_PROGRAM) -> int:
    """Run the CLI; return 0 when every ledger is VALID, 1 otherwise, 2 on usage errors."""
    if len(argv) < 2 or argv[0] != "verify":
        print(usage(program), file=sys.stderr)
        return 2
    paths: list[str] = []
    anchors: list[tuple[int, str]] = []
    remaining = list(argv[1:])
    while remaining:
        item = remaining.pop(0)
        if item == "--anchor":
            if not remaining:
                print("--anchor needs a SEQ:PREV_RECORD_HASH value\n" + usage(program), file=sys.stderr)
                return 2
            try:
                anchors.append(parse_anchor(remaining.pop(0)))
            except ValueError as exc:
                print(str(exc), file=sys.stderr)
                return 2
        else:
            paths.append(item)
    if not paths or (anchors and len(paths) != 1):
        print("anchors apply to exactly one ledger file\n" + usage(program), file=sys.stderr)
        return 2
    exit_code = 0
    for raw_path in paths:
        result = verify_ledger_file(Path(raw_path), anchors)
        print(json.dumps(result, ensure_ascii=False))
        if result["status"] != "VALID":
            exit_code = 1
    return exit_code


def entry_point() -> int:
    """Console script ``mcp-ledger``."""
    return main(sys.argv[1:], program=CONSOLE_PROGRAM)

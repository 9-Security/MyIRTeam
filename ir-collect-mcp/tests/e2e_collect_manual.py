"""MANUAL real collection test for collect_triage_package. NOT run automatically.

Running this performs a REAL IR_Collect live-response collection on THIS host:
it reads live artifacts, writes a triage ZIP, takes minutes, and needs elevation
for full coverage. It is intentionally double-gated so it never fires by accident.

Run it yourself, consciously, from an elevated shell:

    set IRCOLLECT_ALLOW_COLLECTION=1
    set IRCOLLECT_EXE=External Tools/IR_Collect/IR_Collect.exe
    python ir-collect-mcp/tests/e2e_collect_manual.py --i-understand-live-response

An IRCOLLECT_EXE override outside the default project path also requires a trusted
IRCOLLECT_EXPECTED_SHA256 value or the server refuses to execute it.

Override the output dir with IRCOLLECT_COLLECT_DIR (default: %TEMP%/ir-collect-mcp/collections).
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import sys
import types

ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = ROOT / "server.py"


class FakeFastMCP:
    def __init__(self, _name: str, **kwargs) -> None:
        self.instructions = kwargs.get("instructions")

    def tool(self):
        def decorator(function):
            return function
        return decorator

    def run(self) -> None:
        pass


def _load_module():
    mcp_fastmcp = types.ModuleType("mcp.server.fastmcp")
    mcp_fastmcp.FastMCP = FakeFastMCP
    sys.modules.setdefault("mcp", types.ModuleType("mcp"))
    sys.modules.setdefault("mcp.server", types.ModuleType("mcp.server"))
    sys.modules.setdefault("mcp.server.fastmcp", mcp_fastmcp)
    spec = importlib.util.spec_from_file_location("ir_collect_server_collect", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def main() -> int:
    if "--i-understand-live-response" not in sys.argv:
        print("Refusing: this runs a REAL live-response collection. Re-run with "
              "--i-understand-live-response (and IRCOLLECT_ALLOW_COLLECTION=1) to proceed.")
        return 0
    if not os.environ.get("IRCOLLECT_ALLOW_COLLECTION"):
        print("Refusing: IRCOLLECT_ALLOW_COLLECTION is not set. Export it to 1 to enable collection.")
        return 0

    m = _load_module()
    if not m.CONFIG.exe_path.is_file():
        print(f"SKIP: IR_Collect.exe not found at {m.CONFIG.exe_path} (set IRCOLLECT_EXE).")
        return 0

    print(f"[!] Running REAL collection with IR_Collect.exe at {m.CONFIG.exe_path}")
    print(f"[!] Output dir: {m.CONFIG.collect_dir}  (this WILL change the host / write files)")
    print(f"[!] Elevated: {m.is_admin()}  (non-admin collections are partial)")
    res = m.collect_triage_package_impl(m.CONFIG, "", acknowledge_live_response=True)
    if "error" in res:
        print("FAIL:", res)
        return 1
    print(f"\n[ok] evidence_id : {res['evidence_id']}")
    print(f"[ok] zip_path    : {res['zip_path']}")
    print(f"[ok] size_bytes  : {res['size_bytes']}")
    print(f"[ok] sha256      : {res['sha256']}")
    print(f"[ok] sidecar     : {res['sha256_sidecar_present']}")
    print("\nManual collection test passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

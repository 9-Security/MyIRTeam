"""Run CAM-LDS host collections through the ir-collect MCP implementation."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path, PureWindowsPath
import platform
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from validation.run_tool_level import dataset_meta, git_revision, load_agent_core_version, manifest_sha256  # noqa: E402
from validation.score_uac_level import DEFAULT_KEY  # noqa: E402


def load_server_module(uac_root: Path) -> Any:
    os.environ["MYIRTEAM_LEDGER"] = "off"
    os.environ.pop("MYIRTEAM_LEGACY_RESPONSE_FORMAT", None)
    os.environ["IRCOLLECT_EVIDENCE_ROOTS"] = str(uac_root.resolve())
    for name, path in (("mcp_source_stub", ROOT / "tests/mcp_source_stub.py"),
                       ("ir_collect_validation", ROOT / "ir-collect-mcp/server.py")):
        spec = importlib.util.spec_from_file_location(name, path)
        if not spec or not spec.loader:
            raise RuntimeError(f"cannot load {path.name}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        if name == "mcp_source_stub":
            module.install_mcp_source_stubs()
    return module


def host_metrics(host: str, result: dict[str, Any]) -> dict[str, Any]:
    return {
        "host": host,
        # Errors may contain attacker-controlled stderr: retain a fixed diagnostic.
        "error": "analysis_failed" if result.get("error") else None,
        "input_layout_kind": (result.get("input_layout") or {}).get("kind"),
        "fact_count": result.get("fact_count"),
        "parse_coverage": (result.get("uac") or {}).get("parse_coverage"),
        "rule_matches": [{k: match.get(k) for k in ("id", "severity", "title")}
                         for match in (result.get("guided_hunt") or {}).get("rule_matches", [])],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uac-root", type=Path, required=True)
    parser.add_argument("--key", type=Path, default=DEFAULT_KEY)
    parser.add_argument("--results-dir", type=Path, default=ROOT / "validation/results/cam-lds-uac")
    args = parser.parse_args()
    started = datetime.now(timezone.utc)
    revision = git_revision()
    key = json.loads(args.key.read_text(encoding="utf-8"))
    module = load_server_module(args.uac_root)
    info = module.ircollect_info_impl(module.CONFIG)
    rows = []
    root = args.uac_root.resolve()
    for host in sorted(key["hosts"]):
        path = root / host
        try:
            if len(host.split("/")) != 2 or "\\" in host or not path.resolve().is_relative_to(root):
                raise ValueError("unsafe host key")
            result = module.analyze_artifact_folder_impl(module.CONFIG, str(path))
            rows.append(host_metrics(host, result))
        except Exception:
            rows.append(host_metrics(host, {"error": "analysis_failed"}))
    exe = info.get("exe") or {}
    manifest = {
        "started_at_utc": started.isoformat(), "ended_at_utc": datetime.now(timezone.utc).isoformat(),
        "git": revision, "python_version": sys.version, "platform": platform.platform(),
        "external_tools_manifest_sha256": manifest_sha256(), "core_version": load_agent_core_version(),
        "engine": {"path_name": PureWindowsPath(exe.get("path", "")).name,
                   "sha256": exe.get("sha256"), "version": exe.get("file_version")},
        "dataset": dataset_meta("cam-lds"),
    }
    args.results_dir.mkdir(parents=True, exist_ok=True)
    for name, data in (("per_host.json", rows), ("run_manifest.json", manifest)):
        (args.results_dir / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

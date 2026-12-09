"""Prove the runtime-neutral core validates without optional AI adapters."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent.parent
CORE_FILES = (
    ".gitignore",
    "LICENSE",
    "BOOTSTRAP.md",
    "AI_AGENT_GUIDE.md",
    "AI_AGENT_GUIDE.zh-TW.md",
    "agent-manifest.json",
    "mcp-config.example.json",
    "portable_mcp.py",
    "portable_setup.py",
    "bootstrap_tools.py",
    "bootstrap_lib.py",
    "bootstrap_signature.py",
    "bootstrap_sysinternals.py",
    ".github/workflows/ci.yml",
    "External Tools/external_tools_manifest.json",
    "core-mcp/server.py",
    "core-mcp/requirements.txt",
    "requirements.lock.txt",
    "mcp-server/autoruns_mcp.py",
    "mcp-server/requirements.txt",
    "ir-collect-mcp/server.py",
    "ir-collect-mcp/requirements.txt",
    "artifact-forensic-mcp/server.py",
    "artifact-forensic-mcp/requirements.txt",
    "myirteam_common/__init__.py",
    "myirteam_common/evidence.py",
    "myirteam_common/annotations.py",
    "myirteam_common/ledger.py",
    "myirteam_common/transport.py",
    "myirteam_common/autoruns.py",
    "myirteam_common/ioc_export.py",
    "schemas/evidence-envelope-v1.schema.json",
    "schemas/workflow-v1.schema.json",
    "templates/report-template.md",
    "tests/static_validate.py",
)


def copy_file(relative: str, destination_root: Path) -> None:
    source = ROOT / relative
    destination = destination_root / relative
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)


def main() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        distribution_root = Path(temp_dir) / "MyIRTeam-core"
        for relative in CORE_FILES:
            copy_file(relative, distribution_root)
        shutil.copytree(ROOT / "workflows", distribution_root / "workflows")
        for package in (
            "packages/mcp-evidence-ledger",
            "artifact-forensic-mcp/artifact_forensic",
            "ir-collect-mcp/ir_collect",
            "mcp-server/local_forensic",
        ):
            shutil.copytree(
                ROOT / package,
                distribution_root / package,
                ignore=shutil.ignore_patterns("__pycache__"),
            )

        for excluded in ("AGENTS.md", "CLAUDE.md", ".agents"):
            assert not (distribution_root / excluded).exists()

        environment = dict(os.environ)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [sys.executable, "-B", str(distribution_root / "tests" / "static_validate.py")],
            cwd=distribution_root,
            env=environment,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )
        if result.returncode != 0:
            raise AssertionError(
                "Core-only distribution validation failed.\n"
                f"stdout:\n{result.stdout}\n"
                f"stderr:\n{result.stderr}"
            )

    print("Core-only distribution validation passed without optional adapters.")


if __name__ == "__main__":
    main()

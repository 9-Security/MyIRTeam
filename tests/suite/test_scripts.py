"""Run every standalone test script as one pytest suite.

The project's tests are self-contained programs (``python -B <script>``) so that
they also run on a bare Windows host without pytest. This module is the single
list of those scripts: pytest runs each one in a subprocess and maps its exit
code. Scripts that print a line starting with ``SKIP:`` (for example when the
MCP SDK is not installed) are reported as skipped, unless MYIRTEAM_REQUIRE_SDK=1
is set, in which case a skipped SDK script fails.

With MYIRTEAM_COVERAGE=1 each script runs under ``coverage run --parallel-mode``
using the [tool.coverage] settings in pyproject.toml; combine and report with
``python -m coverage combine`` and ``python -m coverage report`` afterwards.

Manual end-to-end scripts (``e2e_*.py``) need real tools or a live host and are
intentionally excluded.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]

SOURCE_SCRIPTS = (
    "tests/static_validate.py",
    "tests/static_validate_adapters.py",
    "tests/test_core_distribution.py",
    "tests/test_evidence_envelope.py",
    "core-mcp/tests/test_core_helpers.py",
    "tests/test_mcp_helpers.py",
    "tests/test_local_forensic_tools.py",
    "ir-collect-mcp/tests/test_ircollect_helpers.py",
    "ir-collect-mcp/tests/test_ircollect_shaping.py",
    "ir-collect-mcp/tests/test_ircollect_tools.py",
    "ir-collect-mcp/tests/test_input_layout.py",
    "ir-collect-mcp/tests/test_real_triage_fixture.py",
    "artifact-forensic-mcp/tests/test_artifact_helpers.py",
    "artifact-forensic-mcp/tests/test_artifact_tools.py",
    "artifact-forensic-mcp/tests/test_artifact_selection.py",
    "artifact-forensic-mcp/tests/test_hive_private_copy.py",
    "artifact-forensic-mcp/tests/test_output_blocked.py",
    "tests/test_portable_config.py",
    "tests/test_evidence_ledger.py",
    "tests/test_mcp_evidence_ledger.py",
    "packages/mcp-evidence-ledger/tests/test_ledger.py",
    "tests/test_vendor_lock.py",
    "tests/test_requirements_lock.py",
    "tests/test_demo_case.py",
    "tests/test_evtx_demo.py",
    "tests/test_listing_files.py",
    "tests/test_zip_central_directory.py",
    "tests/test_zip_backslash_names.py",
    "tests/test_tar_intake.py",
    "tests/test_community_files.py",
    "tests/test_ioc_export.py",
    "tests/test_translations.py",
    "tests/test_no_network.py",
    "tests/test_untrusted_paths.py",
    "tests/test_bootstrap_tools.py",
    "tests/test_bootstrap_signature.py",
    "tests/test_tool_pins.py",
    "tests/test_bootstrap_sysinternals.py",
    "tests/test_workflow_gates.py",
    "tests/test_claude_guard.py",
    "tests/test_autoruns_summary.py",
    "tests/test_validation_scoring.py",
    "tests/test_validation_uac.py",
    "tests/test_validation_e2e.py",
)
SDK_SCRIPTS = (
    "ir-collect-mcp/tests/test_elicitation_sdk.py",
    "tests/test_mcp_sdk_contract.py",
    "tests/test_mcp_tool_serialization.py",
    "tests/test_contract_schemas.py",
    "tests/test_ioc_export_stix2.py",
)
ALL_SCRIPTS = SOURCE_SCRIPTS + SDK_SCRIPTS
SCRIPT_TIMEOUT_SECONDS = 600
# Set in CI jobs that install the MCP SDK, so an SDK test can never skip silently.
REQUIRE_SDK_ENV = "MYIRTEAM_REQUIRE_SDK"
# Set in the CI job that enforces the coverage floor ([tool.coverage.report]).
COVERAGE_ENV = "MYIRTEAM_COVERAGE"


def script_command(script: str) -> list[str]:
    command = [sys.executable, "-B"]
    if os.environ.get(COVERAGE_ENV) == "1":
        command += ["-m", "coverage", "run", "--parallel-mode", f"--rcfile={ROOT / 'pyproject.toml'}"]
    return [*command, str(ROOT / script)]


def discovered_scripts() -> set[str]:
    found: set[str] = set()
    for pattern in ("tests/test_*.py", "*/tests/test_*.py", "packages/*/tests/test_*.py"):
        found.update(path.relative_to(ROOT).as_posix() for path in ROOT.glob(pattern))
    found.update({"tests/static_validate.py", "tests/static_validate_adapters.py"})
    return found


def test_every_script_is_listed() -> None:
    """A new test script must be added here, or CI would silently skip it."""
    assert discovered_scripts() == set(ALL_SCRIPTS)


@pytest.mark.parametrize("script", ALL_SCRIPTS)
def test_script(script: str) -> None:
    environment = dict(os.environ)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PYTHONUTF8"] = "1"
    result = subprocess.run(
        script_command(script),
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=SCRIPT_TIMEOUT_SECONDS,
        check=False,
    )
    skip_lines = [line for line in result.stdout.splitlines() if line.startswith("SKIP:")]
    if result.returncode == 0 and skip_lines:
        if script in SDK_SCRIPTS and os.environ.get(REQUIRE_SDK_ENV) == "1":
            pytest.fail(f"{script} skipped although {REQUIRE_SDK_ENV}=1: {skip_lines[0]}")
        pytest.skip(skip_lines[0])
    assert result.returncode == 0, (
        f"{script} exited with {result.returncode}\n"
        f"stdout:\n{result.stdout[-4000:]}\nstderr:\n{result.stderr[-4000:]}"
    )

"""MyIRTeam-side checks for the mcp-evidence-ledger package.

The package's own behaviour is tested by packages/mcp-evidence-ledger/tests.
This script checks how MyIRTeam relies on it:

1. Compatibility: a ledger written by the code before the core was split out
   (tests/fixtures/ledger-v1) still verifies, its external anchors hold, and
   the MyIRTeam adapter attaches ledger_ref in the same shape, so
   result_sha256 is computed the same way.
2. Independence: a copy of packages/mcp-evidence-ledger, moved out of the
   repository, passes its own test suite in a subprocess where MyIRTeam is
   not importable.
3. Wiring: myirteam_common loads the in-repository package, not another copy.
4. Boundary guard: static_validate's import check reports non-stdlib static
   and dynamic imports.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
PACKAGE_DIR = ROOT / "packages" / "mcp-evidence-ledger"
CORE_DIR = PACKAGE_DIR / "src" / "mcp_evidence_ledger"
FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "ledger-v1"
sys.path.insert(0, str(ROOT))

import myirteam_common  # noqa: E402,F401  (puts the in-repository package on sys.path)
from myirteam_common.ledger import EnvelopeAdapter, canonical_json_bytes  # noqa: E402
import mcp_evidence_ledger  # noqa: E402
from mcp_evidence_ledger import find_ledger_record, verify_ledger_file  # noqa: E402


def test_v1_fixture_compatibility() -> None:
    ledgers = sorted(FIXTURE_DIR.glob("*.jsonl"))
    assert len(ledgers) == 1, ledgers
    ledger_path = ledgers[0]
    package_fixture = PACKAGE_DIR / "tests" / "fixtures" / "ledger-v1.jsonl"
    assert package_fixture.read_bytes() == ledger_path.read_bytes(), "both v1 fixtures must stay identical"
    responses = json.loads((FIXTURE_DIR / "responses.json").read_text(encoding="utf-8"))
    assert len(responses) == 3

    anchors = [
        (response["provenance"]["ledger_ref"]["seq"], response["provenance"]["ledger_ref"]["prev_record_hash"])
        for response in responses
    ]
    verdict = verify_ledger_file(ledger_path, anchors)
    assert verdict["status"] == "VALID", verdict
    assert verdict["records"] == 6 and verdict["anchors_checked"] == 3

    adapter = EnvelopeAdapter()
    for response in responses:
        ref = response["provenance"]["ledger_ref"]
        record = find_ledger_record(ledger_path, response["evidence_id"])
        assert record is not None and record["seq"] == ref["seq"]
        expected = hashlib.sha256(canonical_json_bytes(response)).hexdigest()
        assert record["result_sha256"] == expected, "the stored response digest must still match"

        # Re-attaching the same reference with the current adapter reproduces
        # the exact bytes the old code hashed.
        stripped = copy.deepcopy(response)
        del stripped["provenance"]["ledger_ref"]
        assert adapter.attach_ref(stripped, dict(ref)) is True
        assert hashlib.sha256(canonical_json_bytes(stripped)).hexdigest() == record["result_sha256"]
        assert adapter.describe(stripped) == {
            "status": record["status"],
            "evidence_id": record["evidence_id"],
            "snapshot_id": record["snapshot_id"],
        }

    records = [json.loads(line) for line in ledger_path.read_text(encoding="utf-8").splitlines()]
    assert [record["type"] for record in records] == [
        "session_start",
        "tool_call",
        "tool_call",
        "tool_call",
        "tool_call",
        "tool_exception",
    ]
    plain = records[4]
    assert plain["status"] == "FAILED" and plain["evidence_id"] is None
    assert "TRUNCATED len=5000" in plain["arguments"]["q"]
    assert adapter.describe("Error: plain failure")["status"] == plain["status"]


def test_package_outside_repository() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        copy_root = Path(temp_dir).resolve() / "mcp-evidence-ledger"
        shutil.copytree(PACKAGE_DIR, copy_root, ignore=shutil.ignore_patterns("__pycache__"))
        environment = {
            key: value for key, value in os.environ.items() if key not in {"PYTHONPATH", "PYTHONHOME"}
        }
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [sys.executable, "-B", str(copy_root / "tests" / "test_ledger.py")],
            cwd=copy_root,
            env=environment,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )
        assert result.returncode == 0, result.stderr or result.stdout
        assert str(copy_root / "src") in result.stdout, "the copied package must be the one tested"


def test_wiring() -> None:
    assert Path(mcp_evidence_ledger.__file__).resolve().is_relative_to(CORE_DIR)
    assert sys.path.index(str(myirteam_common.LEDGER_PACKAGE_SRC)) < len(sys.path)
    assert (PACKAGE_DIR / "LICENSE").read_bytes() == (ROOT / "LICENSE").read_bytes()


def test_import_boundary_guard() -> None:
    spec = importlib.util.spec_from_file_location(
        "static_validate_for_ledger_core", ROOT / "tests" / "static_validate.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.standalone_import_violations(CORE_DIR) == []
    with tempfile.TemporaryDirectory() as temp_dir:
        package = Path(temp_dir) / "pkg"
        package.mkdir()
        (package / "good.py").write_text(
            "from __future__ import annotations\nimport json\nimport importlib\nfrom . import other\n"
            "from .canonical import utc_now\nimportlib.import_module('.sibling', __package__)\n"
            "importlib.import_module('json')\n",
            encoding="utf-8",
        )
        (package / "bad.py").write_text(
            "import os\nimport importlib\nimport mcp.types\nfrom myirteam_common.evidence import x\n"
            "importlib.import_module('myirteam_common.ledger')\n__import__('requests')\n"
            "name = 'x'\nimportlib.import_module(name)\n"
            "from importlib import import_module as load\nload('requests')\n",
            encoding="utf-8",
        )
        violations = module.standalone_import_violations(package)
        assert violations == [
            "bad.py:3: mcp.types",
            "bad.py:4: myirteam_common.evidence",
            "bad.py:5: myirteam_common.ledger",
            "bad.py:6: requests",
            "bad.py:8: <dynamic import>",
            "bad.py:10: requests",
        ], violations


def main() -> None:
    test_v1_fixture_compatibility()
    test_package_outside_repository()
    test_wiring()
    test_import_boundary_guard()
    print("mcp-evidence-ledger integration tests passed (4 cases).")


if __name__ == "__main__":
    main()

"""Vendored packages under packages/ must match packages/vendor-lock.json.

1. The repository's vendored copies match the lock.
2. On a copy of packages/, a changed, an added, and a removed file, an
   unlocked package directory, and a version bump without re-locking are each
   reported; CRLF line endings are not.
3. ``update`` re-records a package and keeps its upstream repository.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
PACKAGES_DIR = ROOT / "packages"
PACKAGE = "mcp-evidence-ledger"

spec = importlib.util.spec_from_file_location("vendor_lock_under_test", PACKAGES_DIR / "vendor_lock.py")
assert spec and spec.loader
vendor_lock = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = vendor_lock
spec.loader.exec_module(vendor_lock)


def test_repository_matches_lock() -> None:
    assert vendor_lock.check() == []
    entry = vendor_lock.load_lock()["packages"][PACKAGE]
    assert entry["upstream_repository"] == "https://github.com/9-Security/mcp-evidence-ledger"
    assert entry["version"] == vendor_lock.project_version(PACKAGES_DIR / PACKAGE)
    assert "src/mcp_evidence_ledger/__init__.py" in entry["files"]


def copy_packages(destination: Path) -> tuple[Path, Path]:
    packages = destination / "packages"
    shutil.copytree(PACKAGES_DIR, packages, ignore=shutil.ignore_patterns("__pycache__"))
    return packages, packages / "vendor-lock.json"


def test_detects_changes() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        packages, lock = copy_packages(Path(temp_dir))
        package = packages / PACKAGE
        assert vendor_lock.check(packages, lock) == []

        # CRLF conversion (a Windows checkout) is not a change.
        readme = package / "README.md"
        readme.write_bytes(readme.read_bytes().replace(b"\n", b"\r\n"))
        # Ignored local output is not a change either.
        (package / "src" / "mcp_evidence_ledger" / "__pycache__").mkdir()
        (package / "src" / "mcp_evidence_ledger" / "__pycache__" / "x.pyc").write_bytes(b"\0")
        (package / ".DS_Store").write_bytes(b"\0")
        (package / "README.md.swp").write_bytes(b"\0")
        assert vendor_lock.check(packages, lock) == []

        decorator = package / "src" / "mcp_evidence_ledger" / "decorator.py"
        decorator.write_text(decorator.read_text(encoding="utf-8") + "\n# local edit\n", encoding="utf-8")
        (package / "src" / "mcp_evidence_ledger" / "extra.py").write_text("x = 1\n", encoding="utf-8")
        (package / "SPEC.md").unlink()
        (packages / "unlocked-package").mkdir()
        problems = vendor_lock.check(packages, lock)
        assert problems == [
            "unlocked-package: vendored directory is not in vendor-lock.json",
            f"{PACKAGE}/SPEC.md: missing",
            f"{PACKAGE}/src/mcp_evidence_ledger/extra.py: not in the lock",
            f"{PACKAGE}/src/mcp_evidence_ledger/decorator.py: content differs from the lock",
        ], problems

        # A hand-edited lock whose file list no longer matches its tree digest.
        data = json.loads(lock.read_text(encoding="utf-8"))
        data["packages"][PACKAGE]["tree_sha256"] = "0" * 64
        lock.write_text(json.dumps(data), encoding="utf-8")
        assert f"{PACKAGE}: tree_sha256 does not match the locked file list" in vendor_lock.check(packages, lock)

        # A missing or malformed lock is reported, not raised.
        lock.write_text("{not json", encoding="utf-8")
        assert vendor_lock.check(packages, lock)[0].startswith("vendor-lock.json: unreadable")
        lock.write_text('{"lock_schema_version": 2, "packages": {}}', encoding="utf-8")
        assert vendor_lock.check(packages, lock) == ["vendor-lock.json: unsupported lock_schema_version 2"]
        lock.unlink()
        assert vendor_lock.check(packages, lock) == ["vendor-lock.json: missing"]


def test_update_keeps_upstream_and_records_version() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        packages, lock = copy_packages(Path(temp_dir))
        pyproject = packages / PACKAGE / "pyproject.toml"
        pyproject.write_text(
            pyproject.read_text(encoding="utf-8").replace('version = "0.1.0"', 'version = "0.1.1"', 1),
            encoding="utf-8",
        )
        problems = vendor_lock.check(packages, lock)
        assert f"{PACKAGE}: lock version '0.1.0' != pyproject version '0.1.1'" in problems, problems

        vendor_lock.update(PACKAGE, "v0.1.1", packages, lock)
        assert vendor_lock.check(packages, lock) == []
        entry = vendor_lock.load_lock(lock)["packages"][PACKAGE]
        assert entry["version"] == "0.1.1" and entry["upstream_ref"] == "v0.1.1"
        assert entry["upstream_repository"] == "https://github.com/9-Security/mcp-evidence-ledger"


def main() -> None:
    test_repository_matches_lock()
    test_detects_changes()
    test_update_keeps_upstream_and_records_version()
    print("vendor lock tests passed (3 cases).")


if __name__ == "__main__":
    main()

"""Pin the vendored copies under packages/ to a recorded file set.

MyIRTeam runs from a plain folder or a USB drive without installing anything,
so packages it depends on are vendored under ``packages/<name>/`` rather than
installed with pip. ``packages/vendor-lock.json`` records, per package, its
version, the upstream repository and ref it was taken from, and the SHA-256 of
every file. ``check`` fails when a vendored file was changed, added, or
removed without updating the lock, so a local edit cannot silently diverge
from the upstream release.

Usage:
    python -B packages/vendor_lock.py check
    python -B packages/vendor_lock.py update <name> [--upstream-ref REF]

``update`` is a maintainer action after replacing a vendored copy with an
upstream release (or, before the upstream repository exists, after changing
the in-repository source). Digests are computed over the file bytes with CRLF
normalised to LF, so a Windows checkout with ``core.autocrlf`` matches.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import tomllib
from typing import Any

PACKAGES_DIR = Path(__file__).resolve().parent
LOCK_PATH = PACKAGES_DIR / "vendor-lock.json"
LOCK_SCHEMA_VERSION = 1
# Local build, cache, and tool output never belongs to a vendored copy.
IGNORED_DIR_NAMES = frozenset(
    {"__pycache__", ".mypy_cache", ".ruff_cache", ".pytest_cache", ".venv", "build", "dist"}
)
IGNORED_SUFFIXES = (".pyc", ".pyo", ".egg-info", ".swp", ".swo", "~")
# Operating-system and editor metadata files.
IGNORED_FILE_NAMES = frozenset({".DS_Store", "Thumbs.db", "desktop.ini"})


def file_digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def is_ignored(relative: Path) -> bool:
    return relative.name in IGNORED_FILE_NAMES or any(
        part in IGNORED_DIR_NAMES or part.endswith(IGNORED_SUFFIXES) for part in relative.parts
    )


def package_files(package_dir: Path) -> dict[str, str]:
    files: dict[str, str] = {}
    for path in sorted(package_dir.rglob("*")):
        relative = path.relative_to(package_dir)
        if path.is_file() and not is_ignored(relative):
            files[relative.as_posix()] = file_digest(path)
    return files


def tree_digest(files: dict[str, str]) -> str:
    listing = "".join(f"{name}\0{digest}\n" for name, digest in sorted(files.items()))
    return hashlib.sha256(listing.encode("utf-8")).hexdigest()


class LockError(ValueError):
    """The lock file is missing, unreadable, or not a version 1 lock."""


def load_lock(lock_path: Path = LOCK_PATH) -> dict[str, Any]:
    try:
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise LockError(f"{lock_path.name}: missing") from exc
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LockError(f"{lock_path.name}: unreadable ({exc})") from exc
    if not isinstance(lock, dict) or lock.get("lock_schema_version") != LOCK_SCHEMA_VERSION:
        version = lock.get("lock_schema_version") if isinstance(lock, dict) else None
        raise LockError(f"{lock_path.name}: unsupported lock_schema_version {version!r}")
    if not isinstance(lock.get("packages"), dict):
        raise LockError(f"{lock_path.name}: 'packages' must be an object")
    return lock


def check(packages_dir: Path = PACKAGES_DIR, lock_path: Path = LOCK_PATH) -> list[str]:
    """Return one message per difference between the vendored copies and the lock."""
    problems: list[str] = []
    try:
        lock = load_lock(lock_path)
    except LockError as exc:
        return [str(exc)]
    locked_packages: dict[str, Any] = lock.get("packages", {})
    present = sorted(path.name for path in packages_dir.iterdir() if path.is_dir() and not is_ignored(Path(path.name)))
    for name in present:
        if name not in locked_packages:
            problems.append(f"{name}: vendored directory is not in {lock_path.name}")
    for name, entry in sorted(locked_packages.items()):
        package_dir = packages_dir / name
        if not package_dir.is_dir():
            problems.append(f"{name}: locked but missing")
            continue
        actual = package_files(package_dir)
        expected: dict[str, str] = entry.get("files", {})
        for relative in sorted(expected.keys() - actual.keys()):
            problems.append(f"{name}/{relative}: missing")
        for relative in sorted(actual.keys() - expected.keys()):
            problems.append(f"{name}/{relative}: not in the lock")
        for relative in sorted(expected.keys() & actual.keys()):
            if expected[relative] != actual[relative]:
                problems.append(f"{name}/{relative}: content differs from the lock")
        if entry.get("tree_sha256") != tree_digest(expected):
            problems.append(f"{name}: tree_sha256 does not match the locked file list")
        version = project_version(package_dir)
        if version is not None and entry.get("version") != version:
            problems.append(f"{name}: lock version {entry.get('version')!r} != pyproject version {version!r}")
    return problems


def project_version(package_dir: Path) -> str | None:
    pyproject = package_dir / "pyproject.toml"
    if not pyproject.is_file():
        return None
    version = tomllib.loads(pyproject.read_text(encoding="utf-8")).get("project", {}).get("version")
    return str(version) if version is not None else None


def update(name: str, upstream_ref: str | None, packages_dir: Path = PACKAGES_DIR, lock_path: Path = LOCK_PATH) -> None:
    package_dir = packages_dir / name
    if not package_dir.is_dir():
        raise FileNotFoundError(f"no vendored package {name!r} under {packages_dir}")
    lock: dict[str, Any] = (
        load_lock(lock_path) if lock_path.is_file() else {"lock_schema_version": LOCK_SCHEMA_VERSION, "packages": {}}
    )
    entry: dict[str, Any] = lock["packages"].get(name, {})
    files = package_files(package_dir)
    entry.update(
        {
            "version": project_version(package_dir),
            "upstream_repository": entry.get("upstream_repository"),
            "upstream_ref": upstream_ref if upstream_ref is not None else entry.get("upstream_ref"),
            "tree_sha256": tree_digest(files),
            "files": files,
        }
    )
    lock["packages"][name] = dict(sorted(entry.items()))
    lock_path.write_text(json.dumps(lock, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="python -B packages/vendor_lock.py")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="verify the vendored copies against vendor-lock.json")
    update_parser = commands.add_parser("update", help="re-record one vendored package (maintainers only)")
    update_parser.add_argument("name")
    update_parser.add_argument("--upstream-ref", default=None, help="upstream tag or commit the copy was taken from")
    arguments = parser.parse_args(argv)
    if arguments.command == "check":
        problems = check()
        for problem in problems:
            print(problem, file=sys.stderr)
        if problems:
            print("Vendored packages differ from packages/vendor-lock.json.", file=sys.stderr)
            return 1
        print("Vendored packages match packages/vendor-lock.json.")
        return 0
    update(arguments.name, arguments.upstream_ref)
    print(f"Updated packages/vendor-lock.json for {arguments.name}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

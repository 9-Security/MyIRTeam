"""Hash-locked Python dependencies for the MCP servers, development and CI.

The requirement input files state the version ranges MyIRTeam supports. The
lock files pin one version of every package, including transitive ones, with
the SHA-256 of each published file, so ``pip install --require-hashes`` refuses
a package that is missing from the lock or whose file differs from the one
that was reviewed:

    requirements.lock.txt       the MCP servers (inputs: */requirements.txt)
    requirements-dev.lock.txt   tests, linters and CI (input: requirements-dev.txt)
    requirements-test.lock.txt  CI jobs without the MCP SDK (input: requirements-test.txt)

Install with ``--only-binary=:all:`` as well: a source distribution's hash is
checked, but the build dependencies pip would fetch to build it are not.

Usage:
    python -B packages/requirements_lock.py check
    python -B packages/requirements_lock.py update

``check`` runs offline: it fails when an input file changed since the lock was
written, when a lock entry is not ``name==version`` with hashes, when a locked
version is outside an input's range, or when two locks pin a package to
different versions. ``update`` is a maintainer action: it resolves with ``uv``
for every platform and Python version MyIRTeam supports (``--universal``),
needs network access, and replaces the locks only when every new lock passes
``check``; review the version changes before committing.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
PYTHON_FLOOR = "3.11"
RUNTIME_INPUTS = (
    "core-mcp/requirements.txt",
    "mcp-server/requirements.txt",
    "ir-collect-mcp/requirements.txt",
    "artifact-forensic-mcp/requirements.txt",
)
LOCKS: dict[str, tuple[str, ...]] = {
    "requirements.lock.txt": RUNTIME_INPUTS,
    "requirements-dev.lock.txt": ("requirements-dev.txt",),
    "requirements-test.lock.txt": ("requirements-test.txt",),
}
INPUT_LINE = re.compile(r"^# input-sha256: (?P<digest>[0-9a-f]{64}) (?P<path>\S+)$")
PIN = re.compile(r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)==(?P<version>\S+)$")
HASH = re.compile(r"^--hash=sha256:[0-9a-f]{64}$")
# A concrete PEP 440 version: no wildcard and no local "+" segment.
VERSION = re.compile(r"^(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?$")
INPUT_REQUIREMENT = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?P<spec>[<>=!~][^;#]*)?")

Runner = Callable[..., Any]


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def input_digest(root: Path, relative: str) -> str:
    # CRLF normalised to LF, so a Windows checkout with core.autocrlf matches.
    data = (root / relative).read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def _logical_lines(text: str) -> list[str]:
    """Requirement lines with backslash continuations joined; comment lines dropped."""
    joined: list[str] = []
    pending = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not pending and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            pending += stripped[:-1] + " "
            continue
        joined.append((pending + stripped).strip())
        pending = ""
    if pending:
        joined.append(pending.strip() + " \\")
    return joined


def _marker_problem(marker: str) -> str | None:
    try:
        from packaging.markers import InvalidMarker, Marker
    except ImportError:
        return None
    try:
        Marker(marker)
    except InvalidMarker as exc:
        return f"invalid marker {marker!r}: {exc}"
    return None


def parse_lock(text: str) -> tuple[dict[str, str], dict[str, list[str]], list[str]]:
    """Recorded input digests, pinned versions per package, and format problems."""
    digests: dict[str, str] = {}
    for line in text.splitlines():
        recorded = INPUT_LINE.match(line.strip())
        if recorded:
            digests[recorded["path"]] = recorded["digest"]
    versions: dict[str, list[str]] = {}
    problems: list[str] = []
    for line in _logical_lines(text):
        if line.endswith("\\"):
            problems.append(f"continuation at end of file: {line}")
            continue
        requirement, separator, options = line.partition(" --")
        options = ("--" + options) if separator else ""
        requirement, has_marker, marker = requirement.partition(";")
        pin = PIN.match(requirement.strip())
        if not pin:
            problems.append(f"not a name==version pin: {line}")
            continue
        label = f"{pin['name']}=={pin['version']}"
        if not VERSION.match(pin["version"]):
            problems.append(f"{label}: not a concrete version")
        if has_marker:
            marker_problem = _marker_problem(marker.strip())
            if marker_problem:
                problems.append(f"{label}: {marker_problem}")
        tokens = options.split()
        if not tokens:
            problems.append(f"{label} has no --hash")
        for token in tokens:
            if not HASH.match(token):
                problems.append(f"{label}: unexpected option {token!r}")
        versions.setdefault(canonical(pin["name"]), []).append(pin["version"])
    return digests, versions, problems


def input_requirements(root: Path, relative: str) -> list[tuple[str, str]]:
    found = []
    for line in (root / relative).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        match = INPUT_REQUIREMENT.match(line)
        if match:
            found.append((canonical(match["name"]), (match["spec"] or "").strip()))
    return found


def version_in_range(version: str, spec: str) -> bool | None:
    """Whether version satisfies spec, or None when packaging is unavailable.

    Raises ValueError for a range packaging cannot parse.
    """
    if not spec:
        return True
    try:
        from packaging.specifiers import InvalidSpecifier, SpecifierSet
    except ImportError:
        return None
    try:
        specifier = SpecifierSet(spec)
    except InvalidSpecifier as exc:
        raise ValueError(f"invalid version range {spec!r}: {exc}") from exc
    return specifier.contains(version, prereleases=True)


def check_texts(root: Path, texts: dict[str, str | None]) -> list[str]:
    """Problems with a set of lock texts (None: the lock file is missing)."""
    problems: list[str] = []
    pinned: dict[str, dict[str, list[str]]] = {}
    for lock_name, inputs in LOCKS.items():
        text = texts.get(lock_name)
        if text is None:
            problems.append(f"{lock_name} is missing; run: python -B packages/requirements_lock.py update")
            continue
        digests, versions, format_problems = parse_lock(text)
        pinned[lock_name] = versions
        problems.extend(f"{lock_name}: {problem}" for problem in format_problems)
        if set(digests) != set(inputs):
            problems.append(f"{lock_name}: records inputs {sorted(digests)}, expected {sorted(inputs)}")
        for relative in inputs:
            try:
                current = input_digest(root, relative)
                wanted = input_requirements(root, relative)
            except (OSError, UnicodeDecodeError) as exc:
                problems.append(f"{lock_name}: cannot read input {relative}: {exc}")
                continue
            if digests.get(relative) != current:
                problems.append(f"{lock_name}: {relative} changed since the lock was written; run update")
            for name, spec in wanted:
                if name not in versions:
                    problems.append(f"{lock_name}: {name} from {relative} is not locked")
                    continue
                for version in versions[name]:
                    if not VERSION.match(version):
                        continue  # already reported as not a concrete version
                    try:
                        inside = version_in_range(version, spec)
                    except ValueError as exc:
                        problems.append(f"{lock_name}: {relative}: {exc}")
                        break
                    if inside is False:
                        problems.append(f"{lock_name}: {name}=={version} is outside {spec} ({relative})")
    names = sorted(pinned)
    for position, first in enumerate(names):
        for second in names[position + 1:]:
            for package, first_versions in pinned[first].items():
                other = pinned[second].get(package)
                if other is not None and set(other) != set(first_versions):
                    problems.append(f"{package} is locked to {first_versions} in {first} but {other} in {second}")
    return problems


def read_locks(root: Path) -> tuple[dict[str, str | None], list[str]]:
    texts: dict[str, str | None] = {}
    problems: list[str] = []
    for lock_name in LOCKS:
        path = root / lock_name
        try:
            texts[lock_name] = path.read_text(encoding="utf-8") if path.is_file() else None
        except (OSError, UnicodeDecodeError) as exc:
            texts[lock_name] = None
            problems.append(f"cannot read {lock_name}: {exc}")
    return texts, problems


def check(root: Path = ROOT) -> list[str]:
    texts, problems = read_locks(root)
    return problems + check_texts(root, texts)


def compile_lock(root: Path, uv: str, inputs: tuple[str, ...], runner: Runner) -> str:
    command = [
        uv, "pip", "compile", "--universal", "--generate-hashes", "--no-header",
        "--python-version", PYTHON_FLOOR, "--quiet", *inputs,
    ]
    try:
        result = runner(command, cwd=root, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise RuntimeError(f"cannot run uv: {exc}") from exc
    if result.returncode != 0:
        raise RuntimeError(f"uv pip compile {' '.join(inputs)} failed:\n{result.stderr}")
    return str(result.stdout).replace("\r\n", "\n").strip("\n")


def update(root: Path = ROOT, runner: Runner = subprocess.run, uv: str | None = None) -> int:
    """Write new locks, but only if every one compiles and the set passes check."""
    uv = uv or shutil.which("uv")
    if uv is None:
        print("update needs uv (https://docs.astral.sh/uv/)", file=sys.stderr)
        return 2
    candidates: dict[str, str | None] = {}
    try:
        for lock_name, inputs in LOCKS.items():
            body = compile_lock(root, uv, inputs, runner)
            header = [
                "# Generated by packages/requirements_lock.py; do not edit by hand.",
                f"# Install with: python -m pip install --require-hashes --only-binary=:all: -r {lock_name}",
                *(f"# input-sha256: {input_digest(root, relative)} {relative}" for relative in inputs),
            ]
            candidates[lock_name] = "\n".join(header) + "\n" + body + "\n"
    except (RuntimeError, OSError) as exc:
        print(f"update failed; the existing locks are unchanged: {exc}", file=sys.stderr)
        return 1
    problems = check_texts(root, candidates)
    if problems:
        print("update failed; the existing locks are unchanged:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    return _replace_all(root, {name: text for name, text in candidates.items() if text is not None})


# Indirections so tests can make a write or a rename fail.
_write_bytes = Path.write_bytes
_os_replace = os.replace


def _remove(path: Path, errors: list[str]) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        errors.append(f"could not remove {path.name}: {exc}")


def _replace_all(root: Path, texts: dict[str, str]) -> int:
    """Replace every lock, or none: on a failure the previous locks are put back.

    Each new lock is first written next to its target (``.new``). Only when
    all are written does each original move aside (``.old``) and its new lock
    take its place; a failure then moves back the originals already replaced.
    """
    errors: list[str] = []
    staged: dict[str, Path] = {}
    try:
        for lock_name, text in texts.items():
            temp = root / (lock_name + ".new")
            staged[lock_name] = temp
            _write_bytes(temp, text.encode("utf-8"))
    except OSError as exc:
        for temp in staged.values():
            _remove(temp, errors)
        print(f"update failed while writing; the existing locks are unchanged: {exc}", file=sys.stderr)
        for error in errors:
            print(f"  {error}", file=sys.stderr)
        return 1

    replaced: list[tuple[str, Path | None]] = []
    try:
        for lock_name, temp in staged.items():
            path = root / lock_name
            backup: Path | None = None
            if path.exists():
                backup = root / (lock_name + ".old")
                _os_replace(path, backup)
            replaced.append((lock_name, backup))
            _os_replace(temp, path)
    except OSError as exc:
        for lock_name, backup in reversed(replaced):
            path = root / lock_name
            try:
                if backup is not None:
                    _os_replace(backup, path)
                else:
                    path.unlink(missing_ok=True)
            except OSError as restore_exc:
                errors.append(f"could not restore {lock_name}: {restore_exc}")
        for temp in staged.values():
            _remove(temp, errors)
        if errors:
            print(f"update failed while replacing ({exc}); restoration is INCOMPLETE:", file=sys.stderr)
            for error in errors:
                print(f"  {error}", file=sys.stderr)
            print("  check the .old and .new files next to the locks by hand", file=sys.stderr)
        else:
            print(f"update failed while replacing; the previous locks were restored: {exc}", file=sys.stderr)
        return 1
    for lock_name, backup in replaced:
        if backup is not None:
            _remove(backup, errors)
        print(f"wrote {lock_name}")
    for error in errors:
        print(f"warning: {error}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("command", choices=("check", "update"))
    args = parser.parse_args(argv)
    if args.command == "update":
        return update()
    problems = check()
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1
    print("Requirement locks match their inputs.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

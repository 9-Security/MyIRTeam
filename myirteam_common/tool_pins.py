"""Pins that bind what actually runs: the executable and the files next to it.

Shared by every server that starts an external tool. ``verify_pins`` checks an
executable's SHA-256 and, depending on the tool, every file in its folder
(``tree_sha256``), named files next to it (``companions``), or the names the
folder may hold at all (``folder_rule``). ``hold_verified`` keeps the checked
files and folders open while the tool runs, so the files that were checked are
the files the tool loads.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
import contextlib
from dataclasses import dataclass, field
import os
from pathlib import Path
import subprocess
from typing import Any

from myirteam_common.pinned_files import HeldFiles, ReparsePointError, _is_link

# Folder names reported in one refusal; the count is always given in full.
MAX_REPORTED_NAMES = 20


@dataclass(frozen=True)
class FolderRule:
    """The only entries a tool's folder may hold besides nothing.

    Windows loads a DLL from the executable's folder before the system
    folders, and a ``.local`` folder or ``.manifest`` file next to it can
    redirect what is loaded, so anything not named here is refused. Names
    compare case-insensitively, as NTFS does.

    ``names``: files allowed at the top level. ``suffixes``: top-level files
    allowed by extension (Sysinternals tools that share one folder).
    ``subfolders``: folder name -> extensions allowed for files directly in
    it; such a folder may hold no folders of its own.
    """

    names: frozenset[str] = frozenset()
    suffixes: frozenset[str] = frozenset()
    subfolders: Mapping[str, frozenset[str]] = field(default_factory=dict)

    @staticmethod
    def of(
        names: tuple[str, ...] = (),
        suffixes: tuple[str, ...] = (),
        subfolders: Mapping[str, tuple[str, ...]] | None = None,
    ) -> FolderRule:
        return FolderRule(
            names=frozenset(name.casefold() for name in names),
            suffixes=frozenset(suffix.casefold() for suffix in suffixes),
            subfolders={
                name.casefold(): frozenset(suffix.casefold() for suffix in allowed)
                for name, allowed in (subfolders or {}).items()
            },
        )

    def allows_file(self, name: str) -> bool:
        return name.casefold() in self.names or _has_suffix(name, self.suffixes)

    def with_names(self, *names: str) -> FolderRule:
        return FolderRule(
            names=self.names | {name.casefold() for name in names},
            suffixes=self.suffixes,
            subfolders=self.subfolders,
        )


# The Sysinternals tools share one folder, which may also hold the rest of the
# Sysinternals Suite (programs, help files, Eula.txt) but no DLL, no
# .manifest or .config file, and no folder (such as a .local redirection).
SYSINTERNALS_FOLDER_RULE = FolderRule.of(suffixes=(".exe", ".chm", ".txt"))


def _has_suffix(name: str, suffixes: frozenset[str]) -> bool:
    folded = name.casefold()
    return any(folded.endswith(suffix) and len(folded) > len(suffix) for suffix in suffixes)


def folder_rule_violations(folder: Path, rule: FolderRule, held: HeldFiles) -> list[str]:
    """Relative names in ``folder`` that ``rule`` does not allow; allowed subfolders are held.

    A link or other reparse point anywhere is refused (ReparsePointError).
    """
    refused: list[str] = []
    with os.scandir(folder) as scan:
        entries = list(scan)
    for entry in entries:
        path = Path(entry.path)
        if _is_link(entry):
            raise ReparsePointError(f"refusing a link or reparse point: {path}")
        folded = entry.name.casefold()
        if entry.is_dir(follow_symlinks=False):
            allowed = rule.subfolders.get(folded)
            if allowed is None:
                refused.append(entry.name + "/")
                continue
            held.hold_directory(path)
            with os.scandir(path) as inner_scan:
                inner = list(inner_scan)
            for child in inner:
                if _is_link(child):
                    raise ReparsePointError(f"refusing a link or reparse point: {child.path}")
                if not child.is_file(follow_symlinks=False) or not _has_suffix(child.name, allowed):
                    refused.append(f"{entry.name}/{child.name}")
        elif not entry.is_file(follow_symlinks=False) or not rule.allows_file(entry.name):
            refused.append(entry.name)
    return sorted(refused, key=str.casefold)


@dataclass(frozen=True)
class ToolPins:
    """What must match before a tool runs.

    ``tree_sha256`` pins every file in the executable's directory (the .NET EZ
    Tools load companion DLLs and runtime config from there); ``tree_required``
    refuses to run without it. ``companions`` pins named files next to the
    executable (Hayabusa's rule files); ``companions_required`` names the files
    that must be pinned. ``folder_rule`` names what else the folder may hold,
    for tools without a tree pin.
    """

    label: str
    path: Path
    sha256: str | None
    tree_sha256: str | None = None
    tree_required: bool = False
    companions: dict[str, str] = field(default_factory=dict)
    companions_required: tuple[str, ...] = ()
    folder_rule: FolderRule | None = None


class ToolIntegrityError(subprocess.SubprocessError):
    """A tool's files did not match their pins, so it was not run."""

    def __init__(self, integrity: dict[str, Any]) -> None:
        super().__init__(str(integrity.get("error") or "integrity check failed"))
        self.integrity = integrity


def _failed(pins: ToolPins, error: str, **extra: Any) -> dict[str, Any]:
    return {"status": "FAILED", "error": error, "path": str(pins.path), "verified": False, **extra}


def _verify_companions(
    pins: ToolPins, folder: Path, hash_file: Callable[[Path], str]
) -> dict[str, Any] | None:
    missing = [name for name in pins.companions_required if name not in pins.companions]
    if missing:
        return _failed(pins, f"{pins.label}: no SHA-256 pin is configured for {', '.join(missing)}.")
    for name, expected in sorted(pins.companions.items()):
        companion = folder / name
        if not companion.is_file():
            return _failed(pins, f"{pins.label}: required file not found: {companion}")
        if hash_file(companion).lower() != expected.lower():
            return _failed(pins, f"{pins.label}: {name} SHA-256 does not match the configured value.")
    return None


def _verify_folder_rule(
    pins: ToolPins, folder: Path, run_path: Path, held: HeldFiles
) -> dict[str, Any] | None:
    if pins.folder_rule is None:
        return None
    # The pinned executable and companions are always allowed, whatever their names.
    rule = pins.folder_rule.with_names(run_path.name, *pins.companions)
    refused = folder_rule_violations(folder, rule, held)
    if not refused:
        return None
    return _failed(
        pins,
        f"{pins.label}: its folder holds {len(refused)} file(s) or folder(s) it may not "
        f"({', '.join(refused[:MAX_REPORTED_NAMES])}); a file next to the tool could be loaded "
        "by it. Remove them or move the tool to a folder of its own.",
        unexpected_files=refused[:MAX_REPORTED_NAMES],
    )


def verify_pins(pins: ToolPins, held: HeldFiles | None = None) -> dict[str, Any]:
    """Check ``pins``; with ``held``, the checked files stay open after it returns.

    Without ``held`` the same checks run (links and junctions refused) and the
    handles are released at the end: a preflight, not a guarantee for a run.
    """
    if held is None:
        with HeldFiles() as temporary:
            return verify_pins(pins, temporary)
    hash_file: Callable[[Path], str] = held.hash
    if not pins.path.is_file():
        return _failed(pins, f"{pins.label} executable not found: {pins.path}")
    if not pins.sha256:
        return _failed(pins, f"{pins.label} exists but no expected SHA-256 is configured.", expected_sha256=None)
    try:
        actual = hash_file(pins.path)
        # With held handles, the rest is checked under the executable's real
        # folder, which the tool is then run from; a link on the way is resolved.
        run_path = held.paths[pins.path]
        folder = run_path.parent
        held.hold_directory(folder)
        if actual.lower() != pins.sha256.lower():
            return _failed(
                pins,
                f"{pins.label} SHA-256 does not match the configured value.",
                sha256=actual,
                expected_sha256=pins.sha256,
            )
        if pins.tree_required and not pins.tree_sha256:
            return _failed(
                pins,
                f"{pins.label}: no SHA-256 pin is configured for the files in its directory. "
                "Re-run bootstrap_tools.py and portable_setup.py to record one.",
                sha256=actual,
            )
        tree_actual = None
        if pins.tree_sha256:
            tree_actual = held.tree_digest(folder)
            if tree_actual.lower() != pins.tree_sha256.lower():
                return _failed(
                    pins,
                    f"{pins.label}: the files in its directory do not match the configured tree SHA-256.",
                    sha256=actual,
                    tree_sha256=tree_actual,
                    expected_tree_sha256=pins.tree_sha256,
                )
        companion_failure = _verify_companions(pins, folder, hash_file)
        if companion_failure is not None:
            return companion_failure
        folder_failure = _verify_folder_rule(pins, folder, run_path, held)
        if folder_failure is not None:
            return folder_failure
    except OSError as exc:
        return _failed(pins, f"{pins.label}: could not hash its files: {exc}")
    result: dict[str, Any] = {
        "status": "SUCCESS",
        "path": str(pins.path),
        "run_path": str(run_path),
        "sha256": actual,
        "expected_sha256": pins.sha256,
        "verified": True,
    }
    if tree_actual is not None:
        result["tree_sha256"] = tree_actual
    if pins.companions:
        result["companions_verified"] = sorted(pins.companions)
    if pins.folder_rule is not None:
        result["folder_rule_verified"] = True
    return result


class _Unpinned:
    """Marker for the runner tests, which run a Python interpreter, not a pinned tool."""

    def __repr__(self) -> str:
        return "UNPINNED_FOR_TESTS"


UNPINNED_FOR_TESTS = _Unpinned()


@contextlib.contextmanager
def hold_verified(pins: ToolPins | _Unpinned) -> Iterator[dict[str, Any] | None]:
    """Verify ``pins`` and keep every checked file and folder open until the block exits.

    On Windows the open handles deny writers and deleters, links and junctions
    are refused, and callers run ``run_path`` (the executable's real path), so
    the files that were hashed are the files the tool loads. A file added to
    the folder while the tool ran is reported when the block exits. Raises
    ToolIntegrityError when a pin does not match or the folder changed.
    Only the runner tests pass UNPINNED_FOR_TESTS; anything else must be pins.
    """
    if pins is UNPINNED_FOR_TESTS:
        yield None
        return
    if not isinstance(pins, ToolPins):
        raise TypeError("pins must be ToolPins")
    with HeldFiles() as held:
        # Tree-pinned and folder-ruled tools are listed with their subfolders.
        recursive = bool(pins.tree_sha256) or pins.folder_rule is not None
        # The listing is taken before the check: a file added after it either
        # changes the tree digest (tree-pinned tools) or shows up after the run.
        try:
            listed = pins.path.resolve().parent
            before = held.listing(listed, recursive)
        except OSError as exc:
            raise ToolIntegrityError(
                {"status": "FAILED", "verified": False, "path": str(pins.path),
                 "error": f"{pins.label}: could not list its folder: {exc}"}
            ) from exc
        integrity = verify_pins(pins, held)
        if integrity["status"] != "SUCCESS":
            raise ToolIntegrityError(integrity)
        folder = Path(integrity["run_path"]).parent
        if os.path.normcase(str(folder)) != os.path.normcase(str(listed)):
            # A link on the way was retargeted between the listing and the check.
            raise ToolIntegrityError(
                {**integrity, "status": "FAILED", "verified": False,
                 "error": f"{pins.label}: its folder changed while it was being checked ({listed} -> {folder})."}
            )
        yield integrity
        added = sorted(held.listing(folder, recursive) - before)
        if added:
            raise ToolIntegrityError(
                {
                    **integrity,
                    "status": "FAILED",
                    "verified": False,
                    "added_files": added[:20],
                    "error": (
                        f"{pins.label}: {len(added)} file(s) appeared in its folder while it ran "
                        "(a planted DLL would be loaded); its output is not used."
                    ),
                }
            )

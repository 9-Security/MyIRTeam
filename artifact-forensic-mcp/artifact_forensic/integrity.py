"""Analyzer executable integrity, version probing, and YARA backend selection."""

from __future__ import annotations

from collections.abc import Callable, Iterator
import contextlib
from dataclasses import dataclass, field
import hashlib
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from myirteam_common.pinned_files import HeldFiles, tree_listing_digest

from artifact_forensic.binary import sha256_file
from artifact_forensic.common import decode_output
from artifact_forensic.config import Config
from artifact_forensic.limits import CREATE_NO_WINDOW, HAYABUSA_VERSION_RE


def executable_integrity(
    path: Path,
    expected_sha256: str | None,
    label: str,
    *,
    require_pin: bool = False,
) -> dict[str, Any]:
    if not path.is_file():
        return {
            "status": "FAILED",
            "error": f"{label} executable not found: {path}",
            "path": str(path),
            "verified": False,
        }
    actual = sha256_file(path)
    if require_pin and not expected_sha256:
        return {
            "status": "FAILED",
            "error": f"{label} exists but no expected SHA-256 is configured.",
            "path": str(path),
            "sha256": actual,
            "expected_sha256": None,
            "verified": False,
        }
    if expected_sha256 and actual.lower() != expected_sha256.lower():
        return {
            "status": "FAILED",
            "error": f"{label} SHA-256 does not match the configured value.",
            "path": str(path),
            "sha256": actual,
            "expected_sha256": expected_sha256,
            "verified": False,
        }
    return {
        "status": "SUCCESS",
        "path": str(path),
        "sha256": actual,
        "expected_sha256": expected_sha256,
        "verified": bool(expected_sha256),
    }


HAYABUSA_COMPANIONS = ("encoded_rules.yml", "rules_config_files.txt")


def hayabusa_pins(cfg: Config) -> ToolPins:
    return ToolPins(
        "Hayabusa",
        cfg.exe_path,
        cfg.expected_sha256,
        companions=dict(cfg.hayabusa_companion_sha256),
        companions_required=HAYABUSA_COMPANIONS,
    )


def capa_pins(cfg: Config) -> ToolPins:
    return ToolPins("capa", cfg.capa_exe_path, cfg.capa_expected_sha256)


def yara_pins(cfg: Config, backend: str) -> ToolPins:
    if backend == "yara_x":
        return ToolPins("YARA-X", cfg.yarax_exe_path, cfg.yarax_expected_sha256)
    return ToolPins("YARA", cfg.yara_exe_path, cfg.yara_expected_sha256)


def eztool_pins(label: str, path: Path, sha256: str | None, tree_sha256: str | None) -> ToolPins:
    return ToolPins(label, path, sha256, tree_sha256=tree_sha256, tree_required=True)


def integrity_status(cfg: Config) -> dict[str, Any]:
    return verify_pins(hayabusa_pins(cfg))


def parse_hayabusa_version(output: str) -> str | None:
    match = HAYABUSA_VERSION_RE.search(output or "")
    return match.group(1) if match else None


def parse_numeric_version(output: str) -> str | None:
    match = re.search(r"(?<!\d)(\d+\.\d+(?:\.\d+){0,2})(?!\d)", output or "")
    return match.group(1) if match else None


def probe_version(path: Path, args: list[str]) -> dict[str, Any]:
    if not path.is_file():
        return {"version": None, "probe_error": "executable not found"}
    try:
        completed = subprocess.run(
            [str(path), *args],
            cwd=str(path.parent),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            timeout=30,
            check=False,
            creationflags=CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"version": None, "probe_error": str(exc)}
    output = "\n".join((decode_output(completed.stdout), decode_output(completed.stderr)))
    return {
        "version": parse_numeric_version(output),
        "probe_exit_code": completed.returncode,
    }


def digest_rule_set(rule_files: list[Path]) -> str:
    digest = hashlib.sha256()
    for path in rule_files:
        digest.update(str(path).encode("utf-8", errors="replace"))
        digest.update(b"\0")
        digest.update(sha256_file(path).encode("ascii"))
        digest.update(b"\0")
    return digest.hexdigest()


def analyzer_descriptor(
    pins: ToolPins,
    version_args: list[str],
    *,
    optional: bool = False,
) -> dict[str, Any]:
    descriptor: dict[str, Any] = {"optional": optional, "available": False, "version": None}
    try:
        # The version probe runs the tool, so its files stay held while it does.
        with hold_verified(pins) as held_integrity:
            run_path = Path(held_integrity["run_path"]) if held_integrity else pins.path
            descriptor.update(probe_version(run_path, version_args))
        integrity: dict[str, Any] = held_integrity or {}
    except ToolIntegrityError as exc:
        integrity = exc.integrity
    descriptor["integrity"] = integrity
    descriptor["available"] = integrity.get("status") == "SUCCESS"
    return descriptor


def select_yara_backend(cfg: Config, requested: str) -> tuple[str, Path, dict[str, Any]]:
    normalized = str(requested or "auto").strip().lower().replace("-", "_")
    if normalized not in {"auto", "yara", "yara_x", "yarax"}:
        raise ValueError("backend must be one of: auto, yara, yara_x.")

    yarax_integrity = verify_pins(yara_pins(cfg, "yara_x"))
    yara_integrity = verify_pins(yara_pins(cfg, "yara"))
    if normalized in {"yara_x", "yarax"}:
        if yarax_integrity["status"] != "SUCCESS":
            raise ValueError(yarax_integrity["error"])
        return "yara_x", cfg.yarax_exe_path, yarax_integrity
    if normalized == "yara":
        if yara_integrity["status"] != "SUCCESS":
            raise ValueError(yara_integrity["error"])
        return "yara", cfg.yara_exe_path, yara_integrity
    if yarax_integrity["status"] == "SUCCESS":
        return "yara_x", cfg.yarax_exe_path, yarax_integrity
    if yara_integrity["status"] == "SUCCESS":
        return "yara", cfg.yara_exe_path, yara_integrity
    raise ValueError(
        "No verified YARA backend is available. "
        f"YARA-X: {yarax_integrity.get('error')}; YARA: {yara_integrity.get('error')}"
    )


# --------------------------------------------------------------------------- #
# Pins that bind what actually runs: the executable and, for tools that load
# files next to it, those files too.
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class ToolPins:
    """What must match before a tool runs.

    ``tree_sha256`` pins every file in the executable's directory (the .NET EZ
    Tools load companion DLLs and runtime config from there); ``tree_required``
    refuses to run without it. ``companions`` pins named files next to the
    executable (Hayabusa's rule files); ``companions_required`` names the files
    that must be pinned.
    """

    label: str
    path: Path
    sha256: str | None
    tree_sha256: str | None = None
    tree_required: bool = False
    companions: dict[str, str] = field(default_factory=dict)
    companions_required: tuple[str, ...] = ()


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
    return result


def unheld_tree_digest(directory: Path) -> str:
    entries = [
        (str(path.relative_to(directory)).replace("\\", "/"), sha256_file(path))
        for path in directory.rglob("*")
        if path.is_file()
    ]
    return tree_listing_digest(entries)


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
        recursive = bool(pins.tree_sha256)
        # The listing is taken before the check: a file added after it either
        # changes the tree digest (tree-pinned tools) or shows up after the run.
        try:
            before = held.listing(pins.path.resolve().parent, recursive)
        except OSError as exc:
            raise ToolIntegrityError(
                {"status": "FAILED", "verified": False, "path": str(pins.path),
                 "error": f"{pins.label}: could not list its folder: {exc}"}
            ) from exc
        integrity = verify_pins(pins, held)
        if integrity["status"] != "SUCCESS":
            raise ToolIntegrityError(integrity)
        folder = Path(integrity["run_path"]).parent
        listed = pins.path.resolve().parent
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

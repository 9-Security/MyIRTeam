"""Analyzer executable integrity, version probing, and YARA backend selection."""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path
from typing import Any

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


def integrity_status(cfg: Config) -> dict[str, Any]:
    return executable_integrity(cfg.exe_path, cfg.expected_sha256, "Hayabusa", require_pin=True)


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
    path: Path,
    expected_sha256: str | None,
    label: str,
    version_args: list[str],
    *,
    optional: bool = False,
) -> dict[str, Any]:
    integrity = executable_integrity(path, expected_sha256, label, require_pin=True)
    descriptor: dict[str, Any] = {
        "optional": optional,
        "available": integrity["status"] == "SUCCESS",
        "integrity": integrity,
        "version": None,
    }
    if integrity["status"] == "SUCCESS":
        descriptor.update(probe_version(path, version_args))
    return descriptor


def select_yara_backend(cfg: Config, requested: str) -> tuple[str, Path, dict[str, Any]]:
    normalized = str(requested or "auto").strip().lower().replace("-", "_")
    if normalized not in {"auto", "yara", "yara_x", "yarax"}:
        raise ValueError("backend must be one of: auto, yara, yara_x.")

    yarax_integrity = executable_integrity(
        cfg.yarax_exe_path,
        cfg.yarax_expected_sha256,
        "YARA-X",
        require_pin=True,
    )
    yara_integrity = executable_integrity(
        cfg.yara_exe_path,
        cfg.yara_expected_sha256,
        "YARA",
        require_pin=True,
    )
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

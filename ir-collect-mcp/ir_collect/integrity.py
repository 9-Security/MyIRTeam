"""IR_Collect executable integrity and tool information."""

from __future__ import annotations

import re
from typing import Any

from ir_collect.common import pe_file_version, sha256_file, utc_now
from ir_collect.config import Config
from ir_collect.limits import MAX_ZIP_COMPRESSION_RATIO, MAX_ZIP_MEMBERS, SERVER_SCHEMA_VERSION, SUPPORTED_SCHEMAS


def ircollect_integrity_status(cfg: Config) -> dict[str, Any]:
    """Verify the analysis executable immediately before an engine operation."""
    if not cfg.exe_path.is_file():
        return {
            "status": "FAILED",
            "error": f"IR_Collect.exe not found at {cfg.exe_path}. Set IRCOLLECT_EXE.",
        }
    try:
        digest = sha256_file(cfg.exe_path)
    except OSError as exc:
        return {"status": "FAILED", "error": f"could not hash IR_Collect.exe: {exc}"}
    if cfg.expected_sha256 and digest.lower() != cfg.expected_sha256.lower():
        return {
            "status": "FAILED",
            "error": "IR_Collect.exe SHA-256 does not match IRCOLLECT_EXPECTED_SHA256.",
            "sha256": digest,
            "expected_sha256": cfg.expected_sha256,
            "verified": False,
        }
    return {
        "status": "SUCCESS",
        "sha256": digest,
        "expected_sha256": cfg.expected_sha256,
        "verified": True if cfg.expected_sha256 else None,
    }


_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


class IRCollectIntegrityError(RuntimeError):
    """IR_Collect.exe failed re-verification just before launch; the engine was not run."""

    def __init__(self, status: dict[str, Any]) -> None:
        super().__init__(status["error"])
        self.status = status


def reverify_ircollect_before_run(cfg: Config, verified_sha256: str) -> dict[str, Any]:
    """Re-hash IR_Collect.exe immediately before launch.

    ``verified_sha256`` is the digest that ``ircollect_integrity_status`` measured
    at the start of the operation. The executable must still hash to that value,
    and to the configured pin when one is set. This narrows the time-of-check to
    time-of-use window between the entry check and process creation; it cannot
    close it completely, because the file can still change between this hash and
    the operating system opening the image. Any doubt refuses the launch.
    """
    measured_at_check = (verified_sha256 or "").strip().lower()
    if not _SHA256_HEX.match(measured_at_check):
        return {
            "status": "FAILED",
            "code": "IRCOLLECT_NOT_VERIFIED",
            "error": "IR_Collect.exe was not verified before launch; refusing to run it.",
            "verified": False,
        }
    try:
        digest = sha256_file(cfg.exe_path).lower()
    except OSError as exc:
        return {
            "status": "FAILED",
            "code": "IRCOLLECT_CHANGED_AFTER_VERIFICATION",
            "error": f"could not re-hash IR_Collect.exe before launch: {exc}",
            "verified": False,
        }
    pin = (cfg.expected_sha256 or "").strip().lower()
    if digest != measured_at_check or (pin and digest != pin):
        return {
            "status": "FAILED",
            "code": "IRCOLLECT_CHANGED_AFTER_VERIFICATION",
            "error": (
                "IR_Collect.exe changed after its integrity check; refusing to run it. "
                "Something wrote to the executable during this operation."
            ),
            "sha256": digest,
            "sha256_at_check": measured_at_check,
            "expected_sha256": cfg.expected_sha256,
            "verified": False,
        }
    return {"status": "SUCCESS", "sha256": digest, "verified": True if pin else None}


# --------------------------------------------------------------------------- #
# Tool implementations (callable directly by tests)
# --------------------------------------------------------------------------- #
def ircollect_info_impl(cfg: Config) -> dict[str, Any]:
    exe = cfg.exe_path
    exists = exe.is_file()
    info: dict[str, Any] = {
        "schema_version": SERVER_SCHEMA_VERSION,
        "collected_at_utc": utc_now(),
        "exe": {"path": str(exe), "exists": exists},
        "supported_schemas": list(SUPPORTED_SCHEMAS),
        "evidence_roots": [str(r) for r in cfg.evidence_roots],
        "zip_safety_limits": {
            "max_zip_bytes": cfg.max_zip_bytes,
            "max_member_bytes": cfg.max_zip_member_bytes,
            "max_total_bytes": cfg.max_zip_total_bytes,
            "max_members": MAX_ZIP_MEMBERS,
            "max_compression_ratio": MAX_ZIP_COMPRESSION_RATIO,
        },
        "notes": [],
    }
    if not exists:
        info["error"] = f"IR_Collect.exe not found at {exe}. Set IRCOLLECT_EXE."
        return info
    stat = exe.stat()
    digest = sha256_file(exe)
    info["exe"].update({
        "size_bytes": stat.st_size,
        "sha256": digest,
        "file_version": pe_file_version(exe),
    })
    if cfg.expected_sha256:
        info["integrity"] = {
            "expected_sha256": cfg.expected_sha256,
            "match": digest == cfg.expected_sha256,
        }
    else:
        info["integrity"] = {"expected_sha256": None, "match": None}
        info["notes"].append("No IRCOLLECT_EXPECTED_SHA256 set; integrity is unverified (existence only).")
    if not cfg.evidence_roots:
        info["notes"].append("No IRCOLLECT_EVIDENCE_ROOTS set; analysis tools will refuse all paths until configured.")
    return info

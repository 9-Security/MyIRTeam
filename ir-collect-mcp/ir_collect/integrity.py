"""IR_Collect executable integrity and tool information."""

from __future__ import annotations

from collections.abc import Callable, Iterator
import contextlib
from pathlib import Path
from typing import Any, BinaryIO

from ir_collect.common import pe_file_version, sha256_file, utc_now
from myirteam_common.pinned_files import open_shared_read, sha256_stream
from ir_collect.config import Config
from ir_collect.limits import MAX_ZIP_COMPRESSION_RATIO, MAX_ZIP_MEMBERS, SERVER_SCHEMA_VERSION, SUPPORTED_SCHEMAS


PIN_MISSING_CODE = "IRCOLLECT_PIN_MISSING"
EXE_MISSING_CODE = "IRCOLLECT_EXE_MISSING"
HASH_FAILED_CODE = "IRCOLLECT_HASH_FAILED"
PIN_MISMATCH_CODE = "IRCOLLECT_PIN_MISMATCH"


def normalized_pin(cfg: Config) -> str | None:
    """The configured SHA-256 pin, lower-cased and stripped; None when absent or blank.

    Both the execution gate and the informational tool use this, so they always
    agree on whether a pin is set and whether it matches.
    """
    return (cfg.expected_sha256 or "").strip().lower() or None


class EngineIntegrityError(RuntimeError):
    """Raised by ``verified_engine`` when 9SEC_EvidW.exe must not run.

    ``integrity`` is the same structured FAILED result that
    ``ircollect_integrity_status`` returns, so callers can surface its ``code``.
    """

    def __init__(self, integrity: dict[str, Any]) -> None:
        super().__init__(str(integrity.get("error") or "9SEC_EvidW.exe integrity check failed."))
        self.integrity = integrity


def _sha256_stream(handle: BinaryIO) -> str:
    return sha256_stream(handle)


def _open_engine_for_verification(path: Path) -> BinaryIO:
    """Open the executable for hashing; on Windows, deny writers and deleters."""
    return open_shared_read(path)


def _verify(cfg: Config, hash_file: Callable[[Path], str]) -> dict[str, Any]:
    if not cfg.exe_path.is_file():
        return {
            "status": "FAILED",
            "code": EXE_MISSING_CODE,
            "error": f"9SEC_EvidW.exe not found at {cfg.exe_path}. Set IRCOLLECT_EXE.",
            "expected_sha256": normalized_pin(cfg),
            "verified": False,
        }
    expected = normalized_pin(cfg)
    if expected is None:
        # The observed digest is deliberately not returned here: the pin must come
        # from a verified source (the external tool manifest), not from the file.
        return {
            "status": "FAILED",
            "code": PIN_MISSING_CODE,
            "error": (
                f"No SHA-256 pin is configured for 9SEC_EvidW.exe at {cfg.exe_path}. "
                "Set IRCOLLECT_EXPECTED_SHA256 to the verified SHA-256 of this build "
                "(from External Tools/external_tools_manifest.json or the vendor release); "
                "an unpinned executable is never run."
            ),
            "expected_sha256": None,
            "verified": False,
        }
    try:
        digest = hash_file(cfg.exe_path)
    except OSError as exc:
        return {
            "status": "FAILED",
            "code": HASH_FAILED_CODE,
            "error": f"could not hash 9SEC_EvidW.exe: {exc}",
            "expected_sha256": expected,
            "verified": False,
        }
    if digest.lower() != expected:
        return {
            "status": "FAILED",
            "code": PIN_MISMATCH_CODE,
            "error": "9SEC_EvidW.exe SHA-256 does not match IRCOLLECT_EXPECTED_SHA256.",
            "sha256": digest,
            "expected_sha256": expected,
            "verified": False,
        }
    return {
        "status": "SUCCESS",
        "sha256": digest,
        "expected_sha256": expected,
        "verified": True,
    }


def ircollect_integrity_status(cfg: Config) -> dict[str, Any]:
    """Verify the analysis executable before an engine operation (fail fast).

    Fails closed: the executable runs only when its SHA-256 matches a configured
    pin. A missing pin refuses, because an unpinned replacement executable could be
    anything. ``load_config`` supplies the built-in pin for the default path, so a
    pin is missing only for a custom ``IRCOLLECT_EXE`` without
    ``IRCOLLECT_EXPECTED_SHA256``.

    Callers use this to refuse before any work. The binding check is
    ``verified_engine``, which ``run_ircollect`` enters around the subprocess.
    """
    return _verify(cfg, sha256_file)


@contextlib.contextmanager
def verified_engine(cfg: Config) -> Iterator[dict[str, Any]]:
    """Verify 9SEC_EvidW.exe and keep it pinned for the duration of the block.

    The executable is hashed through the handle that stays open until the block
    exits. On Windows that handle denies writers and deleters, so the file that
    was hashed is the file that runs. Elsewhere the hash is taken immediately
    before execution and a small race window remains.

    Raises ``EngineIntegrityError`` when the engine must not run.
    """
    held: list[BinaryIO] = []

    def hash_and_hold(path: Path) -> str:
        handle = _open_engine_for_verification(path)
        held.append(handle)
        return _sha256_stream(handle)

    try:
        integrity = _verify(cfg, hash_and_hold)
        if integrity["status"] != "SUCCESS":
            raise EngineIntegrityError(integrity)
        yield integrity
    finally:
        for handle in held:
            handle.close()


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
        info["error"] = f"9SEC_EvidW.exe not found at {exe}. Set IRCOLLECT_EXE."
        return info
    try:
        stat = exe.stat()
        digest = sha256_file(exe)
    except OSError as exc:
        # Informational tool: report the failure instead of raising.
        info["error"] = f"could not read 9SEC_EvidW.exe at {exe}: {exc}"
        info["integrity"] = {"expected_sha256": normalized_pin(cfg), "match": None}
        return info
    info["exe"].update({
        "size_bytes": stat.st_size,
        "sha256": digest,
        "file_version": pe_file_version(exe),
    })
    expected = normalized_pin(cfg)
    if expected is not None:
        info["integrity"] = {
            "expected_sha256": expected,
            "match": digest.lower() == expected,
        }
    else:
        info["integrity"] = {"expected_sha256": None, "match": None}
        info["notes"].append(
            f"No IRCOLLECT_EXPECTED_SHA256 set; engine operations refuse to run ({PIN_MISSING_CODE}) "
            "until the verified SHA-256 of this executable is configured."
        )
    if not cfg.evidence_roots:
        info["notes"].append("No IRCOLLECT_EVIDENCE_ROOTS set; analysis tools will refuse all paths until configured.")
    return info

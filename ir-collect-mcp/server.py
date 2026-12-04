"""ir-collect MCP server (M1).

A standalone, AI-agnostic MCP server that wraps IR_Collect's *offline* analysis
engine (`IR_Collect.exe -analyze/-correlate/-graph`) and exposes it as read-only
MCP tools any client can consume (Claude Code, Codex, Cursor, MyIRTeam/AGY, ...).

M1 scope: `get_ircollect_info` + `analyze_artifact_folder`. See DESIGN.md.

Design invariants (baked in here, not reliant on any external agent's rules):
  * Read-only vs a live host — only reads an already-collected artifact folder.
  * winexe caveat — IR_Collect.exe is a WinForms winexe whose stdout is unreliable
    when run headless, so every tool passes an explicit out.json and reads the FILE,
    never stdout.
  * Forensic soundness — `-analyze` writes derived CSVs into the folder, so by
    default we analyze a COPY (work_on_copy=True) and never mutate the evidence.
  * Path allowlist — inputs must resolve under IRCOLLECT_EVIDENCE_ROOTS.
  * Guided Hunt matches are passed through verbatim as LEADS, not verdicts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from pathlib import PurePosixPath
import re
import shutil
import subprocess
import sys
import uuid
import zipfile
from typing import Any

from mcp.server.fastmcp import Context, FastMCP


PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from myirteam_common.evidence import EVIDENCE_RESPONSE_FORMAT, format_tool_response
from myirteam_common.annotations import (
    GATED_HOST_CHANGING_ANNOTATIONS,
    OFFLINE_READ_ONLY_ANNOTATIONS,
)
from myirteam_common.ledger import EvidenceLedger, audited

LEDGER = EvidenceLedger("ir-collect")


SERVER_INSTRUCTIONS = (
    "MyIRTeam ir-collect analyzes only already-collected allowlisted artifacts unless "
    "the separately gated collection tool is explicitly authorized. Use it after "
    "myirteam-core resolves a workflow. Evidence Envelope v1 is the default; facts "
    "and Guided Hunt matches are not verdicts. Never bypass MCP with a CLI or script."
)
mcp = FastMCP("ir-collect", instructions=SERVER_INSTRUCTIONS)

DEFAULT_IRCOLLECT_EXE = PROJECT_ROOT / "External Tools" / "IR_Collect" / "IR_Collect.exe"
BUNDLED_IRCOLLECT_SHA256 = "d8e846c82d39592a4cb53a78d021a9b194754025a35268d74fd0370b198fac0a"
SERVER_SCHEMA_VERSION = "1.0"
SUPPORTED_SCHEMAS = ("summary_v3", "correlation_v1", "graph_v1")
DEFAULT_ANALYZE_TIMEOUT = 300
DEFAULT_COLLECT_TIMEOUT = 1800
EVIDENCE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_EVIDENCE_PER_RULE = 8
MAX_NOTES = 50
MAX_SHARED_ENTITIES = 100
MAX_TEMPORAL = 100
MAX_NODES = 300
MAX_EDGES = 600
MAX_GRAPH_DEPTH = 4
DEFAULT_MAX_ZIP_BYTES = 8 * 1024 * 1024 * 1024
DEFAULT_MAX_ZIP_MEMBER_BYTES = 4 * 1024 * 1024 * 1024
DEFAULT_MAX_ZIP_TOTAL_BYTES = 16 * 1024 * 1024 * 1024
MAX_ZIP_MEMBERS = 20000
MAX_ZIP_COMPRESSION_RATIO = 1000.0
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def ir_response(
    response_format: str,
    tool_name: str,
    data: Any,
    target_type: str,
    target_identifier: str,
) -> Any:
    return format_tool_response(
        response_format,
        tool=f"ir-collect/{tool_name}",
        target_type=target_type,
        target_identifier=target_identifier,
        data=data,
    )


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
@dataclass
class Config:
    exe_path: Path
    evidence_roots: tuple[Path, ...] = ()
    work_dir: Path = field(default_factory=lambda: Path(os.environ.get("TEMP", "/tmp")) / "ir-collect-mcp")
    expected_sha256: str | None = None
    analyze_timeout: int = DEFAULT_ANALYZE_TIMEOUT
    allow_collection: bool = False
    collect_dir: Path | None = None
    collect_timeout: int = DEFAULT_COLLECT_TIMEOUT
    max_zip_bytes: int = DEFAULT_MAX_ZIP_BYTES
    max_zip_member_bytes: int = DEFAULT_MAX_ZIP_MEMBER_BYTES
    max_zip_total_bytes: int = DEFAULT_MAX_ZIP_TOTAL_BYTES
    require_elicitation: bool = True


def _resolve(p: str | Path, base_dir: Path = PROJECT_ROOT) -> Path:
    """Resolve relative configuration from the project root, never client CWD."""
    path = Path(os.path.expandvars(os.path.expanduser(str(p))))
    if not path.is_absolute():
        path = base_dir / path
    return path.resolve()


def _truthy(value: str) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def load_config() -> Config:
    """Build the server config from environment variables. Never raises: a missing
    exe or empty allowlist just yields a config whose tools report a clear error."""
    exe_raw = os.environ.get("IRCOLLECT_EXE", str(DEFAULT_IRCOLLECT_EXE))
    roots_raw = os.environ.get("IRCOLLECT_EVIDENCE_ROOTS", "")
    roots: list[Path] = []
    for part in roots_raw.split(os.pathsep):
        part = part.strip()
        if part:
            try:
                roots.append(_resolve(part))
            except OSError:
                continue
    work = os.environ.get("IRCOLLECT_WORK_DIR", "")
    work_dir = _resolve(work) if work.strip() else Path(os.environ.get("TEMP", "/tmp")) / "ir-collect-mcp"
    timeout_raw = os.environ.get("IRCOLLECT_ANALYZE_TIMEOUT", "")
    try:
        timeout = int(timeout_raw) if timeout_raw.strip() else DEFAULT_ANALYZE_TIMEOUT
    except ValueError:
        timeout = DEFAULT_ANALYZE_TIMEOUT
    collect_dir_raw = os.environ.get("IRCOLLECT_COLLECT_DIR", "")
    collect_dir = _resolve(collect_dir_raw) if collect_dir_raw.strip() else (work_dir / "collections")
    collect_timeout_raw = os.environ.get("IRCOLLECT_COLLECT_TIMEOUT", "")
    try:
        collect_timeout = int(collect_timeout_raw) if collect_timeout_raw.strip() else DEFAULT_COLLECT_TIMEOUT
    except ValueError:
        collect_timeout = DEFAULT_COLLECT_TIMEOUT
    max_zip_raw = os.environ.get("IRCOLLECT_MAX_ZIP_BYTES", "").strip()
    max_zip_member_raw = os.environ.get("IRCOLLECT_MAX_ZIP_MEMBER_BYTES", "").strip()
    max_zip_total_raw = os.environ.get("IRCOLLECT_MAX_ZIP_TOTAL_BYTES", "").strip()
    try:
        max_zip_bytes = int(max_zip_raw) if max_zip_raw else DEFAULT_MAX_ZIP_BYTES
    except ValueError:
        max_zip_bytes = DEFAULT_MAX_ZIP_BYTES
    try:
        max_zip_member_bytes = (
            int(max_zip_member_raw) if max_zip_member_raw else DEFAULT_MAX_ZIP_MEMBER_BYTES
        )
    except ValueError:
        max_zip_member_bytes = DEFAULT_MAX_ZIP_MEMBER_BYTES
    try:
        max_zip_total_bytes = (
            int(max_zip_total_raw) if max_zip_total_raw else DEFAULT_MAX_ZIP_TOTAL_BYTES
        )
    except ValueError:
        max_zip_total_bytes = DEFAULT_MAX_ZIP_TOTAL_BYTES
    maximum_zip_limit = 64 * 1024 * 1024 * 1024
    max_zip_bytes = max(1024, min(max_zip_bytes, maximum_zip_limit))
    max_zip_member_bytes = max(1024, min(max_zip_member_bytes, maximum_zip_limit))
    max_zip_total_bytes = max(1024, min(max_zip_total_bytes, maximum_zip_limit))
    exe_path = _resolve(exe_raw)
    expected_sha256 = os.environ.get("IRCOLLECT_EXPECTED_SHA256", "").strip().lower() or None
    if expected_sha256 is None and exe_path == DEFAULT_IRCOLLECT_EXE.resolve():
        expected_sha256 = BUNDLED_IRCOLLECT_SHA256
    return Config(
        exe_path=exe_path,
        evidence_roots=tuple(roots),
        work_dir=work_dir,
        expected_sha256=expected_sha256,
        analyze_timeout=timeout,
        allow_collection=_truthy(os.environ.get("IRCOLLECT_ALLOW_COLLECTION", "")),
        # Safe default: operator confirmation via MCP elicitation is required.
        # Only an explicit falsy value disables it (headless lab automation).
        require_elicitation=os.environ.get("IRCOLLECT_REQUIRE_ELICITATION", "1").strip().lower()
        not in ("0", "false", "no", "off"),
        collect_dir=collect_dir,
        collect_timeout=collect_timeout,
        max_zip_bytes=max_zip_bytes,
        max_zip_member_bytes=max_zip_member_bytes,
        max_zip_total_bytes=max_zip_total_bytes,
    )


# Module-level config; tests inject their own by reassigning server.CONFIG.
CONFIG = load_config()


# --------------------------------------------------------------------------- #
# Helpers (pure, unit-testable without the exe)
# --------------------------------------------------------------------------- #
def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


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


def decode_output(output: bytes) -> str:
    """Best-effort decode of tool stdout/stderr (used only for error text)."""
    if not output:
        return ""
    if output.startswith((b"\xff\xfe", b"\xfe\xff")):
        return output.decode("utf-16", errors="replace").lstrip(chr(0xFEFF))
    for encoding in ("utf-8-sig", "utf-8", "cp950", "cp1252"):
        try:
            return output.decode(encoding)
        except UnicodeError:
            continue
    return output.decode("utf-8", errors="replace")


def is_under_roots(path: Path, roots: tuple[Path, ...]) -> bool:
    """True if the resolved path is at or under one of the allowlisted roots."""
    try:
        rp = path.resolve()
    except OSError:
        return False
    for root in roots:
        if rp == root or rp.is_relative_to(root):
            return True
    return False


def validate_evidence_dir(path_str: str, cfg: Config) -> Path:
    """Resolve and authorize a folder argument. Raises ValueError on any problem."""
    if not path_str or not path_str.strip():
        raise ValueError("folder path is empty.")
    p = _resolve(path_str)
    if not cfg.evidence_roots:
        raise ValueError("no evidence roots configured (set IRCOLLECT_EVIDENCE_ROOTS).")
    if not is_under_roots(p, cfg.evidence_roots):
        raise ValueError(f"path is outside the configured evidence roots: {p}")
    if not p.is_dir():
        raise ValueError(f"folder does not exist or is not a directory: {p}")
    return p


def validate_evidence_file(path_str: str, cfg: Config) -> Path:
    """Resolve and authorize a JSON report path. Raises ValueError on any problem."""
    if not path_str or not path_str.strip():
        raise ValueError("report path is empty.")
    p = _resolve(path_str)
    if not cfg.evidence_roots:
        raise ValueError("no evidence roots configured (set IRCOLLECT_EVIDENCE_ROOTS).")
    if not is_under_roots(p, cfg.evidence_roots):
        raise ValueError(f"path is outside the configured evidence roots: {p}")
    if not p.is_file():
        raise ValueError(f"report file does not exist: {p}")
    return p


def pe_file_version(path: Path) -> str | None:
    """Read a Windows PE FileVersion (e.g. '0.24.2.0') via ctypes; None off Windows
    or on any failure. Used so get_ircollect_info can report a version despite the
    winexe stdout being unreadable headless."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        ver = ctypes.windll.version
        size = ver.GetFileVersionInfoSizeW(str(path), None)
        if not size:
            return None
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(str(path), 0, size, buf):
            return None
        lp = ctypes.c_void_p()
        ln = wintypes.UINT()
        if not ver.VerQueryValueW(buf, "\\", ctypes.byref(lp), ctypes.byref(ln)):
            return None
        fixed = ctypes.cast(lp, ctypes.POINTER(ctypes.c_uint32 * 13)).contents
        ms, ls = fixed[2], fixed[3]
        return f"{(ms >> 16) & 0xFFFF}.{ms & 0xFFFF}.{(ls >> 16) & 0xFFFF}.{ls & 0xFFFF}"
    except Exception:
        return None


def run_ircollect(cfg: Config, args: list[str], cwd: Path | None = None,
                  timeout: int | None = None) -> tuple[int, str, str]:
    """Run IR_Collect.exe with args. Returns (exit_code, stdout_text, stderr_text).
    stdout is unreliable for winexe — callers read the output FILE, not this."""
    cmd = [str(cfg.exe_path), *args]
    eff_timeout = timeout if timeout is not None else cfg.analyze_timeout
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            timeout=eff_timeout,
            check=False,
            creationflags=CREATE_NO_WINDOW,
            cwd=(str(cwd) if cwd else None),
        )
    except subprocess.TimeoutExpired:
        return (-1, "", f"IR_Collect timed out after {eff_timeout}s.")
    except OSError as exc:
        return (-1, "", f"failed to launch IR_Collect ({cfg.exe_path}): {exc}")
    return (result.returncode, decode_output(result.stdout), decode_output(result.stderr))


def safe_evidence_id(evidence_id: str) -> str:
    """Validate/normalize an evidence id used as the ZIP basename. Empty -> generated.
    Rejects path separators, traversal, and unsafe characters."""
    eid = (evidence_id or "").strip()
    if not eid:
        return "triage_" + uuid.uuid4().hex[:8]
    if not EVIDENCE_ID_RE.match(eid):
        raise ValueError("evidence_id must be 1-64 chars of letters/digits/dot/dash/underscore, "
                         "with no path separators.")
    return eid


def is_admin() -> bool | None:
    """True/False if the process is elevated (Windows); None off Windows or on error."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return None


def read_json_file(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _normalize_zip_member(name: str, *, directory: bool = False) -> str:
    """Normalize a ZIP path for a private Windows work directory."""
    candidate = str(name or "").replace("\\", "/")
    if directory:
        candidate = candidate.rstrip("/")
    if not candidate or "\x00" in candidate:
        raise ValueError("ZIP member path is empty or contains a NUL byte.")
    if candidate.startswith("/") or re.match(r"^[A-Za-z]:", candidate):
        raise ValueError(f"unsafe ZIP member path (absolute): {name}")
    parts = candidate.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"unsafe ZIP member path (traversal): {name}")
    reserved = {"CON", "PRN", "AUX", "NUL"} | {
        f"{prefix}{number}"
        for prefix in ("COM", "LPT")
        for number in range(1, 10)
    }
    for part in parts:
        if any(character in part for character in '<>:"|?*') or part.endswith((" ", ".")):
            raise ValueError(f"unsafe ZIP member path (Windows name): {name}")
        if part.split(".", 1)[0].upper() in reserved:
            raise ValueError(f"unsafe ZIP member path (reserved name): {name}")
    return PurePosixPath(candidate).as_posix()


def _zip_info_is_symlink(info: zipfile.ZipInfo) -> bool:
    return ((info.external_attr >> 16) & 0o170000) == 0o120000


def _path_is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction and is_junction())


def _safe_copy_evidence_tree(source: Path, destination: Path) -> dict[str, int]:
    """Copy a directory without following symlinks or Windows junctions."""
    source = source.resolve()
    destination = destination.resolve()
    if _path_is_link_or_junction(source):
        raise ValueError(f"evidence folder cannot be a symbolic link or junction: {source}")
    if destination == source or destination.is_relative_to(source):
        raise ValueError("private work destination must not be inside the evidence source tree.")
    destination.mkdir(parents=True, exist_ok=False)
    copied_files = 0
    copied_bytes = 0
    for current, directory_names, file_names in os.walk(source, followlinks=False):
        current_path = Path(current)
        relative = current_path.relative_to(source)
        destination_current = destination / relative
        destination_current.mkdir(parents=True, exist_ok=True)
        for directory_name in directory_names:
            directory_path = current_path / directory_name
            if _path_is_link_or_junction(directory_path):
                raise ValueError(
                    f"evidence tree contains a symbolic link or junction: {directory_path}"
                )
            if not directory_path.resolve().is_relative_to(source):
                raise ValueError(f"evidence directory resolves outside its source root: {directory_path}")
        for file_name in file_names:
            source_file = current_path / file_name
            if _path_is_link_or_junction(source_file):
                raise ValueError(f"evidence tree contains a symbolic link: {source_file}")
            if not source_file.resolve().is_relative_to(source) or not source_file.is_file():
                raise ValueError(f"evidence file is unsafe or not regular: {source_file}")
            size = source_file.stat().st_size
            shutil.copy2(source_file, destination_current / file_name)
            copied_files += 1
            copied_bytes += size
    return {"copied_file_count": copied_files, "copied_bytes": copied_bytes}


def _safe_extract_zip(
    zip_path: Path,
    dest: Path,
    *,
    max_zip_bytes: int = DEFAULT_MAX_ZIP_BYTES,
    max_member_bytes: int = DEFAULT_MAX_ZIP_MEMBER_BYTES,
    max_total_bytes: int = DEFAULT_MAX_ZIP_TOTAL_BYTES,
    max_members: int = MAX_ZIP_MEMBERS,
) -> dict[str, Any]:
    """Preflight and stream a bounded ZIP into an internal directory."""
    archive_size = zip_path.stat().st_size
    if archive_size > max_zip_bytes:
        raise ValueError(
            f"ZIP is {archive_size} bytes, above IRCOLLECT_MAX_ZIP_BYTES={max_zip_bytes}."
        )
    dest = dest.resolve()
    with zipfile.ZipFile(zip_path) as archive:
        infos = archive.infolist()
        if len(infos) > max_members:
            raise ValueError(f"ZIP contains {len(infos)} members; maximum is {max_members}.")
        prepared: list[tuple[zipfile.ZipInfo, str]] = []
        seen: set[str] = set()
        declared_total = 0
        for info in infos:
            normalized = _normalize_zip_member(info.filename, directory=info.is_dir())
            folded = normalized.casefold()
            if folded in seen:
                raise ValueError(f"duplicate or case-colliding ZIP member: {normalized}")
            seen.add(folded)
            if _zip_info_is_symlink(info):
                raise ValueError(f"symbolic-link ZIP members are not accepted: {normalized}")
            unix_type = (info.external_attr >> 16) & 0o170000
            if unix_type not in {0, 0o040000, 0o100000}:
                raise ValueError(f"non-regular ZIP member is not accepted: {normalized}")
            if info.flag_bits & 0x1:
                raise ValueError(f"encrypted ZIP members are not accepted: {normalized}")
            if info.file_size > max_member_bytes:
                raise ValueError(
                    f"ZIP member is {info.file_size} bytes, above "
                    f"IRCOLLECT_MAX_ZIP_MEMBER_BYTES={max_member_bytes}: {normalized}"
                )
            if info.file_size and info.compress_size <= 0:
                raise ValueError(f"ZIP member has an invalid compressed size: {normalized}")
            ratio = info.file_size / max(info.compress_size, 1)
            if ratio > MAX_ZIP_COMPRESSION_RATIO:
                raise ValueError(
                    f"ZIP member compression ratio {ratio:.1f} exceeds "
                    f"the safety limit {MAX_ZIP_COMPRESSION_RATIO:.1f}: {normalized}"
                )
            declared_total += info.file_size
            if declared_total > max_total_bytes:
                raise ValueError(
                    f"ZIP declared extraction size exceeds IRCOLLECT_MAX_ZIP_TOTAL_BYTES="
                    f"{max_total_bytes}."
                )
            prepared.append((info, normalized))

        dest.mkdir(parents=True, exist_ok=True)
        actual_total = 0
        extracted_files = 0
        for info, normalized in prepared:
            target = dest.joinpath(*PurePosixPath(normalized).parts)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with archive.open(info, "r") as input_handle, open(target, "xb") as output_handle:
                while True:
                    chunk = input_handle.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    actual_total += len(chunk)
                    if written > info.file_size or written > max_member_bytes:
                        raise ValueError(
                            f"ZIP member expanded beyond its declared or configured size: {normalized}"
                        )
                    if actual_total > max_total_bytes:
                        raise ValueError(
                            "ZIP extraction exceeded IRCOLLECT_MAX_ZIP_TOTAL_BYTES during streaming."
                        )
                    output_handle.write(chunk)
            if written != info.file_size:
                raise ValueError(
                    f"ZIP member size mismatch: expected {info.file_size}, extracted {written}: "
                    f"{normalized}"
                )
            extracted_files += 1
    return {
        "archive_size_bytes": archive_size,
        "member_count": len(infos),
        "extracted_file_count": extracted_files,
        "declared_uncompressed_bytes": declared_total,
        "extracted_bytes": actual_total,
        "safety_limits": {
            "max_zip_bytes": max_zip_bytes,
            "max_member_bytes": max_member_bytes,
            "max_total_bytes": max_total_bytes,
            "max_members": max_members,
            "max_compression_ratio": MAX_ZIP_COMPRESSION_RATIO,
        },
    }


def _nonzero(counts: Any) -> dict[str, Any]:
    if not isinstance(counts, dict):
        return {}
    return {k: v for k, v in counts.items() if v}


def shape_summary(data: dict[str, Any], provenance: dict[str, Any]) -> dict[str, Any]:
    """Trim a raw summary_v3 payload to a capped, caller-friendly structure."""
    gh = data.get("guided_hunt") or {}
    rule_matches = []
    for m in (gh.get("rule_matches") or []):
        if not isinstance(m, dict):
            continue
        rule_matches.append({
            "id": m.get("id"),
            "title": m.get("title"),
            "severity": m.get("severity"),
            "attack_tactic": m.get("attack_tactic"),
            "attack_technique_id": m.get("attack_technique_id"),
            "attack_technique_name": m.get("attack_technique_name"),
            "summary": m.get("summary"),
            "evidence": (m.get("evidence") or [])[:MAX_EVIDENCE_PER_RULE],
            "fact_id_count": len(m.get("fact_ids") or []),
            "suggested_hypothesis_id": m.get("suggested_hypothesis_id"),
            "assessment_status": "UNCONFIRMED",
            "requires_correlation": True,
        })
    hypotheses = []
    for h in (gh.get("hypothesis_templates") or []):
        if isinstance(h, dict):
            hypotheses.append({k: h.get(k) for k in ("id", "title", "question", "why")})

    evidence = data.get("evidence") or []
    fact_source_counts = _nonzero(data.get("fact_source_counts"))
    entity_type_counts = _nonzero(data.get("entity_type_counts"))
    fact_count = data.get("fact_count")
    if fact_source_counts:
        fact_source_status = "AVAILABLE"
    elif isinstance(fact_count, int) and fact_count == 0:
        fact_source_status = "EMPTY_ANALYSIS"
    else:
        fact_source_status = "UNAVAILABLE"
    if entity_type_counts:
        entity_type_status = "AVAILABLE"
    elif isinstance(fact_count, int) and fact_count == 0:
        entity_type_status = "EMPTY_ANALYSIS"
    else:
        entity_type_status = "UNAVAILABLE"
    return {
        "schema_version": SERVER_SCHEMA_VERSION,
        "collected_at_utc": utc_now(),
        "provenance": {
            "tool_name": data.get("tool_name"),
            "tool_version": data.get("tool_version"),
            "export_schema": data.get("export_schema"),
            "generated_at": data.get("generated_at"),
            "evidence_digest": data.get("evidence_digest"),
            **provenance,
        },
        "host": data.get("host"),
        "analysis_mode": data.get("analysis_mode"),
        "fact_count": fact_count,
        "fact_source_counts": fact_source_counts,
        "entity_type_counts": entity_type_counts,
        "coverage_reporting": {
            "fact_source_counts": fact_source_status,
            "entity_type_counts": entity_type_status,
            "artifact_coverage": "NOT_PROVIDED_BY_SUMMARY_SCHEMA",
            "note": (
                "UNAVAILABLE means the summary omitted usable counts; it does not mean the "
                "artifact type was absent. Use artifact-forensic inventory for raw ZIP coverage."
            ),
        },
        "guided_hunt": {"rule_matches": rule_matches, "hypothesis_templates": hypotheses},
        "parser_notes": (data.get("parser_notes") or [])[:MAX_NOTES],
        "load_warnings": (data.get("load_warnings") or [])[:MAX_NOTES],
        "evidence_manifest_count": len(evidence) if isinstance(evidence, list) else 0,
        "disclaimer": "Guided Hunt rule matches are explainable leads derived from facts, not verdicts.",
    }


def _base_provenance(data: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    return {
        "tool_name": data.get("tool_name"),
        "tool_version": data.get("tool_version"),
        "export_schema": data.get("export_schema"),
        "generated_at": data.get("generated_at"),
        **extra,
    }


def shape_correlation(data: dict[str, Any], provenance: dict[str, Any]) -> dict[str, Any]:
    """Trim a raw correlation_v1 payload (cross-host shared entities + temporal)."""
    shared = data.get("shared_entities") if isinstance(data.get("shared_entities"), list) else []
    temporal = data.get("temporal_correlations") if isinstance(data.get("temporal_correlations"), list) else []
    hosts = [h for h in (data.get("hosts") or []) if isinstance(h, dict)]
    return {
        "schema_version": SERVER_SCHEMA_VERSION,
        "collected_at_utc": utc_now(),
        "provenance": _base_provenance(data, {**provenance, "evidence_digest": data.get("evidence_digest")}),
        "host_count": data.get("host_count"),
        "ready_hosts": data.get("ready_hosts"),
        "skipped_hosts": data.get("skipped_hosts"),
        "bucket_minutes": data.get("bucket_minutes"),
        "entity_types": data.get("entity_types"),
        "hosts": [{k: h.get(k) for k in ("host", "case_id", "fact_count", "evidence_digest")} for h in hosts][:MAX_NOTES],
        "shared_entity_count": len(shared),
        "shared_entities": shared[:MAX_SHARED_ENTITIES],
        "temporal_correlation_count": len(temporal),
        "temporal_correlations": temporal[:MAX_TEMPORAL],
        "truncated": len(shared) > MAX_SHARED_ENTITIES or len(temporal) > MAX_TEMPORAL,
        "disclaimer": "Shared entities are factual cross-host pivots, not verdicts.",
    }


def shape_graph(data: dict[str, Any], provenance: dict[str, Any]) -> dict[str, Any]:
    """Trim a raw graph_v1 payload (multi-hop investigation graph)."""
    nodes = data.get("nodes") if isinstance(data.get("nodes"), list) else []
    edges = data.get("edges") if isinstance(data.get("edges"), list) else []
    return {
        "schema_version": SERVER_SCHEMA_VERSION,
        "collected_at_utc": utc_now(),
        "provenance": _base_provenance(data, provenance),
        "seed_type": data.get("seed_type"),
        "seed_value": data.get("seed_value"),
        "max_depth": data.get("max_depth"),
        "per_hop_fanout": data.get("per_hop_fanout"),
        "host_count": data.get("host_count"),
        "node_count": data.get("node_count"),
        "edge_count": data.get("edge_count"),
        "nodes": nodes[:MAX_NODES],
        "edges": edges[:MAX_EDGES],
        "truncated": len(nodes) > MAX_NODES or len(edges) > MAX_EDGES,
        "disclaimer": "Graph nodes/edges are factual entity relationships, not verdicts.",
    }


SHAPERS = {"summary_v3": shape_summary, "correlation_v1": shape_correlation, "graph_v1": shape_graph}


def _new_work_dir(cfg: Config) -> Path:
    d = cfg.work_dir / ("run_" + uuid.uuid4().hex)
    d.mkdir(parents=True, exist_ok=True)
    return d


def _prepare_folders(cfg: Config, folder_paths: list[str], work: Path, work_on_copy: bool) -> list[Path]:
    """Validate each folder against the allowlist and (optionally) copy to work dir."""
    if not folder_paths:
        raise ValueError("no folders provided.")
    targets: list[Path] = []
    for i, fp in enumerate(folder_paths):
        src = validate_evidence_dir(fp, cfg)  # raises ValueError
        if work_on_copy:
            dst = work / f"input_{i}_{src.name}"
            _safe_copy_evidence_tree(src, dst)
            targets.append(dst)
        else:
            targets.append(src)
    return targets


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


def analyze_artifact_folder_impl(cfg: Config, folder_path: str, work_on_copy: bool = True) -> dict[str, Any]:
    integrity = ircollect_integrity_status(cfg)
    if integrity["status"] == "FAILED":
        return {"error": integrity["error"], "integrity": integrity}
    try:
        src = validate_evidence_dir(folder_path, cfg)
    except ValueError as exc:
        return {"error": str(exc)}

    work = _new_work_dir(cfg)
    try:
        target = src
        copy_summary = None
        if work_on_copy:
            target = work / ("input_" + src.name)
            try:
                copy_summary = _safe_copy_evidence_tree(src, target)
            except (OSError, ValueError) as exc:
                return {"error": f"could not safely copy evidence folder: {exc}"}
        out_path = work / "summary.json"
        rc, out_txt, err_txt = run_ircollect(cfg, ["-analyze", str(target), str(out_path)])
        if not out_path.is_file():
            return {
                "error": "IR_Collect produced no summary JSON (analysis failed).",
                "exit_code": rc,
                "stdout": out_txt[:2000],
                "stderr": err_txt[:2000],
            }
        try:
            data = read_json_file(out_path)
        except (ValueError, OSError) as exc:
            return {"error": f"could not read/parse summary JSON: {exc}", "exit_code": rc}
        provenance = {
            "analyzed_copy": bool(work_on_copy),
            "source_folder": str(src),
            "exit_code": rc,
            "analyzer_sha256": integrity["sha256"],
        }
        result = shape_summary(data, provenance)
        if copy_summary is not None:
            result["copy_summary"] = copy_summary
        if not work_on_copy:
            result.setdefault("provenance", {})["warning"] = (
                "work_on_copy=False: IR_Collect may have written derived CSVs into the source folder."
            )
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)


def analyze_triage_zip_impl(cfg: Config, zip_path: str) -> dict[str, Any]:
    integrity = ircollect_integrity_status(cfg)
    if integrity["status"] == "FAILED":
        return {"error": integrity["error"], "integrity": integrity}
    try:
        p = validate_evidence_file(zip_path, cfg)
    except ValueError as exc:
        return {"error": str(exc)}
    if p.suffix.lower() != ".zip":
        return {"error": f"not a .zip file: {p}"}
    try:
        source_zip_size = p.stat().st_size
        source_zip_digest_before = sha256_file(p)
    except OSError as exc:
        return {"error": f"could not hash source ZIP before analysis: {exc}"}

    work = _new_work_dir(cfg)
    try:
        extract_dir = work / "extracted"
        try:
            extraction = _safe_extract_zip(
                p,
                extract_dir,
                max_zip_bytes=cfg.max_zip_bytes,
                max_member_bytes=cfg.max_zip_member_bytes,
                max_total_bytes=cfg.max_zip_total_bytes,
            )
        except (zipfile.BadZipFile, ValueError, OSError) as exc:
            return {"error": f"could not extract ZIP: {exc}"}
        out_path = work / "summary.json"
        rc, out_txt, err_txt = run_ircollect(cfg, ["-analyze", str(extract_dir), str(out_path)])
        if not out_path.is_file():
            return {"error": "IR_Collect produced no summary JSON (analysis failed).",
                    "exit_code": rc, "stdout": out_txt[:2000], "stderr": err_txt[:2000]}
        try:
            data = read_json_file(out_path)
        except (ValueError, OSError) as exc:
            return {"error": f"could not read/parse summary JSON: {exc}", "exit_code": rc}
        try:
            source_zip_digest_after = sha256_file(p)
        except OSError as exc:
            return {"error": f"could not hash source ZIP after analysis: {exc}", "exit_code": rc}
        result = shape_summary(
            data,
            {
                "analyzed_copy": True,
                "source_zip": str(p),
                "source_zip_size_bytes": source_zip_size,
                "source_zip_sha256_before": source_zip_digest_before,
                "source_zip_sha256_after": source_zip_digest_after,
                "exit_code": rc,
                "analyzer_sha256": integrity["sha256"],
            },
        )
        result["archive_extraction"] = extraction
        if source_zip_digest_after != source_zip_digest_before:
            result.setdefault("load_warnings", []).append(
                "The source ZIP changed during offline analysis."
            )
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)


def ingest_analysis_report_impl(cfg: Config, report_path: str) -> dict[str, Any]:
    try:
        p = validate_evidence_file(report_path, cfg)
    except ValueError as exc:
        return {"error": str(exc)}
    try:
        data = read_json_file(p)
    except (ValueError, OSError) as exc:
        return {"error": f"could not read/parse JSON report: {exc}"}
    if not isinstance(data, dict):
        return {"error": "report is not a JSON object."}
    schema = data.get("export_schema")
    shaper = SHAPERS.get(schema)
    if shaper is None:
        return {"error": f"unrecognized or missing export_schema: {schema!r}. Supported: {list(SUPPORTED_SCHEMAS)}"}
    return shaper(data, {"ingested": True, "source_report": str(p)})


def _run_multi_folder(cfg: Config, folder_paths: list[str], work_on_copy: bool,
                      build_args, out_name: str, shaper) -> dict[str, Any]:
    """Shared driver for correlate/graph: validate+copy folders, run, read out, shape."""
    integrity = ircollect_integrity_status(cfg)
    if integrity["status"] == "FAILED":
        return {"error": integrity["error"], "integrity": integrity}
    work = _new_work_dir(cfg)
    try:
        try:
            targets = _prepare_folders(cfg, folder_paths, work, work_on_copy)
        except ValueError as exc:
            return {"error": str(exc)}
        out_path = work / out_name
        args = build_args(out_path, targets)
        if isinstance(args, dict):  # build_args may reject with an error dict
            return args
        rc, out_txt, err_txt = run_ircollect(cfg, args)
        if not out_path.is_file():
            return {"error": "IR_Collect produced no output JSON.", "exit_code": rc,
                    "stdout": out_txt[:2000], "stderr": err_txt[:2000]}
        try:
            data = read_json_file(out_path)
        except (ValueError, OSError) as exc:
            return {"error": f"could not read/parse output JSON: {exc}", "exit_code": rc}
        prov = {"analyzed_copy": bool(work_on_copy),
                "source_folders": [str(_resolve(f)) for f in folder_paths],
                "exit_code": rc,
                "analyzer_sha256": integrity["sha256"]}
        return shaper(data, prov)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def correlate_hosts_impl(cfg: Config, folder_paths: list[str], work_on_copy: bool = True) -> dict[str, Any]:
    if not folder_paths or len(folder_paths) < 2:
        return {"error": "correlate_hosts needs at least two artifact folders."}

    def build_args(out_path: Path, targets: list[Path]):
        return ["-correlate", str(out_path), *[str(t) for t in targets]]

    return _run_multi_folder(cfg, folder_paths, work_on_copy, build_args, "corr.json", shape_correlation)


def expand_investigation_graph_impl(cfg: Config, seed_type: str, seed_value: str, max_depth: int,
                                    folder_paths: list[str], work_on_copy: bool = True) -> dict[str, Any]:
    if not seed_type or not seed_type.strip() or not seed_value or not seed_value.strip():
        return {"error": "seed_type and seed_value are required."}
    try:
        depth = int(max_depth)
    except (TypeError, ValueError):
        return {"error": "max_depth must be an integer."}
    if depth < 1 or depth > MAX_GRAPH_DEPTH:
        return {"error": f"max_depth must be between 1 and {MAX_GRAPH_DEPTH}."}
    if not folder_paths:
        return {"error": "expand_investigation_graph needs at least one artifact folder."}

    def build_args(out_path: Path, targets: list[Path]):
        return ["-graph", seed_type.strip(), seed_value.strip(), str(depth), str(out_path),
                *[str(t) for t in targets]]

    return _run_multi_folder(cfg, folder_paths, work_on_copy, build_args, "graph.json", shape_graph)


def collect_triage_package_gates(cfg: Config, evidence_id: str = "",
                                 acknowledge_live_response: bool = False) -> dict[str, Any]:
    """Evaluate the non-interactive gates. Returns {"error": ...} or a ready context."""
    # Gate 1 (deployment): off unless the operator explicitly enabled collection.
    if not cfg.allow_collection:
        return {"error": "Live collection is disabled by deployment. Set IRCOLLECT_ALLOW_COLLECTION=1 to "
                         "enable this high-impact, host-changing tool.", "gated": True}
    # Gate 2 (invocation): the caller must affirmatively acknowledge the live-response action.
    if not acknowledge_live_response:
        return {"error": "Live-response collection changes this host and needs elevation for full coverage. "
                         "Re-call with acknowledge_live_response=true to proceed.",
                "requires_acknowledgement": True}
    integrity = ircollect_integrity_status(cfg)
    if integrity["status"] == "FAILED":
        return {"error": integrity["error"], "integrity": integrity}
    try:
        eid = safe_evidence_id(evidence_id)
    except ValueError as exc:
        return {"error": str(exc)}
    return {"ready": True, "evidence_id": eid, "integrity": integrity}


_COLLECTION_APPROVAL_MODEL: Any = None


def collection_approval_model() -> Any:
    """Elicitation schema for operator approval (gate 3).

    Built lazily so source-only tests can import this module without pydantic;
    pydantic is always present at runtime as an MCP SDK dependency.
    """
    global _COLLECTION_APPROVAL_MODEL
    if _COLLECTION_APPROVAL_MODEL is None:
        from pydantic import BaseModel, Field

        class CollectionApproval(BaseModel):
            approve_live_collection: bool = Field(
                default=False,
                description="Approve a host-changing live-response collection on this host.",
            )
            operator: str = Field(
                default="",
                description="Analyst name or ID recorded for chain of custody.",
            )
            reason: str = Field(
                default="",
                description="Case or ticket reference and the reason live collection is required.",
            )

        _COLLECTION_APPROVAL_MODEL = CollectionApproval
    return _COLLECTION_APPROVAL_MODEL


def collection_elicitation_message(evidence_id: str, cfg: Config) -> str:
    return (
        "MyIRTeam ir-collect: approve LIVE-RESPONSE collection on this host?\n"
        f"- Evidence ID: {evidence_id}\n"
        f"- Output directory: {cfg.collect_dir or (cfg.work_dir / 'collections')}\n"
        f"- Elevated: {is_admin()}\n"
        "This is NOT zero-footprint: it writes output on this host and can overwrite "
        "unallocated space. Prefer analysing an already-collected package."
    )


def evaluate_collection_approval(action: str, data: Any) -> dict[str, Any]:
    """Pure decision on an elicitation result. Fails closed on anything but explicit approval."""
    if action != "accept" or data is None:
        return {"error": f"Operator did not approve live collection (elicitation action={action!r}).",
                "operator_approval": {"approved": False, "action": action}}
    if getattr(data, "approve_live_collection", False) is not True:
        return {"error": "Operator declined live collection (approve_live_collection=false).",
                "operator_approval": {"approved": False, "action": action}}
    operator = str(getattr(data, "operator", "") or "").strip()
    if not operator:
        return {"error": "Approval rejected: operator name or ID is required for chain of custody.",
                "operator_approval": {"approved": False, "action": action}}
    return {
        "approved": True,
        "operator_approval": {
            "approved": True,
            "method": "mcp_elicitation",
            "operator": operator[:128],
            "reason": str(getattr(data, "reason", "") or "").strip()[:512],
            "approved_at_utc": utc_now(),
        },
    }


def collect_triage_package_impl(cfg: Config, evidence_id: str = "",
                                acknowledge_live_response: bool = False,
                                operator_approval: dict[str, Any] | None = None) -> dict[str, Any]:
    gates = collect_triage_package_gates(cfg, evidence_id, acknowledge_live_response)
    if "error" in gates:
        return gates
    integrity = gates["integrity"]
    eid = gates["evidence_id"]

    out_dir = cfg.collect_dir or (cfg.work_dir / "collections")
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return {"error": f"could not create collection dir {out_dir}: {exc}"}

    # IR_Collect -c writes <evidence_id>.zip into the current directory, so run it with cwd=out_dir.
    rc, out_txt, err_txt = run_ircollect(cfg, ["-c", eid], cwd=out_dir, timeout=cfg.collect_timeout)
    zip_path = out_dir / (eid + ".zip")
    if not zip_path.is_file():
        return {"error": "collection produced no ZIP (it may have failed, lacked privileges, or been blocked "
                         "by a ForensicStrict profile).", "exit_code": rc,
                "stdout": out_txt[-2000:], "stderr": err_txt[-2000:]}

    sidecar = out_dir / (eid + ".zip.sha256")
    return {
        "schema_version": SERVER_SCHEMA_VERSION,
        "collected_at_utc": utc_now(),
        "evidence_id": eid,
        "zip_path": str(zip_path),
        "size_bytes": zip_path.stat().st_size,
        "sha256": sha256_file(zip_path),
        "sha256_sidecar_present": sidecar.is_file(),
        "is_administrator": is_admin(),
        "exit_code": rc,
        "analyzer_sha256": integrity["sha256"],
        "operator_approval": operator_approval or {
            "approved": None,
            "method": "not_requested",
            "note": "Called without MCP elicitation (direct helper or elicitation disabled by deployment).",
        },
        "warning": ("LIVE-RESPONSE collection: this read live artifacts and wrote output ON this host "
                    "(not zero-footprint). Full coverage ($MFT, registry hives, SRUM) requires elevation; "
                    "without admin the collection still completes but is partial."),
        "next_step": (
            "To analyze: verify any SHA-256 sidecar, place the ZIP under "
            "IRCOLLECT_EVIDENCE_ROOTS, then call analyze_triage_zip without manual extraction."
        ),
        "disclaimer": "Collection changes the host; this tool is opt-in and never part of default automated flows.",
    }


# --------------------------------------------------------------------------- #
# MCP tools (thin wrappers; the docstring IS the contract for any client)
# --------------------------------------------------------------------------- #
@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def get_ircollect_info(response_format: str = EVIDENCE_RESPONSE_FORMAT) -> Any:
    """Report the wrapped IR_Collect.exe: path, existence, size, SHA-256, PE file
    version, integrity vs the configured expected hash, the output schemas this
    server understands, and the configured evidence roots. Call this first to
    confirm the analysis engine is present and trusted. Set
    response_format='evidence_v1' for the common Evidence Envelope."""
    result = ircollect_info_impl(CONFIG)
    return ir_response(
        response_format,
        "get_ircollect_info",
        result,
        "project_contract",
        "IR_Collect analysis engine",
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def analyze_artifact_folder(
    folder_path: str,
    work_on_copy: bool = True,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Run IR_Collect offline analysis on an ALREADY-COLLECTED artifact folder (a
    KAPE/triage output, an unzipped IR_Collect case, or a folder of collector CSVs)
    and return validated facts plus ATT&CK-mapped Guided Hunt leads. Never touches a
    live host. The folder must resolve under the configured evidence roots. By
    default the folder is copied to a work dir before analysis (work_on_copy=True)
    so the original evidence is never mutated by IR_Collect's derived-CSV writes;
    set work_on_copy=False only to avoid copying a very large folder ($MFT).

    Guided Hunt rule matches are investigative LEADS, not verdicts. Set
    response_format='evidence_v1' for the common Evidence Envelope."""
    result = analyze_artifact_folder_impl(CONFIG, folder_path, work_on_copy)
    return ir_response(
        response_format,
        "analyze_artifact_folder",
        result,
        "artifact_folder",
        folder_path,
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def analyze_triage_zip(
    zip_path: str,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Analyze a collected triage ZIP (e.g. produced by IR_Collect `-c` on the USB
    collection kit) end-to-end: preflight traversal, Windows names, case collisions,
    symlinks, encryption, count, size, and compression ratio; stream validated members
    to a private work dir; run IR_Collect offline analysis; and record source ZIP SHA-256
    before and after. This is the convenience path for the collect-on-endpoint /
    analyze-at-lab workflow — no manual unzip step. The ZIP must resolve under the
    configured evidence roots and is never modified. Guided Hunt matches are explicitly
    UNCONFIRMED LEADS that require correlation, not verdicts. Set
    response_format='evidence_v1' for the common Evidence Envelope."""
    result = analyze_triage_zip_impl(CONFIG, zip_path)
    return ir_response(response_format, "analyze_triage_zip", result, "triage_zip", zip_path)


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def ingest_analysis_report(
    report_path: str,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Ingest an EXISTING IR_Collect JSON report (summary_v3 / correlation_v1 /
    graph_v1) produced elsewhere, as one evidence source. Detects the schema,
    validates it, caps size, and returns it normalized. Pure read — does not run
    the engine, so it works cross-platform without IR_Collect.exe. The report path
    must resolve under the configured evidence roots. Set response_format='evidence_v1'
    for the common Evidence Envelope."""
    result = ingest_analysis_report_impl(CONFIG, report_path)
    return ir_response(
        response_format,
        "ingest_analysis_report",
        result,
        "analysis_report",
        report_path,
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def correlate_hosts(
    folder_paths: list[str],
    work_on_copy: bool = True,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Cross-host correlation over TWO OR MORE already-collected artifact folders:
    returns shared entities (Path / Hash / User / IP / AppId) and temporal
    correlations that appear on more than one host. Never touches a live host; each
    folder must resolve under the configured evidence roots and is copied before
    analysis by default (work_on_copy=True). Shared entities are factual pivots,
    not verdicts. Set response_format='evidence_v1' for the common Evidence
    Envelope."""
    result = correlate_hosts_impl(CONFIG, folder_paths, work_on_copy)
    target = f"{len(folder_paths or [])} artifact folder(s)"
    return ir_response(response_format, "correlate_hosts", result, "multi_host_artifacts", target)


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def expand_investigation_graph(seed_type: str, seed_value: str, max_depth: int,
                               folder_paths: list[str], work_on_copy: bool = True,
                               response_format: str = EVIDENCE_RESPONSE_FORMAT) -> Any:
    """Expand a multi-hop investigation graph from a seed entity (e.g. seed_type
    'Hash', seed_value '<sha1>') across one or more artifact folders, up to
    max_depth hops (1-4). Returns nodes and edges with per-node depth and the hosts
    each was seen on. Never touches a live host; folders must resolve under the
    configured evidence roots and are copied before analysis by default. Nodes/edges
    are factual relationships, not verdicts. Set response_format='evidence_v1' for
    the common Evidence Envelope."""
    result = expand_investigation_graph_impl(
        CONFIG,
        seed_type,
        seed_value,
        max_depth,
        folder_paths,
        work_on_copy,
    )
    target = f"{seed_type}:{seed_value} across {len(folder_paths or [])} artifact folder(s)"
    return ir_response(
        response_format,
        "expand_investigation_graph",
        result,
        "multi_host_artifacts",
        target,
    )


@mcp.tool(annotations=GATED_HOST_CHANGING_ANNOTATIONS)
@audited(LEDGER)
async def collect_triage_package(
    ctx: Context,
    evidence_id: str = "",
    acknowledge_live_response: bool = False,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """GATED, HIGH-IMPACT, opt-in. Run IR_Collect LIVE collection (`-c`) on THIS host,
    producing a triage ZIP plus its SHA-256. This is a live-response action: it reads
    live artifacts and writes output on the host (NOT zero-footprint), and needs
    elevation for full coverage. It is DISABLED unless the deployment sets
    IRCOLLECT_ALLOW_COLLECTION=1 AND the caller passes acknowledge_live_response=true
    AND a human operator approves through MCP elicitation (clients without
    elicitation support are refused unless the deployment sets
    IRCOLLECT_REQUIRE_ELICITATION=0). Never part of default automated flows — prefer
    analyzing an already-collected folder with analyze_artifact_folder. evidence_id
    becomes the ZIP basename (letters/digits/dot/dash/underscore; blank auto-generates
    one). Set response_format='evidence_v1' for the common Evidence Envelope."""
    import anyio  # MCP SDK dependency; imported lazily for source-only tests.

    target = evidence_id or "CURRENT_HOST"
    # Gate evaluation hashes IR_Collect.exe and the prompt queries elevation;
    # both block, so keep them off the MCP event loop.
    gates = await anyio.to_thread.run_sync(
        lambda: collect_triage_package_gates(CONFIG, evidence_id, acknowledge_live_response)
    )
    if "error" in gates:
        return ir_response(response_format, "collect_triage_package", gates, "live_host", target)

    approval: dict[str, Any] | None = None
    if CONFIG.require_elicitation:
        message = await anyio.to_thread.run_sync(
            lambda: collection_elicitation_message(gates["evidence_id"], CONFIG)
        )
        try:
            elicited = await ctx.elicit(message, schema=collection_approval_model())
        except Exception as exc:  # client lacks elicitation support or transport failed
            refused = {
                "error": "Operator approval through MCP elicitation is required but unavailable "
                         f"({type(exc).__name__}: {exc}). Collection was not started.",
                "requires_elicitation": True,
            }
            return ir_response(response_format, "collect_triage_package", refused, "live_host", target)
        decision = evaluate_collection_approval(
            str(getattr(elicited, "action", "")),
            getattr(elicited, "data", None),
        )
        if not decision.get("approved"):
            return ir_response(response_format, "collect_triage_package", decision, "live_host", target)
        approval = decision["operator_approval"]

    result = await anyio.to_thread.run_sync(
        lambda: collect_triage_package_impl(
            CONFIG,
            # Reuse the ID the operator approved; a blank input would otherwise
            # auto-generate a different ID on the second gate evaluation.
            gates["evidence_id"],
            acknowledge_live_response,
            operator_approval=approval,
        )
    )
    return ir_response(response_format, "collect_triage_package", result, "live_host", target)


if __name__ == "__main__":
    mcp.run()

"""ir-collect MCP server (M1).

A standalone, AI-agnostic MCP server that wraps IR_Collect's *offline* analysis
engine (`9SEC_EvidW.exe -analyze/-correlate/-graph`) and exposes it as read-only
MCP tools any client can consume (Claude Code, Codex, Cursor, MyIRTeam/AGY, ...).

M1 scope: `get_ircollect_info` + `analyze_artifact_folder`. See DESIGN.md.

Design invariants (baked in here, not reliant on any external agent's rules):
  * Read-only vs a live host — only reads an already-collected artifact folder.
  * winexe caveat — 9SEC_EvidW.exe is a WinForms winexe whose stdout is unreliable
    when run headless, so every tool passes an explicit out.json and reads the FILE,
    never stdout.
  * Forensic soundness — `-analyze` writes derived CSVs into the folder, so by
    default we analyze a COPY (work_on_copy=True) and never mutate the evidence.
  * Path allowlist — inputs must resolve under IRCOLLECT_EVIDENCE_ROOTS.
  * Guided Hunt matches are passed through verbatim as LEADS, not verdicts.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile
import zlib
from dataclasses import dataclass
from typing import Annotated, Any

from mcp.server.elicitation import (
    AcceptedElicitation,
    CancelledElicitation,
    DeclinedElicitation,
)
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.resolve import Elicit, Resolve

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from myirteam_common.mcp_server import create_myirteam_server

from myirteam_common.evidence import EVIDENCE_RESPONSE_FORMAT, format_tool_response
from myirteam_common.annotations import (
    GATED_HOST_CHANGING_ANNOTATIONS,
    OFFLINE_READ_ONLY_ANNOTATIONS,
)
from myirteam_common.ledger import EvidenceLedger, audited

SERVER_DIR = Path(__file__).resolve().parent
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

# Implementation modules; names are re-exported for callers and tests of this module.
# Only CONFIG and run_ircollect are meant to be replaced on this module at
# runtime; other names are bound inside ir_collect.* and must be patched there.
from ir_collect.bounded import (  # noqa: F401
    DATA_BUDGET_CHARS,
    MAX_RESPONSE_CHARS,
    MIN_DATA_BUDGET_CHARS,
    bound_response,
)
from ir_collect.limits import (  # noqa: F401
    CREATE_NO_WINDOW,
    DEFAULT_ANALYZE_TIMEOUT,
    DEFAULT_COLLECT_TIMEOUT,
    MAX_ENGINE_SUMMARY_BYTES,
    DEFAULT_MAX_ZIP_BYTES,
    DEFAULT_MAX_ZIP_MEMBER_BYTES,
    DEFAULT_MAX_ZIP_TOTAL_BYTES,
    EVIDENCE_ID_RE,
    MAX_EDGES,
    MAX_EVIDENCE_PER_RULE,
    MAX_GRAPH_DEPTH,
    MAX_NODES,
    MAX_NOTES,
    MAX_SHARED_ENTITIES,
    MAX_TEMPORAL,
    MAX_ZIP_COMPRESSION_RATIO,
    MAX_ZIP_MEMBERS,
    SERVER_SCHEMA_VERSION,
    SUPPORTED_SCHEMAS,
)
from ir_collect.config import (  # noqa: F401
    Config,
    DEFAULT_IRCOLLECT_EXE,
    _resolve,
    _truthy,
)
from ir_collect.common import (  # noqa: F401
    decode_output,
    pe_file_version,
    read_json_file,
    safe_evidence_id,
    sha256_file,
    utc_now,
)
from ir_collect.workspace import (  # noqa: F401
    _new_work_dir,
    _normalize_zip_member,
    _path_is_link_or_junction,
    _prepare_folders,
    _safe_copy_evidence_tree,
    _safe_extract_zip,
    _zip_info_is_symlink,
    is_under_roots,
    validate_evidence_dir,
    validate_evidence_file,
)
from ir_collect.integrity import (  # noqa: F401
    PIN_MISSING_CODE,
    EngineIntegrityError,
    ircollect_info_impl,
    ircollect_integrity_status,
    verified_engine,
)
from ir_collect.tarintake import safe_extract_tar, tar_kind  # noqa: F401
from ir_collect.layout import (  # noqa: F401
    LAYOUT_IR_COLLECT,
    LAYOUT_MIXED,
    LAYOUT_UAC,
    LAYOUT_UNDETERMINED,
    LAYOUT_UNRECOGNIZED,
    MAX_LAYOUT_SCAN_FILES,
    NameLog,
    classify_input_layout,
    classify_member_names,
    classify_zip_layout,
)
from ir_collect.shaping import (  # noqa: F401
    SHAPERS,
    _provenance,
    _nonzero,
    ingest_analysis_report_impl,
    shape_correlation,
    shape_checked,
    shape_graph,
    shape_summary,
)

LEDGER = EvidenceLedger("ir-collect")


SERVER_INSTRUCTIONS = (
    "MyIRTeam ir-collect analyzes only already-collected allowlisted Windows artifacts "
    "and Linux/macOS UAC collections (not macOS unified logs, disk images, or memory) "
    "unless the separately gated live Windows collection tool is explicitly authorized. "
    "Use it after myirteam-core resolves a workflow. Evidence Envelope v1 is the default; "
    "facts and Guided Hunt matches are not verdicts. Never bypass MCP with a CLI or script."
)
mcp = create_myirteam_server(
    "ir-collect",
    instructions=SERVER_INSTRUCTIONS,
)

BUNDLED_IRCOLLECT_SHA256 = "b1c17ddd5463fd1d7b962808b6fbb72eeac792045184204534518190d0da0bcf"


def ir_response(
    response_format: str,
    tool_name: str,
    data: Any,
    target_type: str,
    target_identifier: str,
) -> Any:
    # Engine summaries and ingested reports carry evidence text: one size budget
    # covers the whole envelope, including fields added after shaping. The
    # envelope around data (target, its copy of provenance) varies, so measure
    # the finished envelope and shrink the data budget if it is still too big.
    data_budget = DATA_BUDGET_CHARS
    while True:
        response = format_tool_response(
            response_format,
            tool=f"ir-collect/{tool_name}",
            target_type=target_type,
            target_identifier=target_identifier,
            data=bound_response(data, data_budget),
        )
        size = len(json.dumps(response, default=str))
        if size <= MAX_RESPONSE_CHARS or data_budget <= MIN_DATA_BUDGET_CHARS:
            return response
        data_budget = max(data_budget - (size - MAX_RESPONSE_CHARS) - 1_000, MIN_DATA_BUDGET_CHARS)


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
        allow_in_place=_truthy(os.environ.get("IRCOLLECT_ALLOW_IN_PLACE", "")),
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


def run_ircollect(cfg: Config, args: list[str], cwd: Path | None = None,
                  timeout: int | None = None) -> tuple[int, str, str]:
    """Run 9SEC_EvidW.exe with args. Returns (exit_code, stdout_text, stderr_text).
    stdout is unreliable for winexe — callers read the output FILE, not this.

    This is the only place the engine is launched, and it verifies the pin itself:
    the executable is hashed and held by ``verified_engine`` for the whole run, so
    no caller can run an unpinned or swapped binary. Raises ``EngineIntegrityError``
    (carrying the structured integrity result) instead of running.

    stdin is closed: no command reads it, and since IR_Collect 0.25.0 ``-c`` under a
    ForensicStrict profile prompts on the console. With an inherited stdin it would
    read the MCP JSON-RPC pipe; with DEVNULL it cancels with exit code 3."""
    cmd = [str(cfg.exe_path), *args]
    eff_timeout = timeout if timeout is not None else cfg.analyze_timeout
    try:
        with verified_engine(cfg):
            result = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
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


def _integrity_refusal(exc: EngineIntegrityError) -> dict[str, Any]:
    return {"error": exc.integrity["error"], "integrity": exc.integrity}


def is_admin() -> bool | None:
    """True/False if the process is elevated (Windows); None off Windows or on error."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return None


def analyze_artifact_folder_impl(cfg: Config, folder_path: str, work_on_copy: bool = True) -> dict[str, Any]:
    if not work_on_copy and not cfg.allow_in_place:
        return {
            "error": "work_on_copy=False is disabled by deployment: it lets IR_Collect write "
            "into the source evidence. Set IRCOLLECT_ALLOW_IN_PLACE=1 to allow it."
        }
    integrity = ircollect_integrity_status(cfg)
    if integrity["status"] == "FAILED":
        return {"error": integrity["error"], "integrity": integrity}
    try:
        src = validate_evidence_dir(folder_path, cfg)
    except ValueError as exc:
        return {"error": str(exc)}

    # Classify the source before copying or running the engine (which may write
    # derived files), so that every result, including an error, carries it.
    input_layout = classify_input_layout(src)
    work = _new_work_dir(cfg)
    try:
        target = src
        copy_summary = None
        if work_on_copy:
            target = work / ("input_" + src.name)
            try:
                copy_summary = _safe_copy_evidence_tree(src, target)
            except (OSError, ValueError) as exc:
                return {"error": f"could not safely copy evidence folder: {exc}", "input_layout": input_layout}
        out_path = work / "summary.json"
        try:
            rc, out_txt, err_txt = run_ircollect(cfg, ["-analyze", str(target), str(out_path)])
        except EngineIntegrityError as exc:
            return _integrity_refusal(exc)
        if not out_path.is_file():
            return {
                "error": "IR_Collect produced no summary JSON (analysis failed).",
                "exit_code": rc,
                "stdout": out_txt[:2000],
                "stderr": err_txt[:2000],
                "input_layout": input_layout,
            }
        try:
            data = read_json_file(out_path, MAX_ENGINE_SUMMARY_BYTES)
        except (ValueError, OSError) as exc:
            return {"error": f"could not read/parse summary JSON: {exc}", "exit_code": rc, "input_layout": input_layout}
        provenance = {
            "analyzed_copy": bool(work_on_copy),
            "source_folder": str(src),
            "exit_code": rc,
            "analyzer_sha256": integrity["sha256"],
        }
        result = shape_checked(shape_summary, data, provenance)
        result["input_layout"] = input_layout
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
    archive_kind = "zip" if p.suffix.lower() == ".zip" else tar_kind(p)
    if archive_kind is None:
        return {"error": f"not a .zip, .tar, .tar.gz, or .tgz file: {p}"}
    try:
        source_zip_size = p.stat().st_size
        source_zip_digest_before = sha256_file(p)
    except OSError as exc:
        return {"error": f"could not hash source ZIP before analysis: {exc}"}

    # Member names alone: available even when extraction fails its limits, so a
    # ZIP the engine path cannot take can still go to member-level analysis.
    # For a TAR, names are read during the single extraction pass instead.
    input_layout = classify_zip_layout(p) if archive_kind == "zip" else None
    tar_names = NameLog(limit=MAX_LAYOUT_SCAN_FILES + 1)
    work = _new_work_dir(cfg)
    try:
        extract_dir = work / "extracted"
        try:
            if archive_kind == "zip":
                extraction = _safe_extract_zip(
                    p,
                    extract_dir,
                    max_zip_bytes=cfg.max_zip_bytes,
                    max_member_bytes=cfg.max_zip_member_bytes,
                    max_total_bytes=cfg.max_zip_total_bytes,
                )
            else:
                extraction = safe_extract_tar(
                    p,
                    extract_dir,
                    gzip_stream=archive_kind == "tar.gz",
                    name_log=tar_names,
                    max_archive_bytes=cfg.max_zip_bytes,
                    max_member_bytes=cfg.max_zip_member_bytes,
                    max_total_bytes=cfg.max_zip_total_bytes,
                )
        except (zipfile.BadZipFile, ValueError, OSError, EOFError, zlib.error) as exc:
            if input_layout is None:
                input_layout = classify_member_names(
                    tar_names, scan_errors=[f"extraction stopped: {type(exc).__name__}"]
                )
            label = "ZIP" if archive_kind == "zip" else "TAR"
            return {"error": f"could not extract {label}: {exc}", "input_layout": input_layout}
        if input_layout is None:
            input_layout = classify_member_names(tar_names)
        out_path = work / "summary.json"
        try:
            rc, out_txt, err_txt = run_ircollect(cfg, ["-analyze", str(extract_dir), str(out_path)])
        except EngineIntegrityError as exc:
            return _integrity_refusal(exc)
        if not out_path.is_file():
            return {"error": "IR_Collect produced no summary JSON (analysis failed).",
                    "exit_code": rc, "stdout": out_txt[:2000], "stderr": err_txt[:2000],
                    "input_layout": input_layout}
        try:
            data = read_json_file(out_path, MAX_ENGINE_SUMMARY_BYTES)
        except (ValueError, OSError) as exc:
            return {"error": f"could not read/parse summary JSON: {exc}", "exit_code": rc,
                    "input_layout": input_layout}
        try:
            source_zip_digest_after = sha256_file(p)
        except OSError as exc:
            return {"error": f"could not hash source ZIP after analysis: {exc}", "exit_code": rc}
        result = shape_checked(
            shape_summary,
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
        result["input_layout"] = input_layout
        if extraction["layout_warnings"]:
            result.setdefault("load_warnings", []).extend(extraction["layout_warnings"])
        if source_zip_digest_after != source_zip_digest_before:
            result.setdefault("load_warnings", []).append(
                "The source ZIP changed during offline analysis."
            )
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _run_multi_folder(cfg: Config, folder_paths: list[str], work_on_copy: bool,
                      build_args, out_name: str, shaper) -> dict[str, Any]:
    """Shared driver for correlate/graph: validate+copy folders, run, read out, shape."""
    if not work_on_copy and not cfg.allow_in_place:
        return {
            "error": "work_on_copy=False is disabled by deployment: it lets IR_Collect write "
            "into the source evidence. Set IRCOLLECT_ALLOW_IN_PLACE=1 to allow it."
        }
    integrity = ircollect_integrity_status(cfg)
    if integrity["status"] == "FAILED":
        return {"error": integrity["error"], "integrity": integrity}
    work = _new_work_dir(cfg)
    try:
        try:
            targets = _prepare_folders(cfg, folder_paths, work, work_on_copy)
        except ValueError as exc:
            return {"error": str(exc)}
        except OSError as exc:
            # A filesystem failure while validating or copying the folders (locked
            # or unreadable evidence) is a reported error, not an exception.
            return {"error": f"could not prepare evidence folders: {exc}"}
        out_path = work / out_name
        args = build_args(out_path, targets)
        if isinstance(args, dict):  # build_args may reject with an error dict
            return args
        try:
            rc, out_txt, err_txt = run_ircollect(cfg, args)
        except EngineIntegrityError as exc:
            return _integrity_refusal(exc)
        if not out_path.is_file():
            return {"error": "IR_Collect produced no output JSON.", "exit_code": rc,
                    "stdout": out_txt[:2000], "stderr": err_txt[:2000]}
        try:
            data = read_json_file(out_path, MAX_ENGINE_SUMMARY_BYTES)
        except (ValueError, OSError) as exc:
            return {"error": f"could not read/parse output JSON: {exc}", "exit_code": rc}
        prov = {"analyzed_copy": bool(work_on_copy),
                "source_folders": [str(_resolve(f)) for f in folder_paths],
                "exit_code": rc,
                "analyzer_sha256": integrity["sha256"]}
        return shape_checked(shaper, data, prov)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def correlate_hosts_impl(cfg: Config, folder_paths: list[str], work_on_copy: bool = True) -> dict[str, Any]:
    if not folder_paths or len(folder_paths) < 2:
        return {"error": "correlate_hosts needs at least two artifact folders."}

    def build_args(out_path: Path, targets: list[Path]):
        return ["-correlate", str(out_path), *[str(t) for t in targets]]

    return _run_multi_folder(cfg, folder_paths, work_on_copy, build_args, "corr.json", shape_correlation)


# Entity types are identifiers (Path, Hash, User, IP, AppId, RemoteIP, ServiceName, ...).
GRAPH_SEED_TYPE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")
MAX_GRAPH_SEED_CHARS = 1024


def expand_investigation_graph_impl(cfg: Config, seed_type: str, seed_value: str, max_depth: int,
                                    folder_paths: list[str], work_on_copy: bool = True) -> dict[str, Any]:
    if not seed_type or not seed_type.strip() or not seed_value or not seed_value.strip():
        return {"error": "seed_type and seed_value are required."}
    seed_type, seed_value = seed_type.strip(), seed_value.strip()
    if not GRAPH_SEED_TYPE_RE.fullmatch(seed_type):
        return {"error": "seed_type must be an entity type name such as Path, Hash, User, IP, or AppId."}
    # seed_value often comes from evidence: keep it from being read as an engine
    # option and from carrying control characters into the command line.
    if (
        seed_value.startswith(("-", "/", "@"))
        or len(seed_value) > MAX_GRAPH_SEED_CHARS
        or any(ord(character) < 32 for character in seed_value)
    ):
        return {
            "error": "seed_value must be at most "
            f"{MAX_GRAPH_SEED_CHARS} characters, without control characters, and must "
            "not start with '-', '/', or '@'."
        }
    try:
        depth = int(max_depth)
    except (TypeError, ValueError):
        return {"error": "max_depth must be an integer."}
    if depth < 1 or depth > MAX_GRAPH_DEPTH:
        return {"error": f"max_depth must be between 1 and {MAX_GRAPH_DEPTH}."}
    if not folder_paths:
        return {"error": "expand_investigation_graph needs at least one artifact folder."}

    def build_args(out_path: Path, targets: list[Path]):
        return ["-graph", seed_type, seed_value, str(depth), str(out_path),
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
    out_dir = cfg.collect_dir or (cfg.work_dir / "collections")
    existing = [path for path in (out_dir / f"{eid}.zip", out_dir / f"{eid}.zip.sha256") if path.exists()]
    if existing:
        # Never overwrite collected evidence, and never report an older ZIP as this run's output.
        return {"error": f"evidence_id {eid!r} is already used in the collection directory; "
                         "choose a new evidence_id. Existing evidence is left untouched.",
                "existing": [path.name for path in existing]}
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


AUTO_EVIDENCE_ID_LABEL = "(auto-generated when collection starts)"


@dataclass(frozen=True)
class _CollectionGateFailure:
    gates: dict[str, Any]


@dataclass(frozen=True)
class _ElicitationUnavailable:
    error: str


def _client_supports_form_elicitation(ctx: Context) -> bool:
    capabilities = ctx.client_capabilities
    elicitation = capabilities.elicitation if capabilities is not None else None
    return elicitation is not None and (elicitation.form is not None or elicitation.url is None)


def resolve_collection_operator_approval(
    ctx: Context,
    evidence_id: str = "",
    acknowledge_live_response: bool = False,
) -> (
    Elicit[Any]
    | _CollectionGateFailure
    | _ElicitationUnavailable
    | AcceptedElicitation[Any]
):
    """Evaluate collection gates and, when required, ask the operator to approve."""
    gates = collect_triage_package_gates(CONFIG, evidence_id, acknowledge_live_response)
    if "error" in gates:
        return _CollectionGateFailure(gates=gates)
    if not CONFIG.require_elicitation:
        return AcceptedElicitation(action="accept", data=None)
    if not _client_supports_form_elicitation(ctx):
        return _ElicitationUnavailable(
            error=(
                "Operator approval through MCP elicitation is required but unavailable "
                "(client did not declare elicitation support). Collection was not started."
            )
        )
    # The question must be identical on every round: protocol 2026-07-28 pins a
    # recorded answer to a digest of the exact question. A blank evidence_id would
    # get a fresh random ID on each gate evaluation, so show a fixed label instead;
    # the tool body generates the ID once, after approval, and records it.
    shown_id = gates["evidence_id"] if evidence_id.strip() else AUTO_EVIDENCE_ID_LABEL
    message = collection_elicitation_message(shown_id, CONFIG)
    return Elicit(message, collection_approval_model())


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


# Exit codes of `9SEC_EvidW.exe -c` that still leave a ZIP.
COLLECTION_EXIT_REASONS = {
    2: "one or more collection steps failed",
    4: "some evidence was partial, missing, or skipped by the collection profile",
}


def collection_exit_note(exit_code: int, stderr: str) -> str | None:
    """Why the collected ZIP may be incomplete, or None after a clean run."""
    if exit_code == 0:
        return None
    reason = (
        COLLECTION_EXIT_REASONS.get(exit_code)
        or stderr.strip()[:500].rstrip(".")
        or f"IR_Collect returned exit code {exit_code}"
    )
    return f"The collected ZIP may be incomplete: {reason}. See collection_coverage.json in the ZIP."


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
    try:
        rc, out_txt, err_txt = run_ircollect(cfg, ["-c", eid], cwd=out_dir, timeout=cfg.collect_timeout)
    except EngineIntegrityError as exc:
        return _integrity_refusal(exc)
    zip_path = out_dir / (eid + ".zip")
    if not zip_path.is_file():
        return {"error": "collection produced no ZIP (it may have failed, lacked privileges, or been blocked "
                         "by a ForensicStrict profile, which needs console confirmation and exits with "
                         "code 3 here; use COLLECT.bat for ForensicStrict).", "exit_code": rc,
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
        "note": collection_exit_note(rc, err_txt),
        "provenance": {"exit_code": rc},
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
    """Report the wrapped 9SEC_EvidW.exe: path, existence, size, SHA-256, PE file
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
    """Run IR_Collect offline analysis on an ALREADY-COLLECTED artifact folder (an
    unzipped IR_Collect case, a UAC collection, or Windows files under their original
    paths, as KAPE, Velociraptor, CyLR, or a manual copy leave them) and return
    validated facts plus ATT&CK-mapped Guided Hunt leads. Never touches a live host.
    For any other package the result is empty or sparse. input_layout reports, from file
    names only, which of these was found, and is returned with errors too. When its kind
    is windows_tree, the engine reads one Windows installation; load_warnings name unread
    logs and other installations, and artifact-forensic must still run Hayabusa on the
    event logs and parse registry hives and Amcache. When its kind is unrecognized or
    undetermined, analyze the raw artifacts with artifact-forensic instead of reading
    the empty result as absence; when it is mixed, do so for its unmarked_subtrees.
    The folder must resolve under the configured evidence roots. By
    default the folder is copied to a work dir before analysis (work_on_copy=True)
    so the original evidence is never mutated by IR_Collect's derived-CSV writes;
    set work_on_copy=False only to avoid copying a very large folder ($MFT); the
    server refuses it unless the operator set IRCOLLECT_ALLOW_IN_PLACE=1.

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
    """Analyze a collected triage archive end-to-end: a ZIP (e.g. produced by IR_Collect
    `-c` on the USB collection kit) or a .tar, .tar.gz, or .tgz (e.g. a UAC collection
    from Linux or macOS). Refuse traversal and absolute member paths; enforce count, size,
    and compression-ratio limits; refuse symlinks and encryption in a ZIP and skip links
    and devices in a TAR; encode member names Windows cannot store and report them with
    their original names (evidence data, not paths) in archive_extraction.renamed_members;
    stream members to a private work dir; run IR_Collect offline analysis; and record the
    source archive SHA-256 before and after (source_zip_* fields). This is the
    convenience path for the collect-on-endpoint / analyze-at-lab workflow — no manual
    extraction step. The archive must resolve under the configured evidence roots and is never modified. input_layout reports, from member
    names only (for a TAR, the names read during extraction), whether IR_Collect output, a
    UAC collection, or Windows files under their original paths (windows_tree: KAPE,
    Velociraptor, CyLR, a manual copy) were found, and is returned with errors too (for
    example an archive over the extraction limits). artifact-forensic archive-member tools read ZIPs only. For an
    unrecognized, undetermined, or mixed layout, inventory and parse the members with
    artifact-forensic. Guided Hunt matches are explicitly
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
    the engine, so it works cross-platform without 9SEC_EvidW.exe. The report path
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
def collect_triage_package(
    evidence_id: str = "",
    acknowledge_live_response: bool = False,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
    *,
    # Filled by the SDK resolver, never by the caller (not in the input schema).
    # A marker the resolver returns instead of asking (_CollectionGateFailure,
    # _ElicitationUnavailable) arrives wrapped as AcceptedElicitation(data=marker).
    operator_elicitation: Annotated[
        AcceptedElicitation[Any] | DeclinedElicitation | CancelledElicitation,
        Resolve(resolve_collection_operator_approval),
    ],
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
    one). The result is DEGRADED when the engine reports failed steps or coverage gaps,
    or times out after writing the ZIP. Set response_format='evidence_v1' for the common Evidence Envelope."""
    target = evidence_id or "CURRENT_HOST"
    resolved = (
        operator_elicitation.data
        if isinstance(operator_elicitation, AcceptedElicitation)
        else operator_elicitation
    )
    if isinstance(resolved, _CollectionGateFailure):
        return ir_response(
            response_format,
            "collect_triage_package",
            resolved.gates,
            "live_host",
            target,
        )
    # Re-run non-interactive gates on every round before collection starts.
    gates = collect_triage_package_gates(CONFIG, evidence_id, acknowledge_live_response)
    if "error" in gates:
        return ir_response(response_format, "collect_triage_package", gates, "live_host", target)

    approval: dict[str, Any] | None = None
    if CONFIG.require_elicitation:
        if isinstance(resolved, _ElicitationUnavailable):
            return ir_response(
                response_format,
                "collect_triage_package",
                {"error": resolved.error, "requires_elicitation": True},
                "live_host",
                target,
            )
        action = operator_elicitation.action
        data = operator_elicitation.data if isinstance(operator_elicitation, AcceptedElicitation) else None
        # Markers were handled above; anything that is not a real approval form fails
        # closed in evaluate_collection_approval (approve_live_collection must be True).
        decision = evaluate_collection_approval(action, data)
        if not decision.get("approved"):
            return ir_response(response_format, "collect_triage_package", decision, "live_host", target)
        approval = decision["operator_approval"]

    result = collect_triage_package_impl(
        CONFIG,
        gates["evidence_id"],
        acknowledge_live_response,
        operator_approval=approval,
    )
    return ir_response(response_format, "collect_triage_package", result, "live_host", target)


if __name__ == "__main__":
    mcp.run()

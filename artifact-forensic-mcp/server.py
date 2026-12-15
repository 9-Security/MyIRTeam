"""Read-only offline artifact analysis MCP server.

This server wraps bundled offline analyzers (Hayabusa, capa, and YARA) behind
one evidence-root allowlist. It never executes a sample or invokes Hayabusa's
live-analysis mode. Tool matches are returned as investigation leads rather
than security verdicts.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import uuid
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from myirteam_common.mcp_server import create_myirteam_server

from myirteam_common.evidence import EVIDENCE_RESPONSE_FORMAT, format_tool_response
from myirteam_common.annotations import OFFLINE_READ_ONLY_ANNOTATIONS
from myirteam_common.pinned_files import HeldFiles  # noqa: F401
from myirteam_common.ledger import EvidenceLedger, audited

SERVER_DIR = Path(__file__).resolve().parent
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

# Implementation modules; names are re-exported for callers and tests of this module.
# Only CONFIG, run_hayabusa, run_static_tool, RECMD_PROFILES and
# DEFAULT_RECMD_BATCH_DIR are meant to be replaced on this module at runtime;
# other names are bound inside artifact_forensic.* and must be patched there.
from artifact_forensic.limits import (  # noqa: F401
    ARCHIVE_COVERAGE_TYPES,
    ASCII_STRING_RE,
    CREATE_NO_WINDOW,
    DEFAULT_MAX_ARCHIVE_BYTES,
    DEFAULT_MAX_ARCHIVE_MEMBER_BYTES,
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_STATIC_TIMEOUT,
    DEFAULT_TIMEOUT,
    EXECUTABLE_MEMBER_SUFFIXES,
    EZTOOL_ARTIFACT_TYPES,
    HAYABUSA_VERSION_RE,
    MAX_ARCHIVE_COMPANION_MEMBERS,
    MAX_ARCHIVE_COMPRESSION_RATIO,
    MAX_ARCHIVE_MEMBERS,
    MAX_CAPABILITIES_LIMIT,
    MAX_CSV_COLUMNS,
    MAX_FILE_STRINGS,
    MAX_HASH_MANIFEST_BYTES,
    MAX_HASH_MANIFEST_ENTRIES,
    MAX_HASH_VERIFICATION_BYTES,
    MAX_HAYABUSA_OUTPUT_BYTES,
    MAX_INVENTORY_FILES,
    MAX_INVENTORY_HASH_BYTES,
    MAX_JSONL_LINE_BYTES,
    MAX_PARSE_ERRORS,
    MAX_RAW_MATCH_LINE,
    MAX_RECORDS_LIMIT,
    MAX_RULE_FILES,
    MAX_STATIC_OUTPUT_BYTES,
    MAX_EZTOOL_OUTPUT_BYTES,
    MAX_CSV_LINE_CHARS,
    MAX_TEXT_FIELD,
    MAX_YARA_MATCHES_LIMIT,
    MIN_LEVELS,
    SHA256_MANIFEST_RE,
    UTF16LE_STRING_RE,
)
from artifact_forensic.config import (  # noqa: F401
    Config,
    DEFAULT_AMCACHEPARSER_EXE,
    DEFAULT_CAPA_EXE,
    DEFAULT_EVTXECMD_EXE,
    DEFAULT_HAYABUSA_EXE,
    DEFAULT_MFTECMD_EXE,
    DEFAULT_PECMD_EXE,
    DEFAULT_RECMD_EXE,
    DEFAULT_YARAX_EXE,
    DEFAULT_YARA_EXE,
    _resolve,
    resolve_untrusted,
)
from artifact_forensic.common import (  # noqa: F401
    _bounded_list,
    _bounded_metadata,
    _bounded_text,
    MAX_RULE_TITLE_COUNTS_CHARS,
    PROTECTED_BUSIEST_TITLES,
    MAX_SEVERE_RULE_TITLES,
    MAX_TRACKED_RULE_TITLES,
    RuleTitleCounter,
    _match_count,
    OutputBlockedError,
    decode_output,
    output_blocked_message,
    read_csv_outputs,
    read_jsonl,
    utc_now,
)
from artifact_forensic.selection import page_summary, validate_row_selection  # noqa: F401
from artifact_forensic.budget import (  # noqa: F401
    MAX_RECORD_OFFSET,
    MAX_RESPONSE_LIST_CHARS,
    MAX_ROW_CHARS,
    MEMBERS,
    RECORDS,
    SHORTENED_PREFIX,
    bound_row,
    fit_files,
    fit_members,
    fit_page_to_budget,
    fit_records,
)
from artifact_forensic.paths import (  # noqa: F401
    archive_member_candidate_types,
    is_under_roots,
    normalize_archive_member,
    select_zip_member,
    validate_archive_file,
    validate_artifact_file,
    validate_bounded_count,
    validate_evidence_path,
    validate_input_path,
    validate_max_records,
    validate_min_level,
    validate_rule_files,
    validate_zip_member_info,
    zip_info_is_symlink,
)
from artifact_forensic.hive_copy import (  # noqa: F401
    PRIVATE_COPY_MARKER,
    CopiedTransactionLog,
    HiveCopy,
    console_applied_transaction_logs,
    console_reports_bad_transaction_log,
    dirty_hive_warning,
    prepare_hive_copy,
    remove_private_dir,
    verify_original_logs_unchanged,
)
from artifact_forensic.eztools import (  # noqa: F401
    HIVE_SOURCE_PATH_COLUMNS,
    _finalize_eztool_cleanup,
    apply_cleanup_warning,
    build_eztool_response,
    build_eztool_success_response,
    eztool_args,
    eztool_descriptor,
    eztool_missing_output_error,
    eztool_path_replacements,
    eztool_warnings,
    hive_csv_rewrites,
    paging_warnings,
    sanitize_response_fields,
    should_retry_hive_without_logs,
)
from artifact_forensic.binary import (  # noqa: F401
    detect_file_format,
    extract_bounded_strings,
    file_hashes_and_entropy,
    inspect_binary_file_impl,
    parse_pe_structure,
    registry_hive_sequence_numbers,
    sha256_file,
    stream_region_entropy,
)
from artifact_forensic.hash_manifest import (  # noqa: F401
    manifest_target_candidate,
    parse_sha256_manifest,
    verify_sha256_manifest_impl,
)
from artifact_forensic.integrity import (  # noqa: F401
    ToolIntegrityError,
    ToolPins,
    HAYABUSA_COMPANIONS,
    UNPINNED_FOR_TESTS,
    _Unpinned,
    analyzer_descriptor,
    capa_pins,
    digest_rule_set,
    eztool_pins,
    executable_integrity,
    hayabusa_pins,
    hold_verified,
    integrity_status,
    unheld_tree_digest,
    verify_pins,
    yara_pins,
    parse_hayabusa_version,
    parse_numeric_version,
    probe_version,
    select_yara_backend,
)
from artifact_forensic.inventory import (  # noqa: F401
    inventory_archive_members_impl,
    inventory_evidence_path_impl,
)
from artifact_forensic.archive import (  # noqa: F401
    _replace_text_paths,
    extract_archive_member_copies,
    inspect_archive_member_binary_impl,
    run_archive_member_analysis_impl,
    run_archive_member_analysis_with_target_impl,
    stream_archive_member_copy,
    validate_archive_companion_paths,
)
from artifact_forensic.shaping import (  # noqa: F401
    shape_capa_document,
    shape_yarax_document,
)

LEDGER = EvidenceLedger("artifact-forensic")

SERVER_INSTRUCTIONS = (
    "MyIRTeam artifact-forensic reads only allowlisted offline Windows artifacts and "
    "safe ZIP members; it never executes samples and returns leads rather than verdicts. "
    "Use it after myirteam-core resolves a workflow. Evidence Envelope v1 is the default. "
    "Never bypass MCP with Shell, PowerShell, Python, extraction scripts, or direct CLIs."
)
mcp = create_myirteam_server(
    "artifact-forensic",
    instructions=SERVER_INSTRUCTIONS,
)

BUNDLED_HAYABUSA_SHA256 = "8542ae4b444e83fae10db3f0a492f6ca0be67871bf522f6904444c5e6c42db20"
# Rule files of the tested Hayabusa build, from the release archive pinned in the
# external tool manifest.
BUNDLED_HAYABUSA_COMPANION_SHA256 = {
    "encoded_rules.yml": "35d618e9cd2a28e748bf411cc3eb912d63de324c2267e3b224c016e1492eee56",
    "rules_config_files.txt": "7063ebbf0834bc3ad02e6047e916c6bdefb3ae2ac05080520a561be3ab984b93",
}
BUNDLED_CAPA_SHA256 = "33e6f1beafd79b9906521fcf1dcce91d347700d1ca77e9ceb97f613568418dda"
BUNDLED_CAPA_VERSION = "7.1.0"
BUNDLED_YARA_SHA256 = "1c45eb279d820aba81fd41c22384428ebe44037cf5793be4b52a9d3b3df62b33"
BUNDLED_YARA_VERSION = "4.5.5"
BUNDLED_YARAX_SHA256 = "d6a7b3e120b422c057bc958edcd09f0454ab1d607c613e7c164f9d478eabbf9f"
BUNDLED_YARAX_VERSION = "1.19.0"
BUNDLED_EVTXECMD_SHA256 = "8d3ea1c692cca1c2c8ac84d06c669532f17ed51a552f0f48417f59647a232f91"
BUNDLED_PECMD_SHA256 = "6a5eea1fed359143c198c5571c3ce52731f2b1ad4644c423868660e6f6b22127"
BUNDLED_AMCACHEPARSER_SHA256 = "6faf58bac8818fc3f0be6b3043207b1ab311bc358d77f04d06e14d3c2532a053"
BUNDLED_RECMD_SHA256 = "488dad61c256eaab650bc5b51d82ff841a856289f4135636f532bfa95839c990"
BUNDLED_MFTECMD_SHA256 = "28f6a91643ba70a71162875c81886fa637a5e8b8dae4ad949e9d788d69488c91"
# Every file in the tested build's directory (signature_trust.tested_tree_sha256
# in the external tool manifest).
BUNDLED_EZTOOLS_TREE_SHA256 = {
    "EvtxECmd": "3122a80180df2b32a71132dd9f93005b3cc080a9956caf7c87a2e91612bd6e57",
    "PECmd": "4484d4c810396a0e6ebd04e200dc4bbca6481f1d13cfad1a7eb4379a7103d5ea",
    "AmcacheParser": "e48e735cc53015c62e5141020aab7c8208e1ae89455914e2819a9e76e9334295",
    "RECmd": "86367f68380d2a9d26bc40fbc7ce5fd7f5fe010b1515852f8277eb6e44a94267",
    "MFTECmd": "e2ea55a84a45bf574e58a9635c600f2f871d7d7eaddaaf84e9bfcdb5ed7d16b7",
}
# Tested build per EZ tool. Upstream versions each tool separately, so they can differ.
BUNDLED_EZTOOLS_VERSIONS = {
    "EvtxECmd": "2026.11.0",
    "PECmd": "2026.11.0",
    "AmcacheParser": "2026.11.0",
    "RECmd": "2026.11.0",
    "MFTECmd": "2026.11.1",
}
BUNDLED_EZTOOLS_SHA256 = {
    "EvtxECmd": BUNDLED_EVTXECMD_SHA256,
    "PECmd": BUNDLED_PECMD_SHA256,
    "AmcacheParser": BUNDLED_AMCACHEPARSER_SHA256,
    "RECmd": BUNDLED_RECMD_SHA256,
    "MFTECmd": BUNDLED_MFTECMD_SHA256,
}
DEFAULT_RECMD_BATCH_DIR = PROJECT_ROOT / "External Tools" / "EZTools" / "RECmd" / "BatchExamples"
BUNDLED_RECMD_DFIR_PROFILE_SHA256 = "6fada377d185ab48f40b89f2dfb3f2f154db7b6753ed378b55fec4c4903b38b8"
BUNDLED_RECMD_REGISTRY_ASEPS_PROFILE_SHA256 = "d33b400502f1d386b18df73134865f2de790dfa8f8c9ff137e96483c3e3094c3"
BUNDLED_RECMD_SYSTEM_ASEPS_PROFILE_SHA256 = "bd044cc6053f035f16bca2ffe85018dd8b4dd9ace0747006f6c7f85f38c6f3c6"
BUNDLED_RECMD_SOFTWARE_ASEPS_PROFILE_SHA256 = "0fa9919de3f9a9e5097e7e9e4b09cd8c8f6784a03763967195fcba6f26fb8a1d"
BUNDLED_RECMD_USER_ACTIVITY_PROFILE_SHA256 = "3b1323084614e4920944dc4803339583eba6f36648b45cd23a2f1c85ad0d2a73"
RECMD_PROFILES = {
    "dfir": ("DFIRBatch.reb", BUNDLED_RECMD_DFIR_PROFILE_SHA256),
    "registry_aseps": ("RegistryASEPs.reb", BUNDLED_RECMD_REGISTRY_ASEPS_PROFILE_SHA256),
    "system_aseps": ("SystemASEPs.reb", BUNDLED_RECMD_SYSTEM_ASEPS_PROFILE_SHA256),
    "software_aseps": ("SoftwareASEPs.reb", BUNDLED_RECMD_SOFTWARE_ASEPS_PROFILE_SHA256),
    "user_activity": ("UserActivity.reb", BUNDLED_RECMD_USER_ACTIVITY_PROFILE_SHA256),
}

def load_config() -> Config:
    roots: list[Path] = []
    for part in os.environ.get("ARTIFACT_EVIDENCE_ROOTS", "").split(os.pathsep):
        part = part.strip()
        if part:
            try:
                roots.append(_resolve(part))
            except OSError:
                continue

    work_raw = os.environ.get("ARTIFACT_WORK_DIR", "").strip()
    timeout_raw = os.environ.get("HAYABUSA_TIMEOUT", "").strip()
    try:
        timeout = int(timeout_raw) if timeout_raw else DEFAULT_TIMEOUT
    except ValueError:
        timeout = DEFAULT_TIMEOUT
    timeout = max(1, min(timeout, 3600))

    rule_roots: list[Path] = []
    for part in os.environ.get("YARA_RULE_ROOTS", "").split(os.pathsep):
        part = part.strip()
        if part:
            try:
                rule_roots.append(_resolve(part))
            except OSError:
                continue

    static_timeout_raw = os.environ.get("STATIC_ANALYSIS_TIMEOUT", "").strip()
    max_file_raw = os.environ.get("ARTIFACT_MAX_FILE_BYTES", "").strip()
    max_archive_raw = os.environ.get("ARTIFACT_MAX_ARCHIVE_BYTES", "").strip()
    max_archive_member_raw = os.environ.get("ARTIFACT_MAX_ARCHIVE_MEMBER_BYTES", "").strip()
    try:
        static_timeout = int(static_timeout_raw) if static_timeout_raw else DEFAULT_STATIC_TIMEOUT
    except ValueError:
        static_timeout = DEFAULT_STATIC_TIMEOUT
    try:
        max_file_bytes = int(max_file_raw) if max_file_raw else DEFAULT_MAX_FILE_BYTES
    except ValueError:
        max_file_bytes = DEFAULT_MAX_FILE_BYTES
    try:
        max_archive_bytes = (
            int(max_archive_raw) if max_archive_raw else DEFAULT_MAX_ARCHIVE_BYTES
        )
    except ValueError:
        max_archive_bytes = DEFAULT_MAX_ARCHIVE_BYTES
    try:
        max_archive_member_bytes = (
            int(max_archive_member_raw)
            if max_archive_member_raw
            else DEFAULT_MAX_ARCHIVE_MEMBER_BYTES
        )
    except ValueError:
        max_archive_member_bytes = DEFAULT_MAX_ARCHIVE_MEMBER_BYTES
    static_timeout = max(1, min(static_timeout, 3600))
    max_file_bytes = max(1024, min(max_file_bytes, 4 * 1024 * 1024 * 1024))
    max_archive_bytes = max(1024, min(max_archive_bytes, 4 * 1024 * 1024 * 1024))
    max_archive_member_bytes = max(
        1024,
        min(max_archive_member_bytes, 4 * 1024 * 1024 * 1024),
    )

    exe_path = _resolve(os.environ.get("HAYABUSA_EXE", str(DEFAULT_HAYABUSA_EXE)))
    expected = os.environ.get("HAYABUSA_EXPECTED_SHA256", "").strip().lower() or None
    if expected is None and exe_path == DEFAULT_HAYABUSA_EXE.resolve():
        expected = BUNDLED_HAYABUSA_SHA256
    companions = {
        name: value
        for name, env_name in (
            ("encoded_rules.yml", "HAYABUSA_EXPECTED_RULES_SHA256"),
            ("rules_config_files.txt", "HAYABUSA_EXPECTED_RULES_CONFIG_SHA256"),
        )
        if (value := os.environ.get(env_name, "").strip().lower())
    }
    if not companions and expected == BUNDLED_HAYABUSA_SHA256:
        companions = dict(BUNDLED_HAYABUSA_COMPANION_SHA256)

    capa_path = _resolve(os.environ.get("CAPA_EXE", str(DEFAULT_CAPA_EXE)))
    capa_expected = os.environ.get("CAPA_EXPECTED_SHA256", "").strip().lower() or None
    if capa_expected is None and capa_path == DEFAULT_CAPA_EXE.resolve():
        capa_expected = BUNDLED_CAPA_SHA256

    yara_path = _resolve(os.environ.get("YARA_EXE", str(DEFAULT_YARA_EXE)))
    yara_expected = os.environ.get("YARA_EXPECTED_SHA256", "").strip().lower() or None
    if yara_expected is None and yara_path == DEFAULT_YARA_EXE.resolve():
        yara_expected = BUNDLED_YARA_SHA256

    yarax_path = _resolve(os.environ.get("YARAX_EXE", str(DEFAULT_YARAX_EXE)))
    yarax_expected = os.environ.get("YARAX_EXPECTED_SHA256", "").strip().lower() or None
    if yarax_expected is None and yarax_path == DEFAULT_YARAX_EXE.resolve():
        yarax_expected = BUNDLED_YARAX_SHA256

    eztool_values: dict[str, tuple[Path, str | None, str | None]] = {}
    for name, label, env_prefix, default_path, bundled_hash in (
        ("evtxecmd", "EvtxECmd", "EVTXECMD", DEFAULT_EVTXECMD_EXE, BUNDLED_EVTXECMD_SHA256),
        ("pecmd", "PECmd", "PECMD", DEFAULT_PECMD_EXE, BUNDLED_PECMD_SHA256),
        (
            "amcacheparser",
            "AmcacheParser",
            "AMCACHEPARSER",
            DEFAULT_AMCACHEPARSER_EXE,
            BUNDLED_AMCACHEPARSER_SHA256,
        ),
        ("recmd", "RECmd", "RECMD", DEFAULT_RECMD_EXE, BUNDLED_RECMD_SHA256),
        ("mftecmd", "MFTECmd", "MFTECMD", DEFAULT_MFTECMD_EXE, BUNDLED_MFTECMD_SHA256),
    ):
        tool_path = _resolve(os.environ.get(f"{env_prefix}_EXE", str(default_path)))
        tool_hash = os.environ.get(f"{env_prefix}_EXPECTED_SHA256", "").strip().lower() or None
        if tool_hash is None and tool_path == default_path.resolve():
            tool_hash = bundled_hash
        tree_hash = os.environ.get(f"{env_prefix}_EXPECTED_TREE_SHA256", "").strip().lower() or None
        if tree_hash is None and tool_hash == bundled_hash:
            # The tested build's directory; any other build needs its own tree pin.
            tree_hash = BUNDLED_EZTOOLS_TREE_SHA256[label]
        eztool_values[name] = (tool_path, tool_hash, tree_hash)

    return Config(
        exe_path=exe_path,
        evidence_roots=tuple(roots),
        work_dir=_resolve(work_raw) if work_raw else Config().work_dir,
        expected_sha256=expected,
        hayabusa_companion_sha256=companions,
        timeout=timeout,
        capa_exe_path=capa_path,
        capa_expected_sha256=capa_expected,
        yara_exe_path=yara_path,
        yara_expected_sha256=yara_expected,
        yarax_exe_path=yarax_path,
        yarax_expected_sha256=yarax_expected,
        evtxecmd_exe_path=eztool_values["evtxecmd"][0],
        evtxecmd_expected_sha256=eztool_values["evtxecmd"][1],
        pecmd_exe_path=eztool_values["pecmd"][0],
        pecmd_expected_sha256=eztool_values["pecmd"][1],
        amcacheparser_exe_path=eztool_values["amcacheparser"][0],
        amcacheparser_expected_sha256=eztool_values["amcacheparser"][1],
        recmd_exe_path=eztool_values["recmd"][0],
        recmd_expected_sha256=eztool_values["recmd"][1],
        mftecmd_exe_path=eztool_values["mftecmd"][0],
        mftecmd_expected_sha256=eztool_values["mftecmd"][1],
        evtxecmd_expected_tree_sha256=eztool_values["evtxecmd"][2],
        pecmd_expected_tree_sha256=eztool_values["pecmd"][2],
        amcacheparser_expected_tree_sha256=eztool_values["amcacheparser"][2],
        recmd_expected_tree_sha256=eztool_values["recmd"][2],
        mftecmd_expected_tree_sha256=eztool_values["mftecmd"][2],
        rule_roots=tuple(rule_roots),
        static_timeout=static_timeout,
        max_file_bytes=max_file_bytes,
        max_archive_bytes=max_archive_bytes,
        max_archive_member_bytes=max_archive_member_bytes,
    )

CONFIG = load_config()

class HayabusaOutputLimitError(Exception):
    """Hayabusa wrote more than MAX_HAYABUSA_OUTPUT_BYTES and was stopped."""

def run_hayabusa(
    cfg: Config,
    args: list[str],
    *,
    timeout: int | None = None,
    run_dir: Path | None = None,
    pins: ToolPins | _Unpinned,
    observed_outputs: list[str] | None = None,
) -> tuple[int, str, str]:
    """Run Hayabusa; with ``run_dir``, output under it is bounded.

    ``run_dir`` must not exist yet. A run that writes more than
    MAX_HAYABUSA_OUTPUT_BYTES under it is killed and raises
    HayabusaOutputLimitError; a run past the timeout raises TimeoutExpired.
    """
    limit = timeout or cfg.timeout
    if run_dir is not None:
        execution = run_static_tool(
            cfg.exe_path, args, run_dir, limit, output_limit=MAX_HAYABUSA_OUTPUT_BYTES, pins=pins
        )
        if observed_outputs is not None:
            observed_outputs.extend(execution.get("observed_outputs", []))
        if execution["timed_out"]:
            raise subprocess.TimeoutExpired([str(cfg.exe_path), *args], limit)
        if execution["output_limited"]:
            raise HayabusaOutputLimitError(
                f"Hayabusa output passed its limit ({MAX_HAYABUSA_OUTPUT_BYTES} bytes on disk or "
                f"{MAX_STATIC_OUTPUT_BYTES} bytes of console output) and the run was stopped."
            )
        return execution["exit_code"], execution["stdout"], execution["stderr"]
    with hold_verified(pins) as integrity:
        executable = Path(integrity["run_path"]) if integrity else cfg.exe_path
        completed = subprocess.run(
            [str(executable), *args],
            cwd=str(executable.parent),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            timeout=limit,
            check=False,
            creationflags=CREATE_NO_WINDOW,
        )
    return completed.returncode, decode_output(completed.stdout), decode_output(completed.stderr)

def _tree_bytes(run_dir: Path) -> int:
    """Bytes of the files under run_dir; a file that cannot be read is skipped,
    not the whole count, so one failed stat does not skip the limit check."""
    total = 0
    try:
        items = list(run_dir.rglob("*"))
    except OSError:
        return total
    for item in items:
        try:
            if item.is_file():
                total += item.stat().st_size
        except OSError:
            continue
    return total

def _stream_bytes(run_dir: Path) -> int:
    total = 0
    for name in ("stdout.bin", "stderr.bin"):
        try:
            total += (run_dir / name).stat().st_size
        except OSError:
            continue
    return total

def _read_prefix(path: Path, limit: int) -> bytes:
    if limit <= 0:
        return b""
    with open(path, "rb") as handle:
        return handle.read(limit)

def run_static_tool(
    path: Path,
    args: list[str],
    run_dir: Path,
    timeout: int,
    output_limit: int | None = None,
    *,
    pins: ToolPins | _Unpinned,
) -> dict[str, Any]:
    """Run a static analyzer with bounded stdout/stderr files.

    ``pins`` are verified just before the run and their files held open (on
    Windows, against writers and deleters) until the tool exits; a mismatch
    raises ToolIntegrityError and nothing runs. UNPINNED_FOR_TESTS only in runner tests.

    Polling the files lets the server stop a tool before untrusted rules or an
    unusual sample can produce unbounded output in memory or on disk.
    ``output_limit`` bounds everything written under run_dir (default
    MAX_STATIC_OUTPUT_BYTES); stdout and stderr are always read back within
    MAX_STATIC_OUTPUT_BYTES.
    """
    disk_limit = MAX_STATIC_OUTPUT_BYTES if output_limit is None else output_limit
    run_dir.mkdir(parents=True, exist_ok=False)
    stdout_path = run_dir / "stdout.bin"
    stderr_path = run_dir / "stderr.bin"
    timed_out = False
    output_limited = False
    observed_outputs: set[str] = set()
    with (
        hold_verified(pins) as integrity,
        open(stdout_path, "wb") as stdout_handle,
        open(stderr_path, "wb") as stderr_handle,
    ):
        # The verified file, by its real path: a link on the way cannot be retargeted.
        executable = Path(integrity["run_path"]) if integrity else path
        process = subprocess.Popen(
            [str(executable), *args],
            cwd=str(executable.parent),
            stdout=stdout_handle,
            stderr=stderr_handle,
            stdin=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
        )
        deadline = time.monotonic() + timeout
        while process.poll() is None:
            observed_outputs.update(_final_output_names(run_dir))
            output_size = _tree_bytes(run_dir)
            if output_size > disk_limit or _stream_bytes(run_dir) > MAX_STATIC_OUTPUT_BYTES:
                output_limited = True
                process.kill()
                break
            if time.monotonic() >= deadline:
                timed_out = True
                process.kill()
                break
            time.sleep(0.05)
        exit_code = process.wait(timeout=10)

    observed_outputs.update(_final_output_names(run_dir))

    if _tree_bytes(run_dir) > disk_limit or _stream_bytes(run_dir) > MAX_STATIC_OUTPUT_BYTES:
        # A burst just before exit can pass a limit between two polls.
        output_limited = True
    stdout_bytes = _read_prefix(stdout_path, MAX_STATIC_OUTPUT_BYTES)
    remaining = max(0, MAX_STATIC_OUTPUT_BYTES - len(stdout_bytes))
    stderr_bytes = _read_prefix(stderr_path, remaining)
    return {
        "exit_code": exit_code,
        "stdout": decode_output(stdout_bytes),
        "stderr": decode_output(stderr_bytes),
        "timed_out": timed_out,
        "output_limited": output_limited,
        "observed_outputs": sorted(observed_outputs),
    }

def _final_output_names(run_dir: Path) -> list[str]:
    """Track final CSV and timeline names only, excluding tool temporary files."""
    try:
        return [path.name for path in run_dir.iterdir()
                if path.suffix.lower() == ".csv" or path.name == "timeline.jsonl"]
    except OSError:
        return []

def _resolve_recmd_profile(profile: str) -> tuple[str, Path, str]:
    normalized_profile = str(profile or "dfir").strip().lower()
    batch_spec = RECMD_PROFILES.get(normalized_profile)
    if batch_spec is None:
        raise ValueError(f"profile must be one of: {', '.join(sorted(RECMD_PROFILES))}")
    batch_name, expected_batch_sha256 = batch_spec
    batch_path = (DEFAULT_RECMD_BATCH_DIR / batch_name).resolve()
    if not batch_path.is_relative_to(DEFAULT_RECMD_BATCH_DIR.resolve()) or not batch_path.is_file():
        raise ValueError(f"bundled RECmd profile is missing or unsafe: {batch_path}")
    actual_batch_sha256 = sha256_file(batch_path)
    if actual_batch_sha256.lower() != expected_batch_sha256.lower():
        raise ValueError(f"bundled RECmd profile SHA-256 mismatch: {batch_path.name}")
    return normalized_profile, batch_path, actual_batch_sha256

def _run_eztool_once(
    cfg: Config,
    descriptor: dict[str, Any],
    args: list[str],
    run_dir: Path,
    record_limit: int,
    selection: Any,
    column_path_rewrites: tuple[frozenset[str], tuple[tuple[str, str], ...]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    execution = run_static_tool(
        descriptor["path"],
        args,
        run_dir,
        cfg.static_timeout,
        output_limit=MAX_EZTOOL_OUTPUT_BYTES,
        pins=descriptor["pins"],
    )
    reader_kwargs: dict[str, Any] = {
        "time_budget_seconds": float(cfg.static_timeout),
        "observed_outputs": execution.get("observed_outputs", []),
    }
    if column_path_rewrites is not None:
        reader_kwargs["column_path_rewrites"] = column_path_rewrites
    parsed = read_csv_outputs(run_dir, record_limit, selection, **reader_kwargs)
    return execution, parsed

def _run_eztool_with_fallback(
    cfg: Config,
    descriptor: dict[str, Any],
    normalized: str,
    target: Path,
    batch_path: Path | None,
    record_limit: int,
    selection: Any,
    hive_copy: HiveCopy | None,
    public_source: str,
    all_run_dirs: list[Path],
    pending_run_dirs: list[Path],
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    logs_requested = bool(hive_copy.logs) if hive_copy is not None else False
    csv_rewrites = hive_csv_rewrites(hive_copy, public_source)
    run_dir = cfg.work_dir / ("eztool_" + uuid.uuid4().hex)
    all_run_dirs.append(run_dir)
    pending_run_dirs.append(run_dir)
    args = eztool_args(normalized, target, batch_path, run_dir, with_logs=logs_requested)
    execution, parsed = _run_eztool_once(
        cfg, descriptor, args, run_dir, record_limit, selection, csv_rewrites
    )
    if hive_copy is None or not logs_requested or not should_retry_hive_without_logs(execution, parsed, target):
        return execution, parsed, False
    if remove_private_dir(run_dir) is not None:
        raise OSError("Could not delete first-run CSV directory before hive fallback")
    pending_run_dirs.remove(run_dir)
    hive_copy.remove_copied_logs()
    fallback_run_dir = cfg.work_dir / ("eztool_" + uuid.uuid4().hex)
    all_run_dirs.append(fallback_run_dir)
    pending_run_dirs.append(fallback_run_dir)
    fallback_args = eztool_args(normalized, target, batch_path, fallback_run_dir, with_logs=False)
    execution, parsed = _run_eztool_once(
        cfg, descriptor, fallback_args, fallback_run_dir, record_limit, selection, csv_rewrites
    )
    return execution, parsed, True

def _validate_eztool_source(source: Path, normalized: str) -> str | None:
    if normalized == "evtx" and source.suffix.lower() != ".evtx":
        return f"artifact_type=evtx requires a .evtx file: {source}"
    if normalized == "prefetch" and source.suffix.lower() != ".pf":
        return f"artifact_type=prefetch requires a .pf file: {source}"
    if normalized == "amcache" and source.name.lower() != "amcache.hve":
        return f"artifact_type=amcache requires a file named Amcache.hve: {source}"
    return None

def _eztool_source_metadata(source: Path, normalized: str) -> tuple[dict[str, Any], dict[str, Any] | None]:
    try:
        source_size = source.stat().st_size
        source_digest_before = sha256_file(source)
    except OSError as exc:
        return {}, {"error": _bounded_text(f"could not hash the source artifact: {exc}") or ""}
    is_hive = normalized in ("registry", "amcache")
    hive_sequences: tuple[int, int] | None = None
    return {
        "source_size": source_size, "source_digest_before": source_digest_before,
        "is_hive": is_hive, "hive_sequences": hive_sequences,
        "hive_dirty": hive_sequences[0] != hive_sequences[1] if hive_sequences else None,
    }, None

def _prepare_eztool_request(
    cfg: Config,
    input_path: str,
    artifact_type: str,
    profile: str,
    max_records: int,
    record_offset: int,
    contains_any: list[str] | None,
    fields: list[str] | None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    try:
        source = validate_artifact_file(input_path, cfg)
        record_limit = validate_max_records(max_records)
        selection = validate_row_selection(record_offset, contains_any, fields)
        descriptor = eztool_descriptor(cfg, artifact_type)
    except (OSError, ValueError) as exc:
        return None, {"error": _bounded_text(str(exc)) or ""}
    normalized = descriptor["artifact_type"]
    name_error = _validate_eztool_source(source, normalized)
    if name_error is not None:
        return None, {"error": _bounded_text(name_error) or ""}
    integrity = verify_pins(descriptor["pins"])
    if integrity["status"] == "FAILED":
        return None, {"error": integrity["error"], "integrity": integrity}
    normalized_profile: str | None = None
    batch_path: Path | None = None
    actual_batch_sha256: str | None = None
    if normalized == "registry":
        try:
            normalized_profile, batch_path, actual_batch_sha256 = _resolve_recmd_profile(profile)
        except (OSError, ValueError) as exc:
            return None, {"error": _bounded_text(str(exc)) or ""}
    metadata, error = _eztool_source_metadata(source, normalized)
    if error is not None:
        return None, error
    return {
        "source": source, "record_limit": record_limit,
        "selection": selection, "descriptor": descriptor,
        "normalized": normalized, "integrity": integrity,
        "normalized_profile": normalized_profile,
        "batch_path": batch_path,
        "actual_batch_sha256": actual_batch_sha256,
        **metadata,
    }, None

def _finish_eztool_run(
    cfg: Config, req: dict[str, Any], hive_copy: HiveCopy | None,
    execution: dict[str, Any], parsed: dict[str, Any], logs_requested: bool,
    logs_fallback_skipped: bool,
) -> dict[str, Any]:
    source, descriptor, normalized = req["source"], req["descriptor"], req["normalized"]
    source_digest_after = sha256_file(source)
    missing_error = eztool_missing_output_error(
        cfg, descriptor["label"], execution, parsed, req["integrity"]
    )
    return (
        missing_error
        if missing_error is not None
        else build_eztool_success_response(
            cfg, ez_tested_version(descriptor["label"], descriptor["expected_sha256"]), normalized=normalized, normalized_profile=req["normalized_profile"],
            actual_batch_sha256=req["actual_batch_sha256"], descriptor=descriptor,
            integrity=req["integrity"], source=source, source_size=req["source_size"],
            source_digest_before=req["source_digest_before"],
            source_digest_after=source_digest_after, record_limit=req["record_limit"],
            execution=execution, parsed=parsed, is_hive=req["is_hive"], hive_copy=hive_copy,
            hive_sequences=req["hive_sequences"], hive_dirty=req["hive_dirty"],
            logs_requested=logs_requested, logs_fallback_skipped=logs_fallback_skipped,
        )
    )

def parse_windows_artifact_with_eztools_impl(
    cfg: Config,
    input_path: str,
    artifact_type: str,
    profile: str = "dfir",
    max_records: int = 500,
    record_offset: int = 0,
    contains_any: list[str] | None = None,
    fields: list[str] | None = None,
    *,
    public_source_path: str | None = None,
) -> dict[str, Any]:
    """Parse one allowlisted Windows artifact with a pinned EZ Tools backend."""
    req, error = _prepare_eztool_request(
        cfg, input_path, artifact_type, profile, max_records, record_offset, contains_any, fields
    )
    if error is not None or req is None:
        return error or {"error": "invalid EZ Tools request"}

    source: Path = req["source"]
    normalized: str = req["normalized"]
    descriptor: dict[str, Any] = req["descriptor"]
    is_hive: bool = req["is_hive"]
    hive_work_dir = cfg.work_dir / ("hive_copy_" + uuid.uuid4().hex) if is_hive else None
    public_source = public_source_path or str(source)
    hive_copy: HiveCopy | None = None
    all_run_dirs: list[Path] = []
    pending_run_dirs: list[Path] = []
    response: dict[str, Any] | None = None
    try:
        if is_hive:
            assert hive_work_dir is not None
            try:
                hive_copy = prepare_hive_copy(
                    source, cfg, artifact_type=normalized, work_dir=hive_work_dir, public_source=public_source
                )
            except (OSError, ValueError) as exc:
                response = {"error": f"could not prepare private hive copy: {exc}"}
        if hive_copy is not None and hive_copy.hive_copy_sha256 != req["source_digest_before"]:
            response = {"error": "the hive changed while it was being copied; parse it again"}
        if response is None and hive_copy is not None:
            try:
                sequences = registry_hive_sequence_numbers(hive_copy.hive_path)
                req["hive_sequences"] = sequences
                req["hive_dirty"] = sequences[0] != sequences[1] if sequences else None
            except OSError as exc:
                response = {"error": f"could not read the hive header: {exc}"}
        if response is None:
            target = hive_copy.hive_path if hive_copy is not None else source
            logs_requested = bool(hive_copy.logs) if hive_copy is not None else False
            execution, parsed, logs_fallback_skipped = _run_eztool_with_fallback(
                cfg, descriptor, normalized, target, req["batch_path"], req["record_limit"],
                req["selection"], hive_copy, public_source, all_run_dirs, pending_run_dirs,
            )
            response = _finish_eztool_run(
                cfg, req, hive_copy, execution, parsed, logs_requested, logs_fallback_skipped,
            )
    except Exception as exc:
        response = {"error": f"{descriptor['label']} execution failed: {exc}"}
    finally:
        _finalize_eztool_cleanup(
            response, hive_copy=hive_copy, hive_work_dir=hive_work_dir, normalized=normalized,
            public_source=public_source, all_run_dirs=all_run_dirs, pending_run_dirs=pending_run_dirs,
        )
    assert response is not None
    return response

def parse_archive_member_with_eztools_impl(
    cfg: Config,
    archive_path: str,
    member_path: str,
    artifact_type: str,
    profile: str = "dfir",
    max_records: int = 500,
    companion_member_paths: list[str] | None = None,
    record_offset: int = 0,
    contains_any: list[str] | None = None,
    fields: list[str] | None = None,
) -> dict[str, Any]:
    """Parse one exact ZIP member and optional hive transaction logs with EZ Tools."""
    try:
        record_limit = validate_max_records(max_records)
        validate_row_selection(record_offset, contains_any, fields)
        descriptor = eztool_descriptor(cfg, artifact_type)
        normalized_type = descriptor["artifact_type"]
        if companion_member_paths and normalized_type not in ("registry", "amcache"):
            raise ValueError(
                "companion_member_paths is supported only for artifact_type=registry or amcache."
            )
    except ValueError as exc:
        return {"error": _bounded_text(str(exc)) or ""}
    return run_archive_member_analysis_with_target_impl(
        cfg,
        archive_path,
        member_path,
        lambda member_cfg, extracted_path, public_target: parse_windows_artifact_with_eztools_impl(
            member_cfg,
            extracted_path,
            normalized_type,
            profile,
            record_limit,
            record_offset=record_offset,
            contains_any=contains_any,
            fields=fields,
            public_source_path=public_target,
        ),
        analysis_mode="offline_zip_member_windows_artifact_parser",
        coverage_type=normalized_type,
        companion_member_paths=companion_member_paths,
    )


def ez_analyzer_descriptor(
    path: Path,
    expected_sha256: str | None,
    bundled_sha256: str,
    label: str,
    version_args: list[str],
    tree_sha256: str | None = None,
) -> dict[str, Any]:
    descriptor = analyzer_descriptor(eztool_pins(label, path, expected_sha256, tree_sha256), version_args)
    descriptor["tested_build"] = (expected_sha256 or "").lower() == bundled_sha256.lower()
    descriptor["tested_version"] = BUNDLED_EZTOOLS_VERSIONS[label]
    return descriptor


def ez_tested_version(label: str, expected_sha256: str | None) -> str | None:
    """Return the tested version when the configured pin is the tested build, else None."""
    if (expected_sha256 or "").lower() == BUNDLED_EZTOOLS_SHA256[label].lower():
        return BUNDLED_EZTOOLS_VERSIONS[label]
    return None


def get_artifact_forensic_info_impl(cfg: Config) -> dict[str, Any]:
    hayabusa_integrity = integrity_status(cfg)
    hayabusa_version = None
    hayabusa_probe_exit = None
    if hayabusa_integrity["status"] == "SUCCESS":
        try:
            exit_code, stdout, stderr = run_hayabusa(
                cfg, ["help"], timeout=min(cfg.timeout, 30), pins=hayabusa_pins(cfg)
            )
            hayabusa_version = parse_hayabusa_version("\n".join((stdout, stderr)))
            hayabusa_probe_exit = exit_code
        except (OSError, subprocess.SubprocessError):
            pass
    package_dir = cfg.exe_path.parent
    analyzers = {
        "hayabusa": {
            "optional": False,
            "available": hayabusa_integrity["status"] == "SUCCESS",
            "integrity": hayabusa_integrity,
            "version": hayabusa_version,
            "probe_exit_code": hayabusa_probe_exit,
            "package_files": {
                "encoded_rules_yml": (package_dir / "encoded_rules.yml").is_file(),
                "rules_config_files_txt": (package_dir / "rules_config_files.txt").is_file(),
            },
        },
        "capa": analyzer_descriptor(capa_pins(cfg), ["--version"]),
        "yara": analyzer_descriptor(yara_pins(cfg, "yara"), ["--version"], optional=True),
        "yara_x": analyzer_descriptor(yara_pins(cfg, "yara_x"), ["--version"], optional=True),
        "evtxecmd": ez_analyzer_descriptor(
            cfg.evtxecmd_exe_path,
            cfg.evtxecmd_expected_sha256,
            BUNDLED_EVTXECMD_SHA256,
            "EvtxECmd",
            ["--version"],
            cfg.evtxecmd_expected_tree_sha256,
        ),
        "pecmd": ez_analyzer_descriptor(
            cfg.pecmd_exe_path,
            cfg.pecmd_expected_sha256,
            BUNDLED_PECMD_SHA256,
            "PECmd",
            ["--version"],
            cfg.pecmd_expected_tree_sha256,
        ),
        "amcacheparser": ez_analyzer_descriptor(
            cfg.amcacheparser_exe_path,
            cfg.amcacheparser_expected_sha256,
            BUNDLED_AMCACHEPARSER_SHA256,
            "AmcacheParser",
            ["--version"],
            cfg.amcacheparser_expected_tree_sha256,
        ),
        "recmd": ez_analyzer_descriptor(
            cfg.recmd_exe_path,
            cfg.recmd_expected_sha256,
            BUNDLED_RECMD_SHA256,
            "RECmd",
            ["--version"],
            cfg.recmd_expected_tree_sha256,
        ),
        "mftecmd": ez_analyzer_descriptor(
            cfg.mftecmd_exe_path,
            cfg.mftecmd_expected_sha256,
            BUNDLED_MFTECMD_SHA256,
            "MFTECmd",
            ["--version"],
            cfg.mftecmd_expected_tree_sha256,
        ),
    }
    unavailable_required = [
        name for name, row in analyzers.items() if not row["optional"] and not row["available"]
    ]
    if not analyzers["yara"]["available"] and not analyzers["yara_x"]["available"]:
        unavailable_required.append("yara_or_yara_x")
    warnings = [f"Required analyzer unavailable: {name}." for name in unavailable_required]
    return {
        "schema_version": "1.0",
        "status": "DEGRADED" if warnings else "SUCCESS",
        "collected_at_utc": utc_now(),
        "analysis_mode": "offline_artifacts_only",
        "tool_name": "artifact-forensic",
        "tool_version": "1.5.0",
        "analyzers": analyzers,
        "evidence_roots": [str(root) for root in cfg.evidence_roots],
        "yara_rule_roots": [str(root) for root in cfg.rule_roots],
        "limits": {
            "max_records": MAX_RECORDS_LIMIT,
            "hayabusa_timeout_seconds": cfg.timeout,
            "static_timeout_seconds": cfg.static_timeout,
            "max_artifact_file_bytes": cfg.max_file_bytes,
            "max_archive_bytes": cfg.max_archive_bytes,
            "max_archive_member_bytes": cfg.max_archive_member_bytes,
            "max_archive_members": MAX_ARCHIVE_MEMBERS,
            "max_archive_compression_ratio": MAX_ARCHIVE_COMPRESSION_RATIO,
            "max_archive_companion_members": MAX_ARCHIVE_COMPANION_MEMBERS,
            "archive_coverage_types": list(ARCHIVE_COVERAGE_TYPES),
            "max_static_output_bytes": MAX_STATIC_OUTPUT_BYTES,
            "max_eztool_output_bytes": MAX_EZTOOL_OUTPUT_BYTES,
            "max_response_list_chars": MAX_RESPONSE_LIST_CHARS,
            "max_rule_files": MAX_RULE_FILES,
            "max_inventory_files": MAX_INVENTORY_FILES,
            "max_inventory_hash_bytes": MAX_INVENTORY_HASH_BYTES,
            "max_file_strings": MAX_FILE_STRINGS,
            "max_hash_manifest_entries": MAX_HASH_MANIFEST_ENTRIES,
            "max_hash_manifest_bytes": MAX_HASH_MANIFEST_BYTES,
            "max_hash_verification_bytes": MAX_HASH_VERIFICATION_BYTES,
            "eztool_artifact_types": list(EZTOOL_ARTIFACT_TYPES),
            "recmd_profiles": sorted(RECMD_PROFILES),
            "live_analysis_exposed": False,
            "sample_execution_exposed": False,
        },
        "warnings": warnings,
        "note": "; ".join(warnings) if warnings else None,
        "provenance": {
            "tool_name": "artifact-forensic",
            "tool_version": "1.5.0",
            "evidence_digest": None,
            "source_folder": str(PROJECT_ROOT / "External Tools"),
            "analyzed_copy": None,
        },
    }


def analyze_evtx_with_hayabusa_impl(
    cfg: Config,
    input_path: str,
    min_level: str = "medium",
    max_records: int = 500,
    record_offset: int = 0,
    contains_any: list[str] | None = None,
    fields: list[str] | None = None,
) -> dict[str, Any]:
    try:
        source, source_kind = validate_input_path(input_path, cfg)
        level = validate_min_level(min_level)
        record_limit = validate_max_records(max_records)
        selection = validate_row_selection(record_offset, contains_any, fields)
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}

    source_digest_before = sha256_file(source) if source_kind == "file" else None

    integrity = integrity_status(cfg)
    if integrity["status"] == "FAILED":
        return {"error": integrity["error"], "integrity": integrity}

    run_dir = cfg.work_dir / ("run_" + uuid.uuid4().hex)
    output_path = run_dir / "timeline.jsonl"
    try:
        input_flag = "-f" if source_kind == "file" else "-d"
        args = [
            "json-timeline",
            input_flag,
            str(source),
            "-L",
            "-o",
            str(output_path),
            "-w",
            "-q",
            # No error logs: they would be written next to hayabusa.exe, outside
            # run_dir, so neither the output limit nor the cleanup would cover them.
            "-Q",
            "-N",
            "-K",
            "-O",
            "-C",
            "-m",
            level,
            "-p",
            "standard",
            "-A",
        ]
        observed_outputs: list[str] = []
        exit_code, stdout, stderr = run_hayabusa(
            cfg, args, run_dir=run_dir, pins=hayabusa_pins(cfg), observed_outputs=observed_outputs
        )
        if not output_path.is_file():
            detail = (stderr or stdout).strip()[:4000]
            if exit_code == 0 or output_path.name in observed_outputs:
                state = "removed" if output_path.name in observed_outputs else "missing"
                missing = [{"name": output_path.name, "state": state}]
                return {
                    "error": output_blocked_message("Hayabusa", missing, cfg.work_dir),
                    "output_blocked": missing,
                }
            return {
                "error": "Hayabusa did not produce the expected JSONL output.",
                "details": detail or f"exit code: {exit_code}",
                "provenance": {
                    "tool_name": "Hayabusa",
                    "tool_version": None,
                    "evidence_digest": source_digest_before,
                    "source_folder": str(source),
                    "analyzed_copy": False,
                    "exit_code": exit_code,
                    "analyzer_sha256": integrity["sha256"],
                },
            }

        parsed = read_jsonl(output_path, record_limit, selection, observed=True)
        source_digest_after = sha256_file(source) if source_kind == "file" else None
        warnings: list[str] = []
        if exit_code != 0:
            warnings.append(f"Hayabusa returned non-zero exit code {exit_code}.")
        if parsed["parse_errors"]:
            warnings.append("One or more JSONL rows could not be parsed.")
        warnings.extend(paging_warnings(parsed, record_limit))
        if not parsed["rule_title_count_complete"]:
            bound = "at least " if parsed["untracked_rule_title_rows"] else ""
            severe = (
                "every high or critical title"
                if parsed["severe_rule_titles_complete"]
                else "only some high or critical titles"
            )
            warnings.append(
                f"rule_title_counts lists {len(parsed['rule_title_counts'])} of {bound}"
                f"{parsed['distinct_rule_title_count']} rule titles, including {severe}; "
                "narrow the request with contains_any to count the rest."
            )
        if source_kind == "file" and source_digest_after != source_digest_before:
            warnings.append("The source EVTX changed during Hayabusa analysis.")
        return {
            "schema_version": "1.0",
            "status": "DEGRADED" if warnings else "SUCCESS",
            "collected_at_utc": utc_now(),
            "analysis_mode": "offline_evtx_only",
            "input": {
                "path": str(source),
                "kind": source_kind,
                "sha256_before": source_digest_before,
                "sha256_after": source_digest_after,
            },
            "minimum_rule_level": level,
            **parsed,
            "warnings": warnings,
            "note": "; ".join(warnings) if warnings else None,
            "disclaimer": (
                "Hayabusa rule matches are bounded investigation leads, not a malicious verdict. "
                "The calling AI agent must correlate them with other evidence and limitations."
            ),
            "provenance": {
                "tool_name": "Hayabusa",
                "tool_version": None,
                "evidence_digest": source_digest_before,
                "source_folder": str(source),
                "analyzed_copy": False,
                "exit_code": exit_code,
                "analyzer_sha256": integrity["sha256"],
                "output_format": "jsonl",
                "profile": "standard",
                "rule_channel_filter": "disabled",
            },
        }
    except subprocess.TimeoutExpired:
        return {"error": f"Hayabusa exceeded the configured timeout of {cfg.timeout} seconds."}
    except HayabusaOutputLimitError as exc:
        return {
            "error": str(exc),
            "details": "Raise min_level or analyze fewer EVTX files per call.",
        }
    except OutputBlockedError as exc:
        return {
            "error": output_blocked_message("Hayabusa", [exc.blocked], cfg.work_dir),
            "output_blocked": [exc.blocked],
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {"error": f"Hayabusa execution failed: {exc}"}
    finally:
        if run_dir.exists():
            shutil.rmtree(run_dir, ignore_errors=True)


def analyze_file_with_capa_impl(
    cfg: Config,
    input_path: str,
    max_capabilities: int = 200,
) -> dict[str, Any]:
    try:
        source = validate_artifact_file(input_path, cfg)
        capability_limit = validate_bounded_count(
            max_capabilities,
            name="max_capabilities",
            maximum=MAX_CAPABILITIES_LIMIT,
        )
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}

    integrity = verify_pins(capa_pins(cfg))
    if integrity["status"] == "FAILED":
        return {"error": integrity["error"], "integrity": integrity}

    source_digest_before = sha256_file(source)
    run_dir = cfg.work_dir / ("capa_" + uuid.uuid4().hex)
    try:
        execution = run_static_tool(
            cfg.capa_exe_path,
            ["-j", "--color", "never", str(source)],
            run_dir,
            cfg.static_timeout,
            pins=capa_pins(cfg),
        )
        if execution["timed_out"]:
            return {"error": f"capa exceeded the configured timeout of {cfg.static_timeout} seconds."}
        if execution["output_limited"]:
            return {
                "error": f"capa output exceeded the {MAX_STATIC_OUTPUT_BYTES}-byte safety limit.",
                "details": _bounded_text(execution.get("stderr")),
            }
        try:
            document = json.loads(execution["stdout"])
        except (TypeError, json.JSONDecodeError) as exc:
            return {
                "error": f"capa did not return valid JSON: {exc}",
                "details": _bounded_text(execution.get("stderr") or execution.get("stdout")),
            }
        if not isinstance(document, dict):
            return {"error": "capa JSON result is not an object."}
        try:
            shaped = shape_capa_document(document, capability_limit)
        except ValueError as exc:
            return {"error": str(exc)}

        source_digest_after = sha256_file(source)
        warnings: list[str] = []
        if execution["exit_code"] != 0:
            warnings.append(f"capa returned non-zero exit code {execution['exit_code']}.")
        stderr = str(execution.get("stderr") or "").strip()
        if stderr:
            warnings.append("capa wrote to stderr; its text is in data.tool_stderr.")
        if source_digest_after != source_digest_before:
            warnings.append("The input file changed while capa was analyzing it.")
        if shaped["truncated"]:
            warnings.append("The returned capa capability list was truncated by max_capabilities.")
        tool_version = (
            BUNDLED_CAPA_VERSION
            if integrity.get("sha256", "").lower() == BUNDLED_CAPA_SHA256
            else None
        )
        return {
            "schema_version": "1.0",
            "status": "DEGRADED" if warnings else "SUCCESS",
            "collected_at_utc": utc_now(),
            "analysis_mode": "static_file_capability_inference",
            "input": {
                "path": str(source),
                "size_bytes": source.stat().st_size,
                "sha256_before": source_digest_before,
                "sha256_after": source_digest_after,
            },
            **shaped,
            "warnings": warnings,
            "note": "; ".join(warnings) if warnings else None,
            "tool_stderr": _bounded_text(stderr) if stderr else None,
            "disclaimer": (
                "capa matches describe inferred program capabilities and limitations, not a malicious "
                "verdict. Packed or unsupported files can produce incomplete or misleading results."
            ),
            "provenance": {
                "tool_name": "capa",
                "tool_version": tool_version,
                "evidence_digest": source_digest_before,
                "source_folder": str(source.parent),
                "analyzed_copy": False,
                "exit_code": execution["exit_code"],
                "analyzer_sha256": integrity["sha256"],
                "output_format": "json",
            },
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {"error": f"capa execution failed: {exc}"}
    finally:
        if run_dir.exists():
            shutil.rmtree(run_dir, ignore_errors=True)


def scan_file_with_yara_impl(
    cfg: Config,
    input_path: str,
    rules_path: str,
    backend: str = "auto",
    max_matches: int = 200,
) -> dict[str, Any]:
    try:
        source = validate_artifact_file(input_path, cfg)
        rule_files = validate_rule_files(rules_path, cfg)
        match_limit = validate_bounded_count(
            max_matches,
            name="max_matches",
            maximum=MAX_YARA_MATCHES_LIMIT,
        )
        backend_name, executable, integrity = select_yara_backend(cfg, backend)
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}

    source_digest_before = sha256_file(source)
    rule_digest = digest_rule_set(rule_files)
    run_dir = cfg.work_dir / ("yara_" + uuid.uuid4().hex)
    try:
        if backend_name == "yara_x":
            args = [
                "scan",
                "--output-format",
                "json",
                "--print-meta",
                "--print-tags",
                "--print-namespace",
                "--disable-console-logs",
                "--no-mmap",
                "--threads",
                "1",
                "--timeout",
                str(cfg.static_timeout),
                *[str(path) for path in rule_files],
                str(source),
            ]
        else:
            args = [
                "-N",
                "-q",
                "-a",
                str(cfg.static_timeout),
                "-l",
                str(match_limit),
                "-m",
                "-g",
                "-e",
                *[str(path) for path in rule_files],
                str(source),
            ]
        execution = run_static_tool(
            executable, args, run_dir, cfg.static_timeout + 10, pins=yara_pins(cfg, backend_name)
        )
        if execution["timed_out"]:
            return {
                "error": f"{backend_name} exceeded the configured timeout of {cfg.static_timeout} seconds."
            }
        if execution["output_limited"]:
            return {
                "error": f"{backend_name} output exceeded the {MAX_STATIC_OUTPUT_BYTES}-byte safety limit.",
                "details": _bounded_text(execution.get("stderr")),
            }

        if backend_name == "yara_x":
            stdout = str(execution.get("stdout") or "").strip()
            try:
                raw_document = json.loads(stdout) if stdout else {"rules": []}
            except json.JSONDecodeError as exc:
                return {
                    "error": f"YARA-X did not return valid JSON: {exc}",
                    "details": _bounded_text(execution.get("stderr") or stdout),
                }
            shaped = shape_yarax_document(raw_document, match_limit)
        else:
            lines = [line.strip() for line in str(execution.get("stdout") or "").splitlines() if line.strip()]
            shaped = {
                "match_count": len(lines),
                "returned_match_count": min(len(lines), match_limit),
                "matches": [
                    {"raw_match_line": _bounded_text(line, MAX_RAW_MATCH_LINE)}
                    for line in lines[:match_limit]
                ],
                "truncated": len(lines) > match_limit,
            }

        source_digest_after = sha256_file(source)
        warnings: list[str] = []
        if execution["exit_code"] != 0:
            warnings.append(f"{backend_name} returned non-zero exit code {execution['exit_code']}.")
        stderr = str(execution.get("stderr") or "").strip()
        if stderr:
            warnings.append(f"{backend_name} wrote to stderr; its text is in data.tool_stderr.")
        if source_digest_after != source_digest_before:
            warnings.append("The input file changed during the YARA scan.")
        if shaped["truncated"]:
            warnings.append("The returned YARA match list was truncated by max_matches.")
        tool_version = None
        if backend_name == "yara" and integrity.get("sha256", "").lower() == BUNDLED_YARA_SHA256:
            tool_version = BUNDLED_YARA_VERSION
        if backend_name == "yara_x" and integrity.get("sha256", "").lower() == BUNDLED_YARAX_SHA256:
            tool_version = BUNDLED_YARAX_VERSION
        return {
            "schema_version": "1.0",
            "status": "DEGRADED" if warnings else "SUCCESS",
            "collected_at_utc": utc_now(),
            "analysis_mode": "explicit_file_rule_scan",
            "backend": backend_name,
            "input": {
                "path": str(source),
                "size_bytes": source.stat().st_size,
                "sha256_before": source_digest_before,
                "sha256_after": source_digest_after,
            },
            "rules": {
                "requested_path": str(_resolve(rules_path)),
                "file_count": len(rule_files),
                "sha256": rule_digest,
            },
            **shaped,
            "warnings": warnings,
            "note": "; ".join(warnings) if warnings else None,
            "tool_stderr": _bounded_text(stderr) if stderr else None,
            "disclaimer": (
                "YARA rule matches are rule-defined investigation leads, not a malicious verdict. "
                "Rule quality, scope, version, and false-positive behavior must be reviewed."
            ),
            "provenance": {
                "tool_name": "YARA-X" if backend_name == "yara_x" else "YARA",
                "tool_version": tool_version,
                "evidence_digest": source_digest_before,
                "source_folder": str(source.parent),
                "analyzed_copy": False,
                "exit_code": execution["exit_code"],
                "analyzer_sha256": integrity["sha256"],
                "rule_set_digest": rule_digest,
                "output_format": "json" if backend_name == "yara_x" else "bounded_text",
            },
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {"error": f"{backend_name} execution failed: {exc}"}
    finally:
        if run_dir.exists():
            shutil.rmtree(run_dir, ignore_errors=True)


def analyze_evtx_archive_member_with_hayabusa_impl(
    cfg: Config,
    archive_path: str,
    member_path: str,
    min_level: str = "medium",
    max_records: int = 500,
    record_offset: int = 0,
    contains_any: list[str] | None = None,
    fields: list[str] | None = None,
) -> dict[str, Any]:
    """Run Hayabusa against one exact EVTX member from a private copy."""
    try:
        validate_row_selection(record_offset, contains_any, fields)
    except ValueError as exc:
        return {"error": str(exc)}
    return run_archive_member_analysis_impl(
        cfg,
        archive_path,
        member_path,
        lambda member_cfg, extracted_path: analyze_evtx_with_hayabusa_impl(
            member_cfg,
            extracted_path,
            min_level,
            max_records,
            record_offset,
            contains_any,
            fields,
        ),
        analysis_mode="offline_zip_member_evtx_hayabusa",
        coverage_type="evtx",
    )


def analyze_archive_member_with_capa_impl(
    cfg: Config,
    archive_path: str,
    member_path: str,
    max_capabilities: int = 200,
) -> dict[str, Any]:
    """Run capa against one exact file member from a private copy."""
    return run_archive_member_analysis_impl(
        cfg,
        archive_path,
        member_path,
        lambda member_cfg, extracted_path: analyze_file_with_capa_impl(
            member_cfg,
            extracted_path,
            max_capabilities,
        ),
        analysis_mode="offline_zip_member_static_capability_inference",
        coverage_type="executable",
    )


def scan_archive_member_with_yara_impl(
    cfg: Config,
    archive_path: str,
    member_path: str,
    rules_path: str,
    backend: str = "auto",
    max_matches: int = 200,
) -> dict[str, Any]:
    """Run an allowlisted YARA ruleset against one exact private member copy."""
    return run_archive_member_analysis_impl(
        cfg,
        archive_path,
        member_path,
        lambda member_cfg, extracted_path: scan_file_with_yara_impl(
            member_cfg,
            extracted_path,
            rules_path,
            backend,
            max_matches,
        ),
        analysis_mode="offline_zip_member_rule_scan",
        coverage_type="file",
    )


def artifact_response(
    response_format: str,
    tool_name: str,
    data: Any,
    target_type: str,
    target_identifier: str,
) -> Any:
    return format_tool_response(
        response_format,
        tool=f"artifact-forensic/{tool_name}",
        target_type=target_type,
        target_identifier=target_identifier,
        data=data,
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def get_artifact_forensic_info(
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Report offline analyzer integrity, version, roots, and safety limits."""
    data = get_artifact_forensic_info_impl(CONFIG)
    return artifact_response(
        response_format,
        "get_artifact_forensic_info",
        data,
        "project_contract",
        "artifact-forensic",
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def inventory_evidence_path(
    input_path: str,
    recursive: bool = True,
    include_sha256: bool = True,
    max_files: int = 1000,
    file_offset: int = 0,
    name_contains_any: list[str] | None = None,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Inventory and optionally hash one allowlisted evidence file or folder.

    Counts cover every discovered file. Narrow the returned list with name_contains_any
    and page it with file_offset (next_file_offset); a long list is also trimmed to fit
    the client's result size.
    """
    data = fit_files(
        inventory_evidence_path_impl(
            CONFIG,
            input_path,
            recursive,
            include_sha256,
            max_files,
            file_offset,
            name_contains_any,
        )
    )
    try:
        # Only a path inside the roots is looked at, so a refused path cannot be
        # used to learn whether a file exists elsewhere on the host.
        resolved = resolve_untrusted(input_path, CONFIG.evidence_roots)
        inside = is_under_roots(resolved, CONFIG.evidence_roots)
        target_type = "artifact_file" if inside and resolved.is_file() else "artifact_folder"
    except (OSError, ValueError):
        # The impl already reported the invalid path; only the target label is unknown.
        target_type = "artifact_folder"
    return artifact_response(
        response_format,
        "inventory_evidence_path",
        data,
        target_type,
        input_path,
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def inventory_archive_members(
    archive_path: str,
    max_members: int = 1000,
    include_sha256: bool = True,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
    member_offset: int = 0,
    name_contains_any: list[str] | None = None,
    candidate_type: str | None = None,
) -> Any:
    """Inventory one allowlisted ZIP without extracting member contents.

    Returns bounded member metadata and name-based candidate artifact types.
    Unsafe, encrypted, duplicate, or oversized entries remain non-executable
    metadata and are never extracted by this tool. Counts and coverage always
    describe the whole archive. The member list can be narrowed with
    name_contains_any (case-insensitive substrings of the member path) and
    candidate_type (for example prefetch or ntfs), and paged with member_offset;
    matched_member_count and next_member_offset say how to request the next page.
    """
    data = inventory_archive_members_impl(
        CONFIG,
        archive_path,
        max_members,
        include_sha256,
        member_offset=member_offset,
        name_contains_any=name_contains_any,
        candidate_type=candidate_type,
    )
    return artifact_response(
        response_format,
        "inventory_archive_members",
        fit_members(data),
        "artifact_archive",
        archive_path,
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def inspect_binary_file(
    input_path: str,
    include_strings: bool = True,
    max_strings: int = 100,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Inspect one allowlisted file without executing it.

    Returns MD5/SHA-1/SHA-256, whole-file entropy, format identification,
    bounded ASCII/UTF-16 strings, and PE header/section/overlay observations
    when applicable. Structural observations and timestamps are not verdicts.
    """
    data = inspect_binary_file_impl(CONFIG, input_path, include_strings, max_strings)
    return artifact_response(
        response_format,
        "inspect_binary_file",
        data,
        "artifact_file",
        input_path,
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def inspect_archive_member_binary(
    archive_path: str,
    member_path: str,
    include_strings: bool = True,
    max_strings: int = 100,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Inspect one exact ZIP member from a private copy without execution; cleanup is reported.

    private_cleanup_complete appears in returned data after private directories exist;
    it covers hive copies, parser output, and (for ZIP tools) ZIP extraction directories.
    False means a private copy may remain; warnings name it without exposing its path.
    The field is absent on validation errors before any private directory exists.
    """
    data = inspect_archive_member_binary_impl(
        CONFIG,
        archive_path,
        member_path,
        include_strings,
        max_strings,
    )
    return artifact_response(
        response_format,
        "inspect_archive_member_binary",
        data,
        "archive_member",
        f"{archive_path}::{member_path}",
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def verify_sha256_manifest(
    manifest_path: str,
    max_entries: int = 500,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Verify an allowlisted .sha256/sha256sum manifest without writing evidence.

    Relative targets resolve from the manifest folder. Absolute and relative
    targets must remain under configured evidence roots; symlinks and path
    traversal are rejected. A match proves byte identity only, not provenance.
    """
    data = verify_sha256_manifest_impl(CONFIG, manifest_path, max_entries)
    return artifact_response(
        response_format,
        "verify_sha256_manifest",
        data,
        "hash_manifest",
        manifest_path,
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def parse_windows_artifact_with_eztools(
    input_path: str,
    artifact_type: str,
    profile: str = "dfir",
    max_records: int = 500,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
    record_offset: int = 0,
    contains_any: list[str] | None = None,
    fields: list[str] | None = None,
) -> Any:
    """Parse one allowlisted EVTX, Prefetch, Amcache, Registry, or NTFS artifact.

    artifact_type is one of evtx, prefetch, amcache, registry, or ntfs. Registry
    parsing uses a fixed bundled RECmd profile: dfir, registry_aseps,
    system_aseps, software_aseps, or user_activity. Source artifacts are never
    executed or modified; bounded derived CSV output is scheduled for cleanup before return.
    Registry hives and Amcache.hve are parsed from a private copy (under a
    fixed neutral name), along with any vetted same-directory
    <hive>.LOG1/<hive>.LOG2 files (case-insensitive match, plain regular non-empty
    non-link non-hard-link files within the file-size limit, verified by SHA-256).
    With vetted logs, the parser runs without --nl
    (registry_transaction_logs_requested=true) and falls back to the hive copy alone
    with --nl (DEGRADED) if the first run prints the bad-signature line in its preamble or writes no CSV;
    never after timeout, output limit, or blocked output. registry_transaction_logs_applied
    confirms replay only from the anchored parser preamble,
    registry_hive_dirty reports whether the hive header's two sequence numbers
    differ, provenance.analyzed_copy_sha256 records the private hive copy SHA-256,
    and input.transaction_logs / provenance.transaction_logs record each log's
    path, size, and SHA-256. A dirty hive without confirmed replay is DEGRADED,
    since rows may miss the most recent writes. Work-directory ACLs must exclude other users.
    Windows final-path checks fail closed without drive letters or on provider API failure.
    private_cleanup_complete appears in returned data after private directories exist;
    it covers hive copies, parser output, and (for ZIP tools) ZIP extraction directories.
    False means a private copy may remain; warnings name it without exposing its path.
    The field is absent on validation errors before any private directory exists.
    Paging and filtering: record_offset skips that many matching rows; contains_any keeps
    rows holding any of up to 10 strings (case-insensitive); fields keeps only the named
    columns. The response's matched_record_count and next_record_offset say how to
    request the next page.
    """
    data = parse_windows_artifact_with_eztools_impl(
        CONFIG,
        input_path,
        artifact_type,
        profile,
        max_records,
        record_offset=record_offset,
        contains_any=contains_any,
        fields=fields,
    )
    return artifact_response(
        response_format,
        "parse_windows_artifact_with_eztools",
        fit_records(data),
        "artifact_file",
        input_path,
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def parse_archive_member_with_eztools(
    archive_path: str,
    member_path: str,
    artifact_type: str,
    profile: str = "dfir",
    max_records: int = 500,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
    companion_member_paths: list[str] | None = None,
    record_offset: int = 0,
    contains_any: list[str] | None = None,
    fields: list[str] | None = None,
) -> Any:
    """Parse one exact Windows artifact member from an allowlisted ZIP.

    The selected member is validated against traversal, symlink, encryption,
    duplicate-name, size, and compression-ratio limits, streamed to an internal
    temporary copy, parsed with the pinned EZ Tools backend, and cleaned up before
    return when possible. The source ZIP is hashed before and after and is never modified.
    artifact_type and Registry profile semantics match
    parse_windows_artifact_with_eztools. For Registry hives and Amcache.hve,
    companion_member_paths may contain only the same-directory hive.LOG1 and
    hive.LOG2 members; non-empty vetted companions are passed to the parser without
    --nl (empty companions are ignored) and recorded in input.transaction_logs and
    provenance.transaction_logs with <zip>::<member> paths, alongside
    provenance.analyzed_copy_sha256. Fallback uses --nl (DEGRADED) only for a preamble bad-signature line or no CSV,
    never after timeout, output limit, or blocked output. registry_transaction_logs_applied reports whether replay
    was confirmed from the anchored parser preamble; a dirty hive without
    confirmed replay is DEGRADED, since rows may miss the most recent writes.
    private_cleanup_complete appears in returned data after private directories exist;
    it covers hive copies, parser output, and (for ZIP tools) ZIP extraction directories.
    False means a private copy may remain; warnings name it without exposing its path.
    The field is absent on validation errors before any private directory exists.
    Paging and filtering: record_offset skips that many matching rows; contains_any keeps
    rows holding any of up to 10 strings (case-insensitive); fields keeps only the named
    columns. The response's matched_record_count and next_record_offset say how to
    request the next page.
    """
    data = parse_archive_member_with_eztools_impl(
        CONFIG,
        archive_path,
        member_path,
        artifact_type,
        profile,
        max_records,
        companion_member_paths,
        record_offset=record_offset,
        contains_any=contains_any,
        fields=fields,
    )
    return artifact_response(
        response_format,
        "parse_archive_member_with_eztools",
        fit_records(data),
        "archive_member",
        f"{archive_path}::{member_path}",
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def analyze_evtx_with_hayabusa(
    input_path: str,
    min_level: str = "medium",
    max_records: int = 500,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
    record_offset: int = 0,
    contains_any: list[str] | None = None,
    fields: list[str] | None = None,
) -> Any:
    """Analyze an allowlisted offline EVTX file/folder and return bounded leads.

    Paging and filtering: record_offset skips that many matching rows; contains_any keeps
    rows holding any of up to 10 strings (case-insensitive); fields keeps only the named
    top-level keys. The response's matched_record_count and next_record_offset say how to
    request the next page.
    """
    data = analyze_evtx_with_hayabusa_impl(
        CONFIG,
        input_path,
        min_level,
        max_records,
        record_offset,
        contains_any,
        fields,
    )
    target_type = "artifact_file" if str(input_path).lower().endswith(".evtx") else "artifact_folder"
    return artifact_response(
        response_format,
        "analyze_evtx_with_hayabusa",
        fit_records(data),
        target_type,
        input_path,
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def analyze_evtx_archive_member_with_hayabusa(
    archive_path: str,
    member_path: str,
    min_level: str = "medium",
    max_records: int = 500,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
    record_offset: int = 0,
    contains_any: list[str] | None = None,
    fields: list[str] | None = None,
) -> Any:
    """Analyze one exact EVTX ZIP member through a private copy with reported cleanup.

    private_cleanup_complete appears in returned data after private directories exist;
    it covers hive copies, parser output, and (for ZIP tools) ZIP extraction directories.
    False means a private copy may remain; warnings name it without exposing its path.
    The field is absent on validation errors before any private directory exists.
    Paging and filtering: record_offset skips that many matching rows; contains_any keeps
    rows holding any of up to 10 strings (case-insensitive); fields keeps only the named
    top-level keys. The response's matched_record_count and next_record_offset say how to
    request the next page.
    """
    data = analyze_evtx_archive_member_with_hayabusa_impl(
        CONFIG,
        archive_path,
        member_path,
        min_level,
        max_records,
        record_offset,
        contains_any,
        fields,
    )
    return artifact_response(
        response_format,
        "analyze_evtx_archive_member_with_hayabusa",
        fit_records(data),
        "archive_member",
        f"{archive_path}::{member_path}",
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def analyze_file_with_capa(
    input_path: str,
    max_capabilities: int = 200,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Infer bounded static capabilities from one allowlisted file using capa."""
    data = analyze_file_with_capa_impl(CONFIG, input_path, max_capabilities)
    return artifact_response(
        response_format,
        "analyze_file_with_capa",
        data,
        "artifact_file",
        input_path,
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def analyze_archive_member_with_capa(
    archive_path: str,
    member_path: str,
    max_capabilities: int = 200,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Infer static capabilities from one exact ZIP member private copy.

    private_cleanup_complete appears in returned data after private directories exist;
    it covers hive copies, parser output, and (for ZIP tools) ZIP extraction directories.
    False means a private copy may remain; warnings name it without exposing its path.
    The field is absent on validation errors before any private directory exists.
    """
    data = analyze_archive_member_with_capa_impl(
        CONFIG,
        archive_path,
        member_path,
        max_capabilities,
    )
    return artifact_response(
        response_format,
        "analyze_archive_member_with_capa",
        data,
        "archive_member",
        f"{archive_path}::{member_path}",
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def scan_file_with_yara(
    input_path: str,
    rules_path: str,
    backend: str = "auto",
    max_matches: int = 200,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Scan one allowlisted file with allowlisted YARA rules and a verified backend."""
    data = scan_file_with_yara_impl(
        CONFIG,
        input_path,
        rules_path,
        backend,
        max_matches,
    )
    return artifact_response(
        response_format,
        "scan_file_with_yara",
        data,
        "artifact_file",
        input_path,
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def scan_archive_member_with_yara(
    archive_path: str,
    member_path: str,
    rules_path: str,
    backend: str = "auto",
    max_matches: int = 200,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Scan one exact ZIP member private copy with allowlisted YARA rules.

    private_cleanup_complete appears in returned data after private directories exist;
    it covers hive copies, parser output, and (for ZIP tools) ZIP extraction directories.
    False means a private copy may remain; warnings name it without exposing its path.
    The field is absent on validation errors before any private directory exists.
    """
    data = scan_archive_member_with_yara_impl(
        CONFIG,
        archive_path,
        member_path,
        rules_path,
        backend,
        max_matches,
    )
    return artifact_response(
        response_format,
        "scan_archive_member_with_yara",
        data,
        "archive_member",
        f"{archive_path}::{member_path}",
    )


if __name__ == "__main__":
    mcp.run()

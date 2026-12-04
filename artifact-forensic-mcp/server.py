"""Read-only offline artifact analysis MCP server.

This server wraps bundled offline analyzers (Hayabusa, capa, and YARA) behind
one evidence-root allowlist. It never executes a sample or invokes Hayabusa's
live-analysis mode. Tool matches are returned as investigation leads rather
than security verdicts.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import csv
import hashlib
import json
import math
import os
from pathlib import Path
from pathlib import PurePosixPath
import re
import shutil
import struct
import subprocess
import sys
import time
import uuid
import zipfile
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP


PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from myirteam_common.evidence import EVIDENCE_RESPONSE_FORMAT, format_tool_response
from myirteam_common.annotations import OFFLINE_READ_ONLY_ANNOTATIONS
from myirteam_common.ledger import EvidenceLedger, audited

LEDGER = EvidenceLedger("artifact-forensic")


SERVER_INSTRUCTIONS = (
    "MyIRTeam artifact-forensic reads only allowlisted offline artifacts and safe ZIP "
    "members; it never executes samples and returns leads rather than verdicts. Use "
    "it after myirteam-core resolves a workflow. Evidence Envelope v1 is the default. "
    "Never bypass MCP with Shell, PowerShell, Python, extraction scripts, or direct CLIs."
)
mcp = FastMCP("artifact-forensic", instructions=SERVER_INSTRUCTIONS)

DEFAULT_HAYABUSA_EXE = PROJECT_ROOT / "External Tools" / "Hayabusa" / "hayabusa.exe"
BUNDLED_HAYABUSA_SHA256 = "8542ae4b444e83fae10db3f0a492f6ca0be67871bf522f6904444c5e6c42db20"
DEFAULT_CAPA_EXE = PROJECT_ROOT / "External Tools" / "Malware" / "capa" / "capa.exe"
BUNDLED_CAPA_SHA256 = "33e6f1beafd79b9906521fcf1dcce91d347700d1ca77e9ceb97f613568418dda"
BUNDLED_CAPA_VERSION = "7.1.0"
DEFAULT_YARA_EXE = PROJECT_ROOT / "External Tools" / "Malware" / "YARA-X" / "yara64.exe"
BUNDLED_YARA_SHA256 = "1c45eb279d820aba81fd41c22384428ebe44037cf5793be4b52a9d3b3df62b33"
BUNDLED_YARA_VERSION = "4.5.5"
DEFAULT_YARAX_EXE = PROJECT_ROOT / "External Tools" / "Malware" / "YARA-X" / "yr.exe"
BUNDLED_YARAX_SHA256 = "d6a7b3e120b422c057bc958edcd09f0454ab1d607c613e7c164f9d478eabbf9f"
BUNDLED_YARAX_VERSION = "1.19.0"
DEFAULT_EVTXECMD_EXE = PROJECT_ROOT / "External Tools" / "EZTools" / "EvtxECmd" / "EvtxECmd.exe"
BUNDLED_EVTXECMD_SHA256 = "de169b2ac7f6b1e54a684e0cddda30223651937b75941b21ea53a98f5a2502ee"
DEFAULT_PECMD_EXE = PROJECT_ROOT / "External Tools" / "EZTools" / "PECmd" / "PECmd.exe"
BUNDLED_PECMD_SHA256 = "8ef7357917c363641af503c95ae63cf132a717e0bb86748ae01ee2584c517cbe"
DEFAULT_AMCACHEPARSER_EXE = PROJECT_ROOT / "External Tools" / "EZTools" / "AmcacheParser" / "AmcacheParser.exe"
BUNDLED_AMCACHEPARSER_SHA256 = "344f5c8f289777677d2f7f93ca8525705f4670025331a56e88fdfd8bb8fa5f1a"
DEFAULT_RECMD_EXE = PROJECT_ROOT / "External Tools" / "EZTools" / "RECmd" / "RECmd.exe"
BUNDLED_RECMD_SHA256 = "89b1ff3ad30d79bf919f5bfefa755b25cc067815e8e11052c2d52392122c0387"
DEFAULT_MFTECMD_EXE = PROJECT_ROOT / "External Tools" / "EZTools" / "MFTECmd" / "MFTECmd.exe"
BUNDLED_MFTECMD_SHA256 = "2f0251ff15e5c3559967523661e2bb77dc4a1cbc7ae56aa146c9c65270a517f6"
BUNDLED_EZTOOLS_VERSION = "2026.5.0"
DEFAULT_RECMD_BATCH_DIR = PROJECT_ROOT / "External Tools" / "EZTools" / "RECmd" / "BatchExamples"
BUNDLED_RECMD_DFIR_PROFILE_SHA256 = "6fada377d185ab48f40b89f2dfb3f2f154db7b6753ed378b55fec4c4903b38b8"
BUNDLED_RECMD_REGISTRY_ASEPS_PROFILE_SHA256 = "d33b400502f1d386b18df73134865f2de790dfa8f8c9ff137e96483c3e3094c3"
BUNDLED_RECMD_SYSTEM_ASEPS_PROFILE_SHA256 = "bd044cc6053f035f16bca2ffe85018dd8b4dd9ace0747006f6c7f85f38c6f3c6"
BUNDLED_RECMD_SOFTWARE_ASEPS_PROFILE_SHA256 = "0fa9919de3f9a9e5097e7e9e4b09cd8c8f6784a03763967195fcba6f26fb8a1d"
BUNDLED_RECMD_USER_ACTIVITY_PROFILE_SHA256 = "3b1323084614e4920944dc4803339583eba6f36648b45cd23a2f1c85ad0d2a73"
DEFAULT_TIMEOUT = 300
DEFAULT_STATIC_TIMEOUT = 180
DEFAULT_MAX_FILE_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024
DEFAULT_MAX_ARCHIVE_MEMBER_BYTES = 2 * 1024 * 1024 * 1024
MAX_STATIC_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_CAPABILITIES_LIMIT = 500
MAX_YARA_MATCHES_LIMIT = 1000
MAX_RULE_FILES = 64
MAX_TEXT_FIELD = 2000
MAX_RAW_MATCH_LINE = 8000
MAX_RECORDS_LIMIT = 1000
MAX_JSONL_LINE_BYTES = 2 * 1024 * 1024
MAX_PARSE_ERRORS = 20
MAX_INVENTORY_FILES = 5000
MAX_INVENTORY_HASH_BYTES = 512 * 1024 * 1024
MAX_CSV_COLUMNS = 200
MAX_FILE_STRINGS = 500
MAX_HASH_MANIFEST_ENTRIES = 1000
MAX_HASH_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_HASH_VERIFICATION_BYTES = 2 * 1024 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 10000
MAX_ARCHIVE_COMPRESSION_RATIO = 1000.0
MAX_ARCHIVE_COMPANION_MEMBERS = 2
EZTOOL_ARTIFACT_TYPES = ("evtx", "prefetch", "amcache", "registry", "ntfs")
ARCHIVE_COVERAGE_TYPES = (*EZTOOL_ARTIFACT_TYPES, "executable")
EXECUTABLE_MEMBER_SUFFIXES = {".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx"}
RECMD_PROFILES = {
    "dfir": ("DFIRBatch.reb", BUNDLED_RECMD_DFIR_PROFILE_SHA256),
    "registry_aseps": ("RegistryASEPs.reb", BUNDLED_RECMD_REGISTRY_ASEPS_PROFILE_SHA256),
    "system_aseps": ("SystemASEPs.reb", BUNDLED_RECMD_SYSTEM_ASEPS_PROFILE_SHA256),
    "software_aseps": ("SoftwareASEPs.reb", BUNDLED_RECMD_SOFTWARE_ASEPS_PROFILE_SHA256),
    "user_activity": ("UserActivity.reb", BUNDLED_RECMD_USER_ACTIVITY_PROFILE_SHA256),
}
MIN_LEVELS = ("informational", "low", "medium", "high", "critical")
HAYABUSA_VERSION_RE = re.compile(r"Hayabusa\s+v([0-9]+(?:\.[0-9]+)+)", re.IGNORECASE)
ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{6,}")
UTF16LE_STRING_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
SHA256_MANIFEST_RE = re.compile(r"^([0-9a-fA-F]{64})(?:\s+\*?(.+?))?\s*$")
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


@dataclass
class Config:
    exe_path: Path = DEFAULT_HAYABUSA_EXE
    evidence_roots: tuple[Path, ...] = ()
    work_dir: Path = field(
        default_factory=lambda: Path(os.environ.get("TEMP", "/tmp")) / "artifact-forensic-mcp"
    )
    expected_sha256: str | None = None
    timeout: int = DEFAULT_TIMEOUT
    capa_exe_path: Path = Path("capa.exe")
    capa_expected_sha256: str | None = None
    yara_exe_path: Path = Path("yara64.exe")
    yara_expected_sha256: str | None = None
    yarax_exe_path: Path = Path("yr.exe")
    yarax_expected_sha256: str | None = None
    evtxecmd_exe_path: Path = DEFAULT_EVTXECMD_EXE
    evtxecmd_expected_sha256: str | None = None
    pecmd_exe_path: Path = DEFAULT_PECMD_EXE
    pecmd_expected_sha256: str | None = None
    amcacheparser_exe_path: Path = DEFAULT_AMCACHEPARSER_EXE
    amcacheparser_expected_sha256: str | None = None
    recmd_exe_path: Path = DEFAULT_RECMD_EXE
    recmd_expected_sha256: str | None = None
    mftecmd_exe_path: Path = DEFAULT_MFTECMD_EXE
    mftecmd_expected_sha256: str | None = None
    rule_roots: tuple[Path, ...] = ()
    static_timeout: int = DEFAULT_STATIC_TIMEOUT
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES
    max_archive_member_bytes: int = DEFAULT_MAX_ARCHIVE_MEMBER_BYTES


def _resolve(value: str | Path, base_dir: Path = PROJECT_ROOT) -> Path:
    """Resolve configured paths from the project root, not the caller's CWD.

    MCP clients commonly start stdio servers from their own working directory.
    Basing relative paths on ``PROJECT_ROOT`` keeps bundled tools and portable
    allowlist paths stable when this project is moved or run from a USB drive.
    """
    path = Path(os.path.expandvars(os.path.expanduser(str(value))))
    if not path.is_absolute():
        path = base_dir / path
    return path.resolve()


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

    eztool_values: dict[str, tuple[Path, str | None]] = {}
    for name, env_prefix, default_path, bundled_hash in (
        ("evtxecmd", "EVTXECMD", DEFAULT_EVTXECMD_EXE, BUNDLED_EVTXECMD_SHA256),
        ("pecmd", "PECMD", DEFAULT_PECMD_EXE, BUNDLED_PECMD_SHA256),
        (
            "amcacheparser",
            "AMCACHEPARSER",
            DEFAULT_AMCACHEPARSER_EXE,
            BUNDLED_AMCACHEPARSER_SHA256,
        ),
        ("recmd", "RECMD", DEFAULT_RECMD_EXE, BUNDLED_RECMD_SHA256),
        ("mftecmd", "MFTECMD", DEFAULT_MFTECMD_EXE, BUNDLED_MFTECMD_SHA256),
    ):
        tool_path = _resolve(os.environ.get(f"{env_prefix}_EXE", str(default_path)))
        tool_hash = os.environ.get(f"{env_prefix}_EXPECTED_SHA256", "").strip().lower() or None
        if tool_hash is None and tool_path == default_path.resolve():
            tool_hash = bundled_hash
        eztool_values[name] = (tool_path, tool_hash)

    return Config(
        exe_path=exe_path,
        evidence_roots=tuple(roots),
        work_dir=_resolve(work_raw) if work_raw else Config().work_dir,
        expected_sha256=expected,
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
        rule_roots=tuple(rule_roots),
        static_timeout=static_timeout,
        max_file_bytes=max_file_bytes,
        max_archive_bytes=max_archive_bytes,
        max_archive_member_bytes=max_archive_member_bytes,
    )


CONFIG = load_config()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_hashes_and_entropy(path: Path) -> dict[str, Any]:
    try:
        md5_digest = hashlib.md5(usedforsecurity=False)
        sha1_digest = hashlib.sha1(usedforsecurity=False)
    except TypeError:
        md5_digest = hashlib.md5()
        sha1_digest = hashlib.sha1()
    hashes = {
        "md5": md5_digest,
        "sha1": sha1_digest,
        "sha256": hashlib.sha256(),
    }
    counts = [0] * 256
    total = 0
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            total += len(chunk)
            for digest in hashes.values():
                digest.update(chunk)
            for value in chunk:
                counts[value] += 1
    entropy = 0.0
    if total:
        for count in counts:
            if count:
                probability = count / total
                entropy -= probability * math.log2(probability)
    return {
        "size_bytes": total,
        "hashes": {name: digest.hexdigest() for name, digest in hashes.items()},
        "entropy": round(entropy, 4),
    }


def stream_region_entropy(handle: Any, offset: int, size: int) -> float | None:
    if size <= 0:
        return 0.0
    counts = [0] * 256
    total = 0
    handle.seek(offset)
    remaining = size
    while remaining > 0:
        chunk = handle.read(min(1024 * 1024, remaining))
        if not chunk:
            break
        total += len(chunk)
        remaining -= len(chunk)
        for value in chunk:
            counts[value] += 1
    if not total:
        return None
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    return round(entropy, 4)


def detect_file_format(header: bytes) -> str:
    if header.startswith(b"MZ"):
        return "dos_or_windows_pe"
    if header.startswith(b"\x7fELF"):
        return "elf"
    if header.startswith(b"%PDF-"):
        return "pdf"
    if header.startswith(b"PK\x03\x04"):
        return "zip_or_ooxml"
    if header.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7zip"
    if header.startswith(b"\x1f\x8b"):
        return "gzip"
    if header.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if header.startswith(b"SQLite format 3\x00"):
        return "sqlite3"
    if header.startswith(b"regf"):
        return "windows_registry_hive"
    if header.startswith(b"ElfFile\x00"):
        return "windows_evtx"
    if header.startswith((b"#!", b"@echo off", b"@ECHO OFF")):
        return "script_text"
    return "unknown"


def parse_pe_structure(path: Path) -> dict[str, Any]:
    machine_names = {
        0x014C: "x86",
        0x8664: "x64",
        0x01C0: "arm",
        0x01C4: "armv7",
        0xAA64: "arm64",
    }
    subsystem_names = {
        1: "native",
        2: "windows_gui",
        3: "windows_console",
        7: "posix_console",
        9: "windows_ce_gui",
        10: "efi_application",
        11: "efi_boot_service_driver",
        12: "efi_runtime_driver",
        14: "xbox",
        16: "windows_boot_application",
    }
    file_size = path.stat().st_size
    with open(path, "rb") as handle:
        dos_header = handle.read(64)
        if len(dos_header) < 64 or not dos_header.startswith(b"MZ"):
            return {"is_pe": False, "parse_error": "missing DOS MZ header"}
        pe_offset = struct.unpack_from("<I", dos_header, 0x3C)[0]
        if pe_offset < 64 or pe_offset + 24 > file_size:
            return {"is_pe": False, "parse_error": "PE header offset is outside the file"}
        handle.seek(pe_offset)
        signature = handle.read(4)
        if signature != b"PE\x00\x00":
            return {"is_pe": False, "parse_error": "missing PE signature"}
        coff = handle.read(20)
        if len(coff) != 20:
            return {"is_pe": False, "parse_error": "truncated COFF header"}
        machine, section_count, timestamp, _, _, optional_size, characteristics = struct.unpack(
            "<HHIIIHH", coff
        )
        if section_count > 96:
            return {"is_pe": False, "parse_error": f"unreasonable section count: {section_count}"}
        optional = handle.read(optional_size)
        if len(optional) != optional_size or optional_size < 70:
            return {"is_pe": False, "parse_error": "truncated optional header"}
        optional_magic = struct.unpack_from("<H", optional, 0)[0]
        if optional_magic == 0x10B:
            pe_kind = "PE32"
            image_base = struct.unpack_from("<I", optional, 28)[0]
        elif optional_magic == 0x20B:
            pe_kind = "PE32+"
            image_base = struct.unpack_from("<Q", optional, 24)[0]
        else:
            return {"is_pe": False, "parse_error": f"unknown optional header magic: 0x{optional_magic:04x}"}
        entrypoint_rva = struct.unpack_from("<I", optional, 16)[0]
        size_of_image = struct.unpack_from("<I", optional, 56)[0]
        size_of_headers = struct.unpack_from("<I", optional, 60)[0]
        subsystem = struct.unpack_from("<H", optional, 68)[0]

        sections: list[dict[str, Any]] = []
        observations: list[str] = []
        raw_end = min(size_of_headers, file_size)
        entrypoint_section = None
        for _ in range(section_count):
            section_header = handle.read(40)
            if len(section_header) != 40:
                observations.append("section_table_truncated")
                break
            raw_name = section_header[:8].split(b"\x00", 1)[0]
            name = raw_name.decode("ascii", errors="replace")
            virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
                "<IIII", section_header, 8
            )
            section_characteristics = struct.unpack_from("<I", section_header, 36)[0]
            valid_raw_size = 0
            if raw_offset < file_size:
                valid_raw_size = min(raw_size, file_size - raw_offset)
            if raw_size and valid_raw_size != raw_size:
                observations.append(f"section_raw_range_outside_file:{name}")
            return_position = handle.tell()
            entropy = stream_region_entropy(handle, raw_offset, valid_raw_size)
            handle.seek(return_position)
            if entropy is not None and entropy >= 7.2:
                observations.append(f"high_entropy_section:{name}")
            if virtual_address <= entrypoint_rva < virtual_address + max(virtual_size, raw_size):
                entrypoint_section = name
            raw_end = max(raw_end, min(file_size, raw_offset + valid_raw_size))
            sections.append(
                {
                    "name": name,
                    "virtual_address": virtual_address,
                    "virtual_size": virtual_size,
                    "raw_offset": raw_offset,
                    "raw_size": raw_size,
                    "entropy": entropy,
                    "characteristics": f"0x{section_characteristics:08x}",
                }
            )
        try:
            timestamp_utc = datetime.fromtimestamp(timestamp, timezone.utc).isoformat() if timestamp else None
        except (OSError, OverflowError, ValueError):
            timestamp_utc = None
            observations.append("coff_timestamp_out_of_range")
        overlay_size = max(0, file_size - raw_end)
        if overlay_size:
            observations.append("data_after_last_section_or_headers")
        return {
            "is_pe": True,
            "pe_kind": pe_kind,
            "machine": machine_names.get(machine, f"0x{machine:04x}"),
            "section_count": section_count,
            "coff_timestamp_raw": timestamp,
            "coff_timestamp_utc": timestamp_utc,
            "coff_timestamp_caveat": "The PE COFF timestamp is producer-controlled and is not trusted evidence of execution time.",
            "characteristics": f"0x{characteristics:04x}",
            "subsystem": subsystem_names.get(subsystem, str(subsystem)),
            "image_base": image_base,
            "size_of_image": size_of_image,
            "entrypoint_rva": entrypoint_rva,
            "entrypoint_section": entrypoint_section,
            "overlay_offset": raw_end if overlay_size else None,
            "overlay_size": overlay_size,
            "sections": sections,
            "structural_observations": sorted(set(observations)),
        }


def extract_bounded_strings(path: Path, max_strings: int) -> dict[str, Any]:
    values: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    truncated = False
    carry = b""
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            data = carry + chunk
            for encoding, pattern in (("ascii", ASCII_STRING_RE), ("utf-16le", UTF16LE_STRING_RE)):
                for match in pattern.finditer(data):
                    raw = match.group(0)
                    text = raw.decode(encoding, errors="replace")
                    key = (encoding, text)
                    if key in seen:
                        continue
                    seen.add(key)
                    if len(values) >= max_strings:
                        truncated = True
                        break
                    values.append({"encoding": encoding, "value": _bounded_text(text, 500) or ""})
                if truncated:
                    break
            if truncated:
                break
            carry = data[-4096:]
    return {"strings": values, "returned_string_count": len(values), "truncated": truncated}


def inspect_binary_file_impl(
    cfg: Config,
    input_path: str,
    include_strings: bool = True,
    max_strings: int = 100,
) -> dict[str, Any]:
    try:
        source = validate_artifact_file(input_path, cfg)
        string_limit = validate_bounded_count(
            max_strings,
            name="max_strings",
            maximum=MAX_FILE_STRINGS,
        )
        before = file_hashes_and_entropy(source)
        with open(source, "rb") as handle:
            header = handle.read(64)
        detected_format = detect_file_format(header)
        pe = parse_pe_structure(source) if header.startswith(b"MZ") else None
        string_data = (
            extract_bounded_strings(source, string_limit)
            if include_strings
            else {"strings": [], "returned_string_count": 0, "truncated": False}
        )
        sha256_after = sha256_file(source)
    except (OSError, struct.error, ValueError) as exc:
        return {"error": str(exc)}

    warnings: list[str] = []
    if before["hashes"]["sha256"] != sha256_after:
        warnings.append("The source artifact changed during inspection.")
    if pe and not pe.get("is_pe"):
        warnings.append(f"MZ file could not be validated as PE: {pe.get('parse_error')}")
    if string_data["truncated"]:
        warnings.append(f"Returned strings were truncated at max_strings={string_limit}.")
    return {
        "schema_version": "1.0",
        "status": "DEGRADED" if warnings else "SUCCESS",
        "collected_at_utc": utc_now(),
        "analysis_mode": "offline_static_file_structure",
        "input": {
            "path": str(source),
            **before,
            "sha256_after": sha256_after,
        },
        "detected_format": "windows_pe" if pe and pe.get("is_pe") else detected_format,
        "pe": pe,
        "string_summary": string_data,
        "warnings": warnings,
        "note": "; ".join(warnings) if warnings else None,
        "disclaimer": (
            "File format, entropy, PE fields, overlay data, and extracted strings are structural "
            "observations, not a malicious verdict. Producer-controlled timestamps are untrusted."
        ),
        "provenance": {
            "tool_name": "artifact-forensic-static-inspector",
            "tool_version": "1.0.0",
            "evidence_digest": before["hashes"]["sha256"],
            "source_folder": str(source.parent),
            "analyzed_copy": False,
        },
    }


def parse_sha256_manifest(path: Path) -> dict[str, Any]:
    if path.stat().st_size > MAX_HASH_MANIFEST_BYTES:
        raise ValueError(
            f"hash manifest exceeds the {MAX_HASH_MANIFEST_BYTES}-byte safety limit: {path}"
        )
    text = decode_output(path.read_bytes())
    entries: list[dict[str, str | None]] = []
    invalid_lines: list[dict[str, Any]] = []
    for line_number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        match = SHA256_MANIFEST_RE.fullmatch(line)
        if not match:
            if len(invalid_lines) < MAX_PARSE_ERRORS:
                invalid_lines.append(
                    {"line": line_number, "text": _bounded_text(line, 500)}
                )
            continue
        target = match.group(2)
        if target is not None:
            target = target.strip().strip('"')
        entries.append(
            {
                "line": str(line_number),
                "expected_sha256": match.group(1).lower(),
                "target": target or None,
            }
        )
    return {"entries": entries, "invalid_lines": invalid_lines}


def manifest_target_candidate(manifest: Path, target_text: str) -> Path:
    """Resolve a manifest target relative to the manifest folder.

    Manifests are usually written on Windows with '\\' separators. On POSIX a
    backslash is a legal filename character, so the literal name is tried first
    and the separator-converted path is used only when the literal file does not
    exist. Either way the caller applies the evidence-root check to the result.
    """

    def build(value: str) -> Path:
        expanded = Path(os.path.expandvars(os.path.expanduser(value)))
        return expanded if expanded.is_absolute() else manifest.parent / expanded

    literal = build(target_text)
    if os.sep == "\\" or "\\" not in target_text or literal.exists():
        return literal
    return build(target_text.replace("\\", "/"))


def verify_sha256_manifest_impl(
    cfg: Config,
    manifest_path: str,
    max_entries: int = 500,
) -> dict[str, Any]:
    try:
        manifest = validate_artifact_file(manifest_path, cfg)
        entry_limit = validate_bounded_count(
            max_entries,
            name="max_entries",
            maximum=MAX_HASH_MANIFEST_ENTRIES,
        )
        parsed = parse_sha256_manifest(manifest)
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}

    entries = parsed["entries"]
    invalid_lines = parsed["invalid_lines"]
    if not entries:
        return {
            "error": "hash manifest contains no valid SHA-256 entries.",
            "invalid_lines": invalid_lines,
        }

    results: list[dict[str, Any]] = []
    total_hashed_bytes = 0
    implicit_target_used = False
    status_counts = {"MATCH": 0, "MISMATCH": 0, "MISSING": 0, "INVALID": 0, "SKIPPED": 0}
    for entry in entries[:entry_limit]:
        target_text = entry["target"]
        if target_text is None:
            if implicit_target_used or manifest.suffix.lower() != ".sha256":
                results.append(
                    {
                        **entry,
                        "status": "INVALID",
                        "error": "A hash-only entry requires one .sha256 sidecar target.",
                    }
                )
                status_counts["INVALID"] += 1
                continue
            implicit_target_used = True
            candidate = manifest.with_suffix("")
        else:
            candidate = manifest_target_candidate(manifest, str(target_text))
        try:
            target = candidate.resolve()
        except OSError as exc:
            results.append({**entry, "status": "INVALID", "error": str(exc)})
            status_counts["INVALID"] += 1
            continue
        if not is_under_roots(target, cfg.evidence_roots):
            results.append(
                {
                    **entry,
                    "resolved_path": str(target),
                    "status": "INVALID",
                    "error": "Manifest target resolves outside configured evidence roots.",
                }
            )
            status_counts["INVALID"] += 1
            continue
        if not target.is_file() or target.is_symlink():
            results.append(
                {
                    **entry,
                    "resolved_path": str(target),
                    "status": "MISSING",
                }
            )
            status_counts["MISSING"] += 1
            continue
        try:
            size = target.stat().st_size
        except OSError as exc:
            results.append(
                {
                    **entry,
                    "resolved_path": str(target),
                    "status": "INVALID",
                    "error": str(exc),
                }
            )
            status_counts["INVALID"] += 1
            continue
        if total_hashed_bytes + size > MAX_HASH_VERIFICATION_BYTES:
            results.append(
                {
                    **entry,
                    "resolved_path": str(target),
                    "size_bytes": size,
                    "status": "SKIPPED",
                    "error": "Hash verification byte budget exhausted.",
                }
            )
            status_counts["SKIPPED"] += 1
            continue
        try:
            actual = sha256_file(target)
        except OSError as exc:
            results.append(
                {
                    **entry,
                    "resolved_path": str(target),
                    "size_bytes": size,
                    "status": "INVALID",
                    "error": str(exc),
                }
            )
            status_counts["INVALID"] += 1
            continue
        total_hashed_bytes += size
        row_status = "MATCH" if actual == entry["expected_sha256"] else "MISMATCH"
        status_counts[row_status] += 1
        results.append(
            {
                **entry,
                "resolved_path": str(target),
                "size_bytes": size,
                "actual_sha256": actual,
                "status": row_status,
            }
        )

    warnings: list[str] = []
    if len(entries) > entry_limit:
        warnings.append(f"Manifest entries were truncated at max_entries={entry_limit}.")
    if invalid_lines:
        warnings.append("One or more manifest lines were invalid.")
    for status in ("MISMATCH", "MISSING", "INVALID", "SKIPPED"):
        if status_counts[status]:
            warnings.append(f"{status_counts[status]} entries have status {status}.")
    return {
        "schema_version": "1.0",
        "status": "DEGRADED" if warnings else "SUCCESS",
        "collected_at_utc": utc_now(),
        "analysis_mode": "offline_sha256_manifest_verification",
        "manifest": {
            "path": str(manifest),
            "sha256": sha256_file(manifest),
            "valid_entry_count": len(entries),
            "invalid_lines": invalid_lines,
        },
        "returned_entry_count": len(results),
        "status_counts": status_counts,
        "total_hashed_bytes": total_hashed_bytes,
        "results": results,
        "truncated": len(entries) > len(results),
        "warnings": warnings,
        "note": "; ".join(warnings) if warnings else None,
        "disclaimer": (
            "A SHA-256 match confirms byte identity with the supplied manifest entry; it does not "
            "establish who created the manifest or whether the source was trustworthy before hashing."
        ),
        "provenance": {
            "tool_name": "artifact-forensic-hash-verifier",
            "tool_version": "1.0.0",
            "evidence_digest": sha256_file(manifest),
            "source_folder": str(manifest.parent),
            "analyzed_copy": False,
        },
    }


def decode_output(output: bytes) -> str:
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
    try:
        resolved = path.resolve()
    except OSError:
        return False
    return any(resolved == root or resolved.is_relative_to(root) for root in roots)


def validate_input_path(path_str: str, cfg: Config) -> tuple[Path, str]:
    if not path_str or not path_str.strip():
        raise ValueError("input_path is empty.")
    path = _resolve(path_str)
    if not cfg.evidence_roots:
        raise ValueError("no evidence roots configured (set ARTIFACT_EVIDENCE_ROOTS).")
    if not is_under_roots(path, cfg.evidence_roots):
        raise ValueError(f"path is outside the configured evidence roots: {path}")
    if path.is_file():
        if path.suffix.lower() != ".evtx":
            raise ValueError(f"only .evtx files are accepted: {path}")
        return path, "file"
    if path.is_dir():
        if not any(path.rglob("*.evtx")):
            raise ValueError(f"folder contains no .evtx files: {path}")
        return path, "directory"
    raise ValueError(f"input path does not exist: {path}")


def validate_artifact_file(path_str: str, cfg: Config) -> Path:
    if not path_str or not path_str.strip():
        raise ValueError("input_path is empty.")
    path = _resolve(path_str)
    if not cfg.evidence_roots:
        raise ValueError("no evidence roots configured (set ARTIFACT_EVIDENCE_ROOTS).")
    if not is_under_roots(path, cfg.evidence_roots):
        raise ValueError(f"path is outside the configured evidence roots: {path}")
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"input path is not a regular file: {path}")
    size = path.stat().st_size
    if size > cfg.max_file_bytes:
        raise ValueError(
            f"input file is {size} bytes, above ARTIFACT_MAX_FILE_BYTES={cfg.max_file_bytes}."
        )
    return path


def validate_evidence_path(path_str: str, cfg: Config) -> Path:
    """Validate a regular file or directory under an explicit evidence root."""
    if not path_str or not path_str.strip():
        raise ValueError("input_path is empty.")
    path = _resolve(path_str)
    if not cfg.evidence_roots:
        raise ValueError("no evidence roots configured (set ARTIFACT_EVIDENCE_ROOTS).")
    if not is_under_roots(path, cfg.evidence_roots):
        raise ValueError(f"path is outside the configured evidence roots: {path}")
    if path.is_symlink():
        raise ValueError(f"symbolic-link evidence paths are not accepted: {path}")
    if not path.is_file() and not path.is_dir():
        raise ValueError(f"input path does not exist: {path}")
    return path


def validate_archive_file(path_str: str, cfg: Config) -> Path:
    """Validate one allowlisted ZIP without applying the standalone-artifact cap."""
    source = validate_evidence_path(path_str, cfg)
    if not source.is_file() or source.is_symlink():
        raise ValueError(f"archive path is not a regular file: {source}")
    if source.suffix.lower() != ".zip":
        raise ValueError(f"archive path is not a .zip file: {source}")
    size = source.stat().st_size
    if size > cfg.max_archive_bytes:
        raise ValueError(
            f"archive is {size} bytes, above ARTIFACT_MAX_ARCHIVE_BYTES="
            f"{cfg.max_archive_bytes}."
        )
    return source


def normalize_archive_member(member_path: str) -> str:
    """Return a canonical relative ZIP member path or reject unsafe syntax."""
    candidate = str(member_path or "").replace("\\", "/")
    if not candidate or not candidate.strip() or "\x00" in candidate:
        raise ValueError("member_path is empty or contains a NUL byte.")
    if len(candidate) > MAX_TEXT_FIELD:
        raise ValueError(f"member_path exceeds {MAX_TEXT_FIELD} characters.")
    if candidate.startswith("/") or re.match(r"^[A-Za-z]:", candidate):
        raise ValueError(f"member_path must be relative: {member_path!r}")
    raw_parts = candidate.split("/")
    if any(part in {"", ".", ".."} for part in raw_parts):
        raise ValueError(f"member_path contains unsafe traversal syntax: {member_path!r}")
    windows_reserved = {"CON", "PRN", "AUX", "NUL"} | {
        f"{prefix}{number}"
        for prefix in ("COM", "LPT")
        for number in range(1, 10)
    }
    for part in raw_parts:
        if any(character in part for character in '<>:"|?*') or part.endswith((" ", ".")):
            raise ValueError(f"member_path contains an unsafe Windows name: {member_path!r}")
        if part.split(".", 1)[0].upper() in windows_reserved:
            raise ValueError(f"member_path contains a reserved Windows name: {member_path!r}")
    pure = PurePosixPath(candidate)
    normalized = pure.as_posix()
    if not pure.name:
        raise ValueError(f"member_path does not name a file: {member_path!r}")
    return normalized


def zip_info_is_symlink(info: zipfile.ZipInfo) -> bool:
    unix_mode = (info.external_attr >> 16) & 0o170000
    return unix_mode == 0o120000


def archive_member_candidate_types(member_path: str) -> list[str]:
    """Classify names only for analyst routing; this does not validate contents."""
    pure = PurePosixPath(member_path)
    name = pure.name.lower()
    suffix = pure.suffix.lower()
    candidates: list[str] = []
    if suffix == ".evtx":
        candidates.append("evtx")
    if suffix == ".pf":
        candidates.append("prefetch")
    if name == "amcache.hve":
        candidates.append("amcache")
    if name in {
        "system",
        "software",
        "sam",
        "security",
        "default",
        "ntuser.dat",
        "usrclass.dat",
    }:
        candidates.append("registry")
    if name in {"$mft", "mft_dump.bin", "mft.bin", "$j", "$boot", "$sds", "$i30"}:
        candidates.append("ntfs")
    if name.endswith((".log1", ".log2")):
        candidates.append("registry_log")
    if suffix in EXECUTABLE_MEMBER_SUFFIXES:
        candidates.append("executable")
    return candidates


def validate_zip_member_info(info: zipfile.ZipInfo, cfg: Config) -> None:
    normalized = normalize_archive_member(info.filename)
    if info.is_dir():
        raise ValueError(f"archive member is a directory: {normalized}")
    if zip_info_is_symlink(info):
        raise ValueError(f"archive member is a symbolic link: {normalized}")
    if info.flag_bits & 0x1:
        raise ValueError(f"encrypted archive members are not accepted: {normalized}")
    if info.file_size > cfg.max_archive_member_bytes:
        raise ValueError(
            f"archive member is {info.file_size} bytes, above "
            f"ARTIFACT_MAX_ARCHIVE_MEMBER_BYTES={cfg.max_archive_member_bytes}: {normalized}"
        )
    if info.file_size and info.compress_size <= 0:
        raise ValueError(f"archive member has an invalid compressed size: {normalized}")
    ratio = info.file_size / max(info.compress_size, 1)
    if ratio > MAX_ARCHIVE_COMPRESSION_RATIO:
        raise ValueError(
            f"archive member compression ratio {ratio:.1f} exceeds "
            f"the safety limit {MAX_ARCHIVE_COMPRESSION_RATIO:.1f}: {normalized}"
        )


def select_zip_member(
    archive: zipfile.ZipFile,
    member_path: str,
    cfg: Config,
) -> tuple[zipfile.ZipInfo, str]:
    normalized = normalize_archive_member(member_path)
    if len(archive.infolist()) > MAX_ARCHIVE_MEMBERS:
        raise ValueError(
            f"archive contains more than the {MAX_ARCHIVE_MEMBERS}-member safety limit."
        )
    matches = [
        info
        for info in archive.infolist()
        if info.filename.replace("\\", "/") == normalized
    ]
    if not matches:
        raise ValueError(f"archive member was not found: {normalized}")
    if len(matches) != 1:
        raise ValueError(f"archive member name is ambiguous ({len(matches)} entries): {normalized}")
    info = matches[0]
    validate_zip_member_info(info, cfg)
    return info, normalized


def validate_rule_files(path_str: str, cfg: Config) -> list[Path]:
    if not path_str or not path_str.strip():
        raise ValueError("rules_path is empty.")
    path = _resolve(path_str)
    if not cfg.rule_roots:
        raise ValueError("no YARA rule roots configured (set YARA_RULE_ROOTS).")
    if not is_under_roots(path, cfg.rule_roots):
        raise ValueError(f"rules path is outside the configured YARA rule roots: {path}")
    if path.is_symlink():
        raise ValueError(f"symbolic-link rule paths are not accepted: {path}")
    if path.is_file():
        candidates = [path]
    elif path.is_dir():
        candidates = sorted(
            item.resolve()
            for item in path.rglob("*")
            if item.is_file() and not item.is_symlink() and item.suffix.lower() in {".yar", ".yara"}
        )
    else:
        raise ValueError(f"rules path does not exist: {path}")
    candidates = [item for item in candidates if item.suffix.lower() in {".yar", ".yara"}]
    if not candidates:
        raise ValueError(f"no .yar or .yara source files found: {path}")
    if len(candidates) > MAX_RULE_FILES:
        raise ValueError(f"rules path contains {len(candidates)} files; maximum is {MAX_RULE_FILES}.")
    if any(not is_under_roots(item, cfg.rule_roots) for item in candidates):
        raise ValueError("one or more resolved rule files escaped the configured rule roots.")
    return candidates


def validate_min_level(value: str) -> str:
    normalized = str(value or "medium").strip().lower()
    if normalized not in MIN_LEVELS:
        raise ValueError(f"min_level must be one of: {', '.join(MIN_LEVELS)}")
    return normalized


def validate_max_records(value: int) -> int:
    try:
        normalized = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("max_records must be an integer.") from exc
    if not 1 <= normalized <= MAX_RECORDS_LIMIT:
        raise ValueError(f"max_records must be between 1 and {MAX_RECORDS_LIMIT}.")
    return normalized


def validate_bounded_count(value: int, *, name: str, maximum: int) -> int:
    try:
        normalized = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be an integer.") from exc
    if not 1 <= normalized <= maximum:
        raise ValueError(f"{name} must be between 1 and {maximum}.")
    return normalized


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


def run_hayabusa(
    cfg: Config,
    args: list[str],
    *,
    timeout: int | None = None,
) -> tuple[int, str, str]:
    completed = subprocess.run(
        [str(cfg.exe_path), *args],
        cwd=str(cfg.exe_path.parent),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        timeout=timeout or cfg.timeout,
        check=False,
        creationflags=CREATE_NO_WINDOW,
    )
    return completed.returncode, decode_output(completed.stdout), decode_output(completed.stderr)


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


def run_static_tool(
    path: Path,
    args: list[str],
    run_dir: Path,
    timeout: int,
) -> dict[str, Any]:
    """Run a static analyzer with bounded stdout/stderr files.

    Polling the files lets the server stop a tool before untrusted rules or an
    unusual sample can produce unbounded output in memory or on disk.
    """
    run_dir.mkdir(parents=True, exist_ok=False)
    stdout_path = run_dir / "stdout.bin"
    stderr_path = run_dir / "stderr.bin"
    timed_out = False
    output_limited = False
    with open(stdout_path, "wb") as stdout_handle, open(stderr_path, "wb") as stderr_handle:
        process = subprocess.Popen(
            [str(path), *args],
            cwd=str(path.parent),
            stdout=stdout_handle,
            stderr=stderr_handle,
            stdin=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
        )
        deadline = time.monotonic() + timeout
        while process.poll() is None:
            try:
                output_size = sum(
                    item.stat().st_size
                    for item in run_dir.rglob("*")
                    if item.is_file()
                )
            except OSError:
                output_size = 0
            if output_size > MAX_STATIC_OUTPUT_BYTES:
                output_limited = True
                process.kill()
                break
            if time.monotonic() >= deadline:
                timed_out = True
                process.kill()
                break
            time.sleep(0.05)
        exit_code = process.wait(timeout=10)

    stdout_bytes = stdout_path.read_bytes()[:MAX_STATIC_OUTPUT_BYTES]
    remaining = max(0, MAX_STATIC_OUTPUT_BYTES - len(stdout_bytes))
    stderr_bytes = stderr_path.read_bytes()[:remaining]
    return {
        "exit_code": exit_code,
        "stdout": decode_output(stdout_bytes),
        "stderr": decode_output(stderr_bytes),
        "timed_out": timed_out,
        "output_limited": output_limited,
    }


def inventory_evidence_path_impl(
    cfg: Config,
    input_path: str,
    recursive: bool = True,
    include_sha256: bool = True,
    max_files: int = 1000,
) -> dict[str, Any]:
    """Build a bounded, deterministic manifest without invoking external tools."""
    try:
        source = validate_evidence_path(input_path, cfg)
        file_limit = validate_bounded_count(
            max_files,
            name="max_files",
            maximum=MAX_INVENTORY_FILES,
        )
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}

    candidates: list[Path] = []
    skipped_links = 0
    skipped_outside = 0
    if source.is_file():
        candidates = [source]
    elif not recursive:
        for item in source.iterdir():
            try:
                is_junction = getattr(item, "is_junction", lambda: False)()
                if item.is_symlink() or is_junction:
                    skipped_links += 1
                    continue
                if not item.is_file():
                    continue
                resolved = item.resolve()
                if not is_under_roots(resolved, cfg.evidence_roots):
                    skipped_outside += 1
                    continue
                candidates.append(resolved)
            except OSError:
                continue
    else:
        for current, directory_names, file_names in os.walk(source, followlinks=False):
            current_path = Path(current)
            if not is_under_roots(current_path, cfg.evidence_roots):
                skipped_outside += 1
                directory_names[:] = []
                continue
            safe_directories: list[str] = []
            for name in directory_names:
                directory = current_path / name
                try:
                    is_junction = getattr(directory, "is_junction", lambda: False)()
                    if directory.is_symlink() or is_junction:
                        skipped_links += 1
                        continue
                    if not is_under_roots(directory, cfg.evidence_roots):
                        skipped_outside += 1
                        continue
                    safe_directories.append(name)
                except OSError:
                    continue
            directory_names[:] = safe_directories
            for name in file_names:
                item = current_path / name
                try:
                    if item.is_symlink():
                        skipped_links += 1
                        continue
                    resolved = item.resolve()
                    if not is_under_roots(resolved, cfg.evidence_roots):
                        skipped_outside += 1
                        continue
                    if resolved.is_file():
                        candidates.append(resolved)
                except OSError:
                    continue
    candidates.sort(key=lambda item: str(item).lower())

    records: list[dict[str, Any]] = []
    extension_counts: dict[str, int] = {}
    total_bytes = 0
    hashed_bytes = 0
    hash_budget_exhausted = False
    for path in candidates[:file_limit]:
        try:
            stat = path.stat()
        except OSError:
            continue
        size = stat.st_size
        total_bytes += size
        suffix = path.suffix.lower() or "[none]"
        extension_counts[suffix] = extension_counts.get(suffix, 0) + 1
        digest = None
        if include_sha256 and hashed_bytes + size <= MAX_INVENTORY_HASH_BYTES:
            try:
                digest = sha256_file(path)
                hashed_bytes += size
            except OSError:
                digest = None
        elif include_sha256:
            hash_budget_exhausted = True
        relative = path.name if source.is_file() else str(path.relative_to(source))
        records.append(
            {
                "relative_path": relative,
                "size_bytes": size,
                "modified_utc": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
                "extension": suffix,
                "sha256": digest,
            }
        )

    warnings: list[str] = []
    if len(candidates) > file_limit:
        warnings.append(f"File inventory was truncated at max_files={file_limit}.")
    if hash_budget_exhausted:
        warnings.append(
            f"SHA-256 hashing stopped at the {MAX_INVENTORY_HASH_BYTES}-byte safety budget."
        )
    if skipped_links:
        warnings.append(f"Skipped {skipped_links} symbolic-link entries.")
    if skipped_outside:
        warnings.append(f"Skipped {skipped_outside} entries resolving outside evidence roots.")
    return {
        "schema_version": "1.0",
        "status": "DEGRADED" if warnings else "SUCCESS",
        "collected_at_utc": utc_now(),
        "analysis_mode": "offline_evidence_inventory",
        "input": {"path": str(source), "kind": "file" if source.is_file() else "directory"},
        "recursive": bool(recursive),
        "discovered_file_count": len(candidates),
        "returned_file_count": len(records),
        "returned_total_bytes": total_bytes,
        "hashed_bytes": hashed_bytes,
        "extension_counts": dict(sorted(extension_counts.items())),
        "files": records,
        "truncated": len(candidates) > len(records),
        "warnings": warnings,
        "note": "; ".join(warnings) if warnings else None,
        "provenance": {
            "tool_name": "artifact-forensic-inventory",
            "tool_version": "1.0.0",
            "evidence_digest": sha256_file(source) if source.is_file() and include_sha256 else None,
            "source_folder": str(source.parent if source.is_file() else source),
            "analyzed_copy": False,
        },
    }


def inventory_archive_members_impl(
    cfg: Config,
    archive_path: str,
    max_members: int = 1000,
    include_sha256: bool = True,
) -> dict[str, Any]:
    """Inventory ZIP metadata without extracting or reading member contents."""
    try:
        source = validate_archive_file(archive_path, cfg)
        member_limit = validate_bounded_count(
            max_members,
            name="max_members",
            maximum=MAX_ARCHIVE_MEMBERS,
        )
        archive_digest_before = sha256_file(source) if include_sha256 else None
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}

    try:
        with zipfile.ZipFile(source) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ARCHIVE_MEMBERS:
                return {
                    "error": (
                        f"archive contains {len(infos)} members, above the "
                        f"{MAX_ARCHIVE_MEMBERS}-member safety limit."
                    )
                }

            normalized_name_counts: dict[str, int] = {}
            for info in infos:
                try:
                    normalized_name = normalize_archive_member(info.filename)
                except ValueError:
                    continue
                normalized_name_counts[normalized_name] = (
                    normalized_name_counts.get(normalized_name, 0) + 1
                )

            records: list[dict[str, Any]] = []
            candidate_counts: dict[str, int] = {}
            eligible_candidate_counts: dict[str, int] = {}
            unsafe_member_count = 0
            encrypted_member_count = 0
            symlink_member_count = 0
            oversized_member_count = 0
            high_ratio_member_count = 0
            total_uncompressed_bytes = 0
            total_compressed_bytes = 0
            for info in infos:
                total_uncompressed_bytes += info.file_size
                total_compressed_bytes += info.compress_size
                try:
                    normalized = normalize_archive_member(info.filename)
                    safe_path = True
                except ValueError:
                    normalized = info.filename.replace("\\", "/")[:MAX_TEXT_FIELD]
                    safe_path = False
                    unsafe_member_count += 1
                encrypted = bool(info.flag_bits & 0x1)
                if encrypted:
                    encrypted_member_count += 1
                is_symlink = zip_info_is_symlink(info)
                if is_symlink:
                    symlink_member_count += 1
                oversized = info.file_size > cfg.max_archive_member_bytes
                if oversized:
                    oversized_member_count += 1
                ratio = info.file_size / max(info.compress_size, 1)
                high_ratio = ratio > MAX_ARCHIVE_COMPRESSION_RATIO
                if high_ratio:
                    high_ratio_member_count += 1
                duplicate_name = safe_path and normalized_name_counts.get(normalized, 0) > 1
                candidate_types = archive_member_candidate_types(normalized) if safe_path else []
                parse_eligible = (
                    safe_path
                    and not info.is_dir()
                    and not is_symlink
                    and not encrypted
                    and not duplicate_name
                    and not oversized
                    and not high_ratio
                )
                for artifact_type in candidate_types:
                    candidate_counts[artifact_type] = candidate_counts.get(artifact_type, 0) + 1
                    if parse_eligible:
                        eligible_candidate_counts[artifact_type] = (
                            eligible_candidate_counts.get(artifact_type, 0) + 1
                        )
                if len(records) < member_limit:
                    records.append(
                        {
                            "member_path": normalized,
                            "size_bytes": info.file_size,
                            "compressed_size_bytes": info.compress_size,
                            "compression_ratio": round(ratio, 2),
                            "crc32": f"{info.CRC:08x}",
                            "is_directory": info.is_dir(),
                            "is_symlink": is_symlink,
                            "encrypted": encrypted,
                            "safe_path": safe_path,
                            "duplicate_name": duplicate_name,
                            "oversized": oversized,
                            "high_compression_ratio": high_ratio,
                            "parse_eligible": parse_eligible,
                            "candidate_artifact_types": candidate_types,
                        }
                    )
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        return {"error": f"could not inventory ZIP: {exc}"}

    try:
        archive_digest_after = sha256_file(source) if include_sha256 else None
    except OSError as exc:
        return {"error": f"could not re-hash ZIP after inventory: {exc}"}

    warnings: list[str] = []
    if len(infos) > member_limit:
        warnings.append(f"Archive inventory was truncated at max_members={member_limit}.")
    if unsafe_member_count:
        warnings.append(f"Archive contains {unsafe_member_count} unsafe member path(s).")
    if encrypted_member_count:
        warnings.append(f"Archive contains {encrypted_member_count} encrypted member(s).")
    duplicate_member_count = sum(
        count for count in normalized_name_counts.values() if count > 1
    )
    if duplicate_member_count:
        warnings.append(f"Archive contains {duplicate_member_count} duplicate-name member(s).")
    if symlink_member_count:
        warnings.append(f"Archive contains {symlink_member_count} symbolic-link member(s).")
    if oversized_member_count:
        warnings.append(
            f"Archive contains {oversized_member_count} member(s) above the configured size limit."
        )
    if high_ratio_member_count:
        warnings.append(
            f"Archive contains {high_ratio_member_count} member(s) above the compression-ratio limit."
        )
    if include_sha256 and archive_digest_before != archive_digest_after:
        warnings.append("The source archive changed during inventory.")
    artifact_coverage = {
        artifact_type: {
            "collection_status": (
                "PRESENT" if candidate_counts.get(artifact_type, 0) else "NOT_OBSERVED"
            ),
            "candidate_count": candidate_counts.get(artifact_type, 0),
            "parse_eligible_count": eligible_candidate_counts.get(artifact_type, 0),
            "blocked_candidate_count": (
                candidate_counts.get(artifact_type, 0)
                - eligible_candidate_counts.get(artifact_type, 0)
            ),
            "parse_status": "NOT_ATTEMPTED",
        }
        for artifact_type in ARCHIVE_COVERAGE_TYPES
    }
    return {
        "schema_version": "1.0",
        "status": "DEGRADED" if warnings else "SUCCESS",
        "collected_at_utc": utc_now(),
        "analysis_mode": "offline_zip_member_inventory",
        "input": {
            "path": str(source),
            "size_bytes": source.stat().st_size,
            "sha256_before": archive_digest_before,
            "sha256_after": archive_digest_after,
        },
        "member_count": len(infos),
        "returned_member_count": len(records),
        "total_uncompressed_bytes": total_uncompressed_bytes,
        "total_compressed_bytes": total_compressed_bytes,
        "unsafe_member_count": unsafe_member_count,
        "encrypted_member_count": encrypted_member_count,
        "duplicate_member_count": duplicate_member_count,
        "symlink_member_count": symlink_member_count,
        "oversized_member_count": oversized_member_count,
        "high_ratio_member_count": high_ratio_member_count,
        "artifact_candidate_counts": dict(sorted(candidate_counts.items())),
        "artifact_coverage": artifact_coverage,
        "members": records,
        "truncated": len(infos) > len(records),
        "warnings": warnings,
        "note": "; ".join(warnings) if warnings else None,
        "disclaimer": (
            "Artifact types are inferred from member names for routing only. Inventory does not "
            "validate member contents or establish collection completeness."
        ),
        "provenance": {
            "tool_name": "artifact-forensic-archive-inventory",
            "tool_version": "1.0.0",
            "evidence_digest": archive_digest_before,
            "source_archive": str(source),
            "analyzed_copy": False,
        },
    }


def read_csv_outputs(run_dir: Path, max_records: int) -> dict[str, Any]:
    """Read bounded rows from one or more EZ Tools CSV outputs."""
    output_files = sorted(run_dir.glob("*.csv"), key=lambda item: item.name.lower())
    records: list[dict[str, Any]] = []
    errors: list[str] = []
    record_count = 0
    file_summaries: list[dict[str, Any]] = []
    for path in output_files:
        try:
            size = path.stat().st_size
            with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as handle:
                reader = csv.DictReader(handle)
                fields = list(reader.fieldnames or [])[:MAX_CSV_COLUMNS]
                for row in reader:
                    record_count += 1
                    if len(records) < max_records:
                        records.append(
                            {
                                "source_csv": path.name,
                                **{
                                    str(field): _bounded_text(row.get(field))
                                    for field in fields
                                },
                            }
                        )
            file_summaries.append({"name": path.name, "size_bytes": size})
        except (OSError, csv.Error) as exc:
            if len(errors) < MAX_PARSE_ERRORS:
                errors.append(f"{path.name}: {exc}")
    return {
        "output_files": file_summaries,
        "record_count": record_count,
        "returned_record_count": len(records),
        "records": records,
        "parse_errors": errors,
        "truncated": record_count > len(records),
    }


def eztool_descriptor(cfg: Config, artifact_type: str) -> dict[str, Any]:
    normalized = str(artifact_type or "").strip().lower()
    specs = {
        "evtx": ("EvtxECmd", cfg.evtxecmd_exe_path, cfg.evtxecmd_expected_sha256),
        "prefetch": ("PECmd", cfg.pecmd_exe_path, cfg.pecmd_expected_sha256),
        "amcache": (
            "AmcacheParser",
            cfg.amcacheparser_exe_path,
            cfg.amcacheparser_expected_sha256,
        ),
        "registry": ("RECmd", cfg.recmd_exe_path, cfg.recmd_expected_sha256),
        "ntfs": ("MFTECmd", cfg.mftecmd_exe_path, cfg.mftecmd_expected_sha256),
    }
    if normalized not in specs:
        raise ValueError(f"artifact_type must be one of: {', '.join(EZTOOL_ARTIFACT_TYPES)}")
    label, path, expected = specs[normalized]
    return {
        "artifact_type": normalized,
        "label": label,
        "path": path,
        "expected_sha256": expected,
    }


def parse_windows_artifact_with_eztools_impl(
    cfg: Config,
    input_path: str,
    artifact_type: str,
    profile: str = "dfir",
    max_records: int = 500,
    use_registry_transaction_logs: bool = False,
) -> dict[str, Any]:
    """Parse one allowlisted Windows artifact with a pinned EZ Tools backend."""
    try:
        source = validate_artifact_file(input_path, cfg)
        record_limit = validate_max_records(max_records)
        descriptor = eztool_descriptor(cfg, artifact_type)
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}

    normalized = descriptor["artifact_type"]
    if normalized == "evtx" and source.suffix.lower() != ".evtx":
        return {"error": f"artifact_type=evtx requires a .evtx file: {source}"}
    if normalized == "prefetch" and source.suffix.lower() != ".pf":
        return {"error": f"artifact_type=prefetch requires a .pf file: {source}"}
    if normalized == "amcache" and source.name.lower() != "amcache.hve":
        return {"error": f"artifact_type=amcache requires a file named Amcache.hve: {source}"}

    integrity = executable_integrity(
        descriptor["path"],
        descriptor["expected_sha256"],
        descriptor["label"],
        require_pin=True,
    )
    if integrity["status"] == "FAILED":
        return {"error": integrity["error"], "integrity": integrity}

    batch_path = None
    if normalized == "registry":
        normalized_profile = str(profile or "dfir").strip().lower()
        batch_spec = RECMD_PROFILES.get(normalized_profile)
        if batch_spec is None:
            return {"error": f"profile must be one of: {', '.join(sorted(RECMD_PROFILES))}"}
        batch_name, expected_batch_sha256 = batch_spec
        batch_path = (DEFAULT_RECMD_BATCH_DIR / batch_name).resolve()
        if not batch_path.is_relative_to(DEFAULT_RECMD_BATCH_DIR.resolve()) or not batch_path.is_file():
            return {"error": f"bundled RECmd profile is missing or unsafe: {batch_path}"}
        actual_batch_sha256 = sha256_file(batch_path)
        if actual_batch_sha256.lower() != expected_batch_sha256.lower():
            return {"error": f"bundled RECmd profile SHA-256 mismatch: {batch_path.name}"}
    else:
        normalized_profile = None
        actual_batch_sha256 = None

    run_dir = cfg.work_dir / ("eztool_" + uuid.uuid4().hex)
    source_digest_before = sha256_file(source)
    args = ["-f", str(source)]
    if normalized == "prefetch":
        args.append("-q")
    if normalized == "registry" and batch_path is not None:
        args.extend(["--bn", str(batch_path)])
        if not use_registry_transaction_logs:
            args.append("--nl")
    args.extend(["--csv", str(run_dir), "--csvf", "result.csv"])

    try:
        execution = run_static_tool(
            descriptor["path"],
            args,
            run_dir,
            cfg.static_timeout,
        )
        parsed = read_csv_outputs(run_dir, record_limit)
        source_digest_after = sha256_file(source)
        if not parsed["output_files"]:
            detail = (execution["stderr"] or execution["stdout"]).strip()[:4000]
            return {
                "error": f"{descriptor['label']} did not produce CSV output.",
                "details": detail or f"exit code: {execution['exit_code']}",
                "integrity": integrity,
            }

        warnings: list[str] = []
        if execution["exit_code"] != 0:
            warnings.append(f"{descriptor['label']} returned exit code {execution['exit_code']}.")
        if execution["timed_out"]:
            warnings.append(f"Analysis exceeded the {cfg.static_timeout}-second timeout.")
        if execution["output_limited"]:
            warnings.append("Derived output reached the configured byte limit.")
        if parsed["parse_errors"]:
            warnings.append("One or more CSV outputs could not be fully parsed.")
        if parsed["truncated"]:
            warnings.append(f"Returned records were truncated at max_records={record_limit}.")
        if source_digest_before != source_digest_after:
            warnings.append("The source artifact changed during analysis.")
        return {
            "schema_version": "1.0",
            "status": "DEGRADED" if warnings else "SUCCESS",
            "collected_at_utc": utc_now(),
            "analysis_mode": "offline_windows_artifact_parser",
            "artifact_type": normalized,
            "profile": normalized_profile,
            "registry_transaction_logs_requested": (
                bool(use_registry_transaction_logs) if normalized == "registry" else None
            ),
            "input": {
                "path": str(source),
                "size_bytes": source.stat().st_size,
                "sha256_before": source_digest_before,
                "sha256_after": source_digest_after,
            },
            **parsed,
            "warnings": warnings,
            "note": "; ".join(warnings) if warnings else None,
            "disclaimer": (
                "Parsed artifact rows are bounded forensic facts. Their absence or presence is not "
                "a malicious verdict and must be correlated with collection coverage and timestamps."
            ),
            "provenance": {
                "tool_name": descriptor["label"],
                "tool_version": BUNDLED_EZTOOLS_VERSION,
                "evidence_digest": source_digest_before,
                "source_folder": str(source.parent),
                "analyzed_copy": False,
                "exit_code": execution["exit_code"],
                "analyzer_sha256": integrity["sha256"],
                "output_format": "csv",
                "profile": normalized_profile,
                "profile_sha256": actual_batch_sha256,
                "registry_transaction_logs_requested": (
                    bool(use_registry_transaction_logs) if normalized == "registry" else None
                ),
            },
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {"error": f"{descriptor['label']} execution failed: {exc}"}
    finally:
        if run_dir.exists():
            shutil.rmtree(run_dir, ignore_errors=True)


def _replace_text_paths(value: Any, replacements: dict[str, str]) -> Any:
    """Remove internal temporary paths from a nested response."""
    if isinstance(value, str):
        result = value
        for original, replacement_text in replacements.items():
            result = result.replace(original, replacement_text)
        return result
    if isinstance(value, list):
        return [_replace_text_paths(item, replacements) for item in value]
    if isinstance(value, dict):
        return {
            key: _replace_text_paths(item, replacements)
            for key, item in value.items()
        }
    return value


def validate_archive_companion_paths(
    primary_member: str,
    companion_member_paths: list[str] | None,
) -> list[str]:
    """Allow only adjacent Registry transaction logs for one selected hive."""
    companions = list(companion_member_paths or [])
    if len(companions) > MAX_ARCHIVE_COMPANION_MEMBERS:
        raise ValueError(
            f"companion_member_paths accepts at most {MAX_ARCHIVE_COMPANION_MEMBERS} entries."
        )
    primary = PurePosixPath(primary_member)
    allowed_names = {
        f"{primary.name}.LOG1".casefold(),
        f"{primary.name}.LOG2".casefold(),
    }
    normalized: list[str] = []
    seen: set[str] = set()
    for value in companions:
        candidate = normalize_archive_member(value)
        pure = PurePosixPath(candidate)
        if pure.parent != primary.parent or pure.name.casefold() not in allowed_names:
            raise ValueError(
                "Registry companions must be the selected hive's same-directory .LOG1/.LOG2 files."
            )
        folded = candidate.casefold()
        if folded in seen:
            raise ValueError(f"duplicate companion member requested: {candidate}")
        seen.add(folded)
        normalized.append(candidate)
    return normalized


def stream_archive_member_copy(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    normalized_member: str,
    destination: Path,
    cfg: Config,
) -> dict[str, Any]:
    """Stream one validated member to a new private file and hash the copy."""
    written = 0
    digest = hashlib.sha256()
    with archive.open(info, "r") as input_handle, open(destination, "xb") as output_handle:
        while True:
            chunk = input_handle.read(1024 * 1024)
            if not chunk:
                break
            written += len(chunk)
            if written > cfg.max_archive_member_bytes or written > info.file_size:
                raise ValueError(
                    "archive member expanded beyond its declared or configured size: "
                    f"{normalized_member}"
                )
            digest.update(chunk)
            output_handle.write(chunk)
    if written != info.file_size:
        raise ValueError(
            f"archive member size mismatch: expected {info.file_size}, extracted {written}: "
            f"{normalized_member}"
        )
    return {
        "member_path": normalized_member,
        "member_size_bytes": info.file_size,
        "member_compressed_size_bytes": info.compress_size,
        "member_crc32": f"{info.CRC:08x}",
        "candidate_artifact_types": archive_member_candidate_types(normalized_member),
        "member_sha256": digest.hexdigest(),
        "extracted_path": destination,
    }


def extract_archive_member_copies(
    cfg: Config,
    source: Path,
    member_path: str,
    companion_member_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Create bounded private copies of one member and optional Registry logs."""
    work = cfg.work_dir / ("archive_member_" + uuid.uuid4().hex)
    member_root = work / "member"
    try:
        member_root.mkdir(parents=True, exist_ok=False)
        with zipfile.ZipFile(source) as archive:
            primary_info, normalized_primary = select_zip_member(archive, member_path, cfg)
            normalized_companions = validate_archive_companion_paths(
                normalized_primary,
                companion_member_paths,
            )
            selected = [(primary_info, normalized_primary)]
            selected.extend(
                select_zip_member(archive, companion, cfg)
                for companion in normalized_companions
            )
            total_size = sum(info.file_size for info, _ in selected)
            if total_size > cfg.max_archive_member_bytes:
                raise ValueError(
                    "selected archive member copies total "
                    f"{total_size} bytes, above ARTIFACT_MAX_ARCHIVE_MEMBER_BYTES="
                    f"{cfg.max_archive_member_bytes}."
                )
            destination_names = [PurePosixPath(normalized).name for _, normalized in selected]
            if len({name.casefold() for name in destination_names}) != len(destination_names):
                raise ValueError("selected archive members would collide in the private work directory.")
            copied = [
                stream_archive_member_copy(
                    archive,
                    info,
                    normalized,
                    member_root / PurePosixPath(normalized).name,
                    cfg,
                )
                for info, normalized in selected
            ]
        return {
            "work": work,
            "member_root": member_root,
            "primary": copied[0],
            "companions": copied[1:],
        }
    except Exception:
        shutil.rmtree(work, ignore_errors=True)
        raise


def run_archive_member_analysis_impl(
    cfg: Config,
    archive_path: str,
    member_path: str,
    analyzer: Callable[[Config, str], dict[str, Any]],
    *,
    analysis_mode: str,
    coverage_type: str,
    companion_member_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Safely copy selected ZIP members, run one read-only analyzer, and clean up."""
    try:
        source = validate_archive_file(archive_path, cfg)
        archive_size = source.stat().st_size
        archive_digest_before = sha256_file(source)
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}

    extracted: dict[str, Any] | None = None
    result: dict[str, Any]
    member_digest_after: str | None = None
    try:
        extracted = extract_archive_member_copies(
            cfg,
            source,
            member_path,
            companion_member_paths,
        )
        primary = extracted["primary"]
        member_cfg = replace(
            cfg,
            evidence_roots=(extracted["member_root"].resolve(),),
            max_file_bytes=cfg.max_archive_member_bytes,
        )
        result = analyzer(member_cfg, str(primary["extracted_path"]))
        member_digest_after = sha256_file(primary["extracted_path"])
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as exc:
        result = {"error": f"could not safely analyze archive member: {exc}"}

    try:
        archive_digest_after = sha256_file(source)
    except OSError as exc:
        archive_digest_after = None
        result = {"error": f"could not re-hash ZIP after member analysis: {exc}"}

    replacements: dict[str, str] = {}
    if extracted is not None:
        work = extracted["work"]
        primary = extracted["primary"]
        for record in [primary, *extracted["companions"]]:
            replacements[str(record["extracted_path"])] = f"{source}::{record['member_path']}"
        replacements[str(work)] = "[internal work directory]"
        shutil.rmtree(work, ignore_errors=True)
    result = _replace_text_paths(result, replacements)

    primary_metadata = extracted["primary"] if extracted is not None else None
    companion_metadata = extracted["companions"] if extracted is not None else []
    if primary_metadata is not None:
        normalized_member = primary_metadata["member_path"]
    else:
        try:
            normalized_member = normalize_archive_member(member_path)
        except ValueError:
            normalized_member = str(member_path or "")[:MAX_TEXT_FIELD]
    public_input: dict[str, Any] = {
        "archive_path": str(source),
        "archive_size_bytes": archive_size,
        "archive_sha256_before": archive_digest_before,
        "archive_sha256_after": archive_digest_after,
        "member_path": normalized_member,
    }
    if primary_metadata is not None:
        public_input.update(
            {
                key: value
                for key, value in primary_metadata.items()
                if key not in {"extracted_path", "member_sha256", "member_path"}
            }
        )
        public_input["member_sha256_before"] = primary_metadata["member_sha256"]
        public_input["member_sha256_after"] = member_digest_after
    public_input["companion_members"] = [
        {
            key: value
            for key, value in record.items()
            if key != "extracted_path"
        }
        for record in companion_metadata
    ]
    result["input"] = public_input

    provenance = result.get("provenance") if isinstance(result.get("provenance"), dict) else {}
    provenance.pop("source_folder", None)
    provenance.update(
        {
            "evidence_digest": (
                primary_metadata["member_sha256"] if primary_metadata is not None else None
            ),
            "source_archive": str(source),
            "source_member": normalized_member,
            "source_companion_members": [
                record["member_path"] for record in companion_metadata
            ],
            "archive_digest": archive_digest_before,
            "analyzed_copy": True,
        }
    )
    result["provenance"] = provenance

    warnings = result.get("warnings") if isinstance(result.get("warnings"), list) else []
    if archive_digest_after != archive_digest_before:
        warnings.append("The source archive changed during member analysis.")
    if (
        primary_metadata is not None
        and member_digest_after is not None
        and member_digest_after != primary_metadata["member_sha256"]
    ):
        warnings.append("The internal member copy changed during analysis.")
    if warnings:
        result["warnings"] = warnings
        result["note"] = "; ".join(warnings)
        if "error" not in result:
            result["status"] = "DEGRADED"
    if "error" not in result:
        result["analysis_mode"] = analysis_mode
    if "error" in result:
        parse_status = "FAILED"
    elif result.get("status") == "DEGRADED":
        parse_status = "PARSED_WITH_LIMITATIONS"
    else:
        parse_status = "PARSED"
    result["artifact_coverage"] = {
        coverage_type: {
            "collection_status": "PRESENT" if primary_metadata is not None else "UNCONFIRMED",
            "selected_member": normalized_member,
            "parse_status": parse_status,
            "companion_member_count": len(companion_metadata),
        }
    }
    result["copy_note"] = (
        "The selected member and any explicitly allowed companions were analyzed only from "
        "private temporary copies that were deleted before return."
    )
    return result


def parse_archive_member_with_eztools_impl(
    cfg: Config,
    archive_path: str,
    member_path: str,
    artifact_type: str,
    profile: str = "dfir",
    max_records: int = 500,
    companion_member_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Parse one exact ZIP member and optional Registry logs with EZ Tools."""
    try:
        record_limit = validate_max_records(max_records)
        descriptor = eztool_descriptor(cfg, artifact_type)
        normalized_type = descriptor["artifact_type"]
        if companion_member_paths and normalized_type != "registry":
            raise ValueError("companion_member_paths is supported only for artifact_type=registry.")
    except ValueError as exc:
        return {"error": str(exc)}
    return run_archive_member_analysis_impl(
        cfg,
        archive_path,
        member_path,
        lambda member_cfg, extracted_path: parse_windows_artifact_with_eztools_impl(
            member_cfg,
            extracted_path,
            normalized_type,
            profile,
            record_limit,
            bool(companion_member_paths),
        ),
        analysis_mode="offline_zip_member_windows_artifact_parser",
        coverage_type=normalized_type,
        companion_member_paths=companion_member_paths,
    )


def _bounded_text(value: Any, limit: int = MAX_TEXT_FIELD) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "...[TRUNCATED]"


def _bounded_list(value: Any, limit: int = 50) -> list[Any]:
    if value is None:
        return []
    rows = value if isinstance(value, list) else [value]
    bounded: list[Any] = []
    for row in rows[:limit]:
        if isinstance(row, (str, int, float, bool)) or row is None:
            bounded.append(_bounded_text(row))
        elif isinstance(row, dict):
            bounded.append({str(k): _bounded_text(v) for k, v in list(row.items())[:20]})
        else:
            bounded.append(_bounded_text(row))
    return bounded


def _bounded_metadata(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _bounded_text(item) for key, item in list(value.items())[:50]}
    if isinstance(value, list):
        return _bounded_list(value, 50)
    return _bounded_text(value)


def _match_count(value: Any) -> int:
    if isinstance(value, (list, dict, tuple, set)):
        return len(value)
    return 1 if value else 0


def shape_capa_document(document: dict[str, Any], max_capabilities: int) -> dict[str, Any]:
    rules = document.get("rules")
    if not isinstance(rules, dict):
        raise ValueError("capa JSON result has no rules object.")
    capabilities: list[dict[str, Any]] = []
    for rule_key, value in rules.items():
        if not isinstance(value, dict):
            continue
        meta = value.get("meta") if isinstance(value.get("meta"), dict) else {}
        capabilities.append(
            {
                "name": _bounded_text(meta.get("name") or rule_key),
                "namespace": _bounded_text(meta.get("namespace")),
                "scope": _bounded_text(meta.get("scope")),
                "description": _bounded_text(meta.get("description")),
                "authors": _bounded_list(meta.get("authors") or meta.get("author"), 20),
                "attack": _bounded_list(meta.get("att&ck") or meta.get("attack"), 50),
                "mbc": _bounded_list(meta.get("mbc"), 50),
                "references": _bounded_list(meta.get("references"), 20),
                "library_rule": bool(meta.get("lib")),
                "match_count": _match_count(value.get("matches")),
            }
        )
    capabilities.sort(key=lambda row: str(row.get("name") or "").lower())
    metadata = document.get("meta") if isinstance(document.get("meta"), dict) else {}
    sample = metadata.get("sample") if isinstance(metadata.get("sample"), dict) else {}
    analysis = metadata.get("analysis") if isinstance(metadata.get("analysis"), dict) else {}
    return {
        "capability_count": len(capabilities),
        "returned_capability_count": min(len(capabilities), max_capabilities),
        "capabilities": capabilities[:max_capabilities],
        "truncated": len(capabilities) > max_capabilities,
        "capa_result_meta": {
            "version": _bounded_text(metadata.get("version")),
            "timestamp": _bounded_text(metadata.get("timestamp")),
            "sample_hashes": sample.get("hashes") if isinstance(sample.get("hashes"), dict) else {},
            "format": _bounded_text(analysis.get("format")),
            "os": _bounded_text(analysis.get("os")),
            "arch": _bounded_text(analysis.get("arch")),
            "extractor": _bounded_text(analysis.get("extractor")),
        },
    }


def shape_yarax_document(document: Any, max_matches: int) -> dict[str, Any]:
    documents = document if isinstance(document, list) else [document]
    normalized: list[dict[str, Any]] = []
    for item in documents:
        if not isinstance(item, dict):
            continue
        rules: list[Any] = []
        if isinstance(item.get("matches"), list):
            rules.extend(item["matches"])
        if isinstance(item.get("rules"), list):
            rules.extend(item["rules"])
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            metadata = rule.get("metadata")
            if not isinstance(metadata, (dict, list)):
                metadata = rule.get("meta") if isinstance(rule.get("meta"), (dict, list)) else None
            normalized.append(
                {
                    "identifier": _bounded_text(rule.get("identifier") or rule.get("rule")),
                    "namespace": _bounded_text(rule.get("namespace")),
                    "file": _bounded_text(rule.get("file") or item.get("path")),
                    "tags": _bounded_list(rule.get("tags"), 50),
                    "metadata": _bounded_metadata(metadata),
                }
            )
    return {
        "match_count": len(normalized),
        "returned_match_count": min(len(normalized), max_matches),
        "matches": normalized[:max_matches],
        "truncated": len(normalized) > max_matches,
    }


def digest_rule_set(rule_files: list[Path]) -> str:
    digest = hashlib.sha256()
    for path in rule_files:
        digest.update(str(path).encode("utf-8", errors="replace"))
        digest.update(b"\0")
        digest.update(sha256_file(path).encode("ascii"))
        digest.update(b"\0")
    return digest.hexdigest()


def read_jsonl(path: Path, max_records: int) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    errors: list[str] = []
    valid_count = 0
    line_count = 0
    with open(path, "rb") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            line_count += 1
            if not raw_line.strip():
                continue
            if len(raw_line) > MAX_JSONL_LINE_BYTES:
                if len(errors) < MAX_PARSE_ERRORS:
                    errors.append(f"line {line_number} exceeded the {MAX_JSONL_LINE_BYTES}-byte limit")
                continue
            try:
                row = json.loads(raw_line.decode("utf-8-sig"))
            except (UnicodeError, json.JSONDecodeError) as exc:
                if len(errors) < MAX_PARSE_ERRORS:
                    errors.append(f"line {line_number}: {exc}")
                continue
            if not isinstance(row, dict):
                if len(errors) < MAX_PARSE_ERRORS:
                    errors.append(f"line {line_number}: expected a JSON object")
                continue
            valid_count += 1
            if len(records) < max_records:
                records.append(row)
    return {
        "line_count": line_count,
        "record_count": valid_count,
        "returned_record_count": len(records),
        "records": records,
        "parse_errors": errors,
        "truncated": valid_count > len(records),
    }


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


def get_artifact_forensic_info_impl(cfg: Config) -> dict[str, Any]:
    hayabusa_integrity = integrity_status(cfg)
    hayabusa_version = None
    hayabusa_probe_exit = None
    if hayabusa_integrity["status"] == "SUCCESS":
        try:
            exit_code, stdout, stderr = run_hayabusa(cfg, ["help"], timeout=min(cfg.timeout, 30))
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
        "capa": analyzer_descriptor(
            cfg.capa_exe_path,
            cfg.capa_expected_sha256,
            "capa",
            ["--version"],
        ),
        "yara": analyzer_descriptor(
            cfg.yara_exe_path,
            cfg.yara_expected_sha256,
            "YARA",
            ["--version"],
            optional=True,
        ),
        "yara_x": analyzer_descriptor(
            cfg.yarax_exe_path,
            cfg.yarax_expected_sha256,
            "YARA-X",
            ["--version"],
            optional=True,
        ),
        "evtxecmd": analyzer_descriptor(
            cfg.evtxecmd_exe_path,
            cfg.evtxecmd_expected_sha256,
            "EvtxECmd",
            ["--version"],
        ),
        "pecmd": analyzer_descriptor(
            cfg.pecmd_exe_path,
            cfg.pecmd_expected_sha256,
            "PECmd",
            ["--version"],
        ),
        "amcacheparser": analyzer_descriptor(
            cfg.amcacheparser_exe_path,
            cfg.amcacheparser_expected_sha256,
            "AmcacheParser",
            ["--version"],
        ),
        "recmd": analyzer_descriptor(
            cfg.recmd_exe_path,
            cfg.recmd_expected_sha256,
            "RECmd",
            ["--version"],
        ),
        "mftecmd": analyzer_descriptor(
            cfg.mftecmd_exe_path,
            cfg.mftecmd_expected_sha256,
            "MFTECmd",
            ["--version"],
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
) -> dict[str, Any]:
    try:
        source, source_kind = validate_input_path(input_path, cfg)
        level = validate_min_level(min_level)
        record_limit = validate_max_records(max_records)
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}

    source_digest_before = sha256_file(source) if source_kind == "file" else None

    integrity = integrity_status(cfg)
    if integrity["status"] == "FAILED":
        return {"error": integrity["error"], "integrity": integrity}

    run_dir = cfg.work_dir / ("run_" + uuid.uuid4().hex)
    output_path = run_dir / "timeline.jsonl"
    try:
        run_dir.mkdir(parents=True, exist_ok=False)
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
            "-N",
            "-K",
            "-O",
            "-C",
            "-m",
            level,
            "-p",
            "standard",
        ]
        exit_code, stdout, stderr = run_hayabusa(cfg, args)
        if not output_path.is_file():
            detail = (stderr or stdout).strip()[:4000]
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

        parsed = read_jsonl(output_path, record_limit)
        source_digest_after = sha256_file(source) if source_kind == "file" else None
        warnings: list[str] = []
        if exit_code != 0:
            warnings.append(f"Hayabusa returned non-zero exit code {exit_code}.")
        if parsed["parse_errors"]:
            warnings.append("One or more JSONL rows could not be parsed.")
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
            },
        }
    except subprocess.TimeoutExpired:
        return {"error": f"Hayabusa exceeded the configured timeout of {cfg.timeout} seconds."}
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

    integrity = executable_integrity(
        cfg.capa_exe_path,
        cfg.capa_expected_sha256,
        "capa",
        require_pin=True,
    )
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
            warnings.append(_bounded_text(stderr) or "capa returned a warning.")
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
        execution = run_static_tool(executable, args, run_dir, cfg.static_timeout + 10)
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
            warnings.append(_bounded_text(stderr) or f"{backend_name} returned a warning.")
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


def inspect_archive_member_binary_impl(
    cfg: Config,
    archive_path: str,
    member_path: str,
    include_strings: bool = True,
    max_strings: int = 100,
) -> dict[str, Any]:
    """Inspect one exact ZIP member as a bounded binary-analysis copy."""
    return run_archive_member_analysis_impl(
        cfg,
        archive_path,
        member_path,
        lambda member_cfg, extracted_path: inspect_binary_file_impl(
            member_cfg,
            extracted_path,
            include_strings,
            max_strings,
        ),
        analysis_mode="offline_zip_member_binary_inspection",
        coverage_type="file",
    )


def analyze_evtx_archive_member_with_hayabusa_impl(
    cfg: Config,
    archive_path: str,
    member_path: str,
    min_level: str = "medium",
    max_records: int = 500,
) -> dict[str, Any]:
    """Run Hayabusa against one exact EVTX member from a private copy."""
    return run_archive_member_analysis_impl(
        cfg,
        archive_path,
        member_path,
        lambda member_cfg, extracted_path: analyze_evtx_with_hayabusa_impl(
            member_cfg,
            extracted_path,
            min_level,
            max_records,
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
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Inventory and optionally hash one allowlisted evidence file or folder."""
    data = inventory_evidence_path_impl(
        CONFIG,
        input_path,
        recursive,
        include_sha256,
        max_files,
    )
    resolved_input = _resolve(input_path)
    return artifact_response(
        response_format,
        "inventory_evidence_path",
        data,
        "artifact_file" if resolved_input.is_file() else "artifact_folder",
        input_path,
    )


@mcp.tool(annotations=OFFLINE_READ_ONLY_ANNOTATIONS)
@audited(LEDGER)
def inventory_archive_members(
    archive_path: str,
    max_members: int = 1000,
    include_sha256: bool = True,
    response_format: str = EVIDENCE_RESPONSE_FORMAT,
) -> Any:
    """Inventory one allowlisted ZIP without extracting member contents.

    Returns bounded member metadata and name-based candidate artifact types.
    Unsafe, encrypted, duplicate, or oversized entries remain non-executable
    metadata and are never extracted by this tool.
    """
    data = inventory_archive_members_impl(
        CONFIG,
        archive_path,
        max_members,
        include_sha256,
    )
    return artifact_response(
        response_format,
        "inventory_archive_members",
        data,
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
    """Inspect one exact ZIP member from a deleted private copy without execution."""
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
) -> Any:
    """Parse one allowlisted EVTX, Prefetch, Amcache, Registry, or NTFS artifact.

    artifact_type is one of evtx, prefetch, amcache, registry, or ntfs. Registry
    parsing uses a fixed bundled RECmd profile: dfir, registry_aseps,
    system_aseps, software_aseps, or user_activity. Source artifacts are never
    executed or modified; bounded derived CSV output is deleted after return.
    """
    data = parse_windows_artifact_with_eztools_impl(
        CONFIG,
        input_path,
        artifact_type,
        profile,
        max_records,
    )
    return artifact_response(
        response_format,
        "parse_windows_artifact_with_eztools",
        data,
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
) -> Any:
    """Parse one exact Windows artifact member from an allowlisted ZIP.

    The selected member is validated against traversal, symlink, encryption,
    duplicate-name, size, and compression-ratio limits, streamed to an internal
    temporary copy, parsed with the pinned EZ Tools backend, and deleted before
    return. The source ZIP is hashed before and after and is never modified.
    artifact_type and Registry profile semantics match
    parse_windows_artifact_with_eztools. For Registry hives, companion_member_paths
    may contain only the same-directory hive.LOG1 and hive.LOG2 members.
    """
    data = parse_archive_member_with_eztools_impl(
        CONFIG,
        archive_path,
        member_path,
        artifact_type,
        profile,
        max_records,
        companion_member_paths,
    )
    return artifact_response(
        response_format,
        "parse_archive_member_with_eztools",
        data,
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
) -> Any:
    """Analyze an allowlisted offline EVTX file/folder and return bounded leads."""
    data = analyze_evtx_with_hayabusa_impl(CONFIG, input_path, min_level, max_records)
    target_type = "artifact_file" if str(input_path).lower().endswith(".evtx") else "artifact_folder"
    return artifact_response(
        response_format,
        "analyze_evtx_with_hayabusa",
        data,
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
) -> Any:
    """Analyze one exact EVTX ZIP member through a deleted private copy."""
    data = analyze_evtx_archive_member_with_hayabusa_impl(
        CONFIG,
        archive_path,
        member_path,
        min_level,
        max_records,
    )
    return artifact_response(
        response_format,
        "analyze_evtx_archive_member_with_hayabusa",
        data,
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
    """Infer static capabilities from one exact ZIP member private copy."""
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
    """Scan one exact ZIP member private copy with allowlisted YARA rules."""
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

"""Hashing, entropy, file-format detection, PE structure, and bounded strings."""

from __future__ import annotations

from collections import Counter
import hashlib
import math
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from artifact_forensic.common import _bounded_text, utc_now
from artifact_forensic.config import Config
from artifact_forensic.limits import ASCII_STRING_RE, MAX_FILE_STRINGS, UTF16LE_STRING_RE
from artifact_forensic.paths import validate_artifact_file, validate_bounded_count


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
    counts: Counter[int] = Counter()
    total = 0
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            total += len(chunk)
            for digest in hashes.values():
                digest.update(chunk)
            counts.update(chunk)
    entropy = _shannon_entropy(counts, total)
    return {
        "size_bytes": total,
        "hashes": {name: digest.hexdigest() for name, digest in hashes.items()},
        "entropy": round(entropy, 4),
    }


def _shannon_entropy(counts: Counter[int], total: int) -> float:
    entropy = 0.0
    if total:
        for count in counts.values():
            probability = count / total
            entropy -= probability * math.log2(probability)
    return round(entropy, 4)


def stream_region_entropy(handle: Any, offset: int, size: int) -> float | None:
    if size <= 0:
        return 0.0
    counts: Counter[int] = Counter()
    total = 0
    handle.seek(offset)
    remaining = size
    while remaining > 0:
        chunk = handle.read(min(1024 * 1024, remaining))
        if not chunk:
            break
        total += len(chunk)
        remaining -= len(chunk)
        counts.update(chunk)
    if not total:
        return None
    return _shannon_entropy(counts, total)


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


def registry_hive_sequence_numbers(path: Path) -> tuple[int, int] | None:
    """Primary and secondary sequence numbers of a regf hive; they differ when it is dirty."""
    with path.open("rb") as handle:
        header = handle.read(12)
    if len(header) < 12 or not header.startswith(b"regf"):
        return None
    primary, secondary = struct.unpack_from("<II", header, 4)
    return primary, secondary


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
        # Section ranges may overlap, so up to 96 sections could each claim the
        # whole file. A range read once is not read again, and entropy is
        # computed for at most twice the file's size in total; past that budget a
        # section's entropy is None and the section is named in an observation.
        entropy_budget = 2 * file_size
        entropy_by_range: dict[tuple[int, int], float | None] = {}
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
            region = (raw_offset, valid_raw_size)
            if region in entropy_by_range:
                entropy = entropy_by_range[region]
            elif valid_raw_size <= entropy_budget:
                entropy = stream_region_entropy(handle, raw_offset, valid_raw_size)
                entropy_budget -= valid_raw_size
                entropy_by_range[region] = entropy
            else:
                entropy = None
                observations.append("section_entropy_budget_exceeded")
                observations.append(f"section_entropy_not_computed:{name}")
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

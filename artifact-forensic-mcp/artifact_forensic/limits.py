"""Size, count, and time limits plus shared patterns."""

from __future__ import annotations

import re
import subprocess

DEFAULT_TIMEOUT = 300
DEFAULT_STATIC_TIMEOUT = 180
DEFAULT_MAX_FILE_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024
DEFAULT_MAX_ARCHIVE_MEMBER_BYTES = 2 * 1024 * 1024 * 1024
MAX_STATIC_OUTPUT_BYTES = 16 * 1024 * 1024
# EZ Tools write CSV files that are read row by row; a full $MFT needs far more room than
# capa or YARA output. stdout/stderr stay bounded by MAX_STATIC_OUTPUT_BYTES.
MAX_EZTOOL_OUTPUT_BYTES = 1024 * 1024 * 1024
MAX_CAPABILITIES_LIMIT = 500
MAX_YARA_MATCHES_LIMIT = 1000
MAX_RULE_FILES = 64
MAX_TEXT_FIELD = 2000
MAX_RAW_MATCH_LINE = 8000
MAX_RECORDS_LIMIT = 1000
MAX_JSONL_LINE_BYTES = 2 * 1024 * 1024
# Everything a Hayabusa timeline run may write under its run directory. Crafted
# EVTX input can make Hayabusa emit detections without end; the run is stopped
# past this size instead of filling the disk.
MAX_HAYABUSA_OUTPUT_BYTES = 1024 * 1024 * 1024
MAX_PARSE_ERRORS = 20
MAX_INVENTORY_FILES = 5000
MAX_INVENTORY_HASH_BYTES = 512 * 1024 * 1024
MAX_CSV_COLUMNS = 200
MAX_CSV_LINE_CHARS = 4 * 1024 * 1024
MAX_FILE_STRINGS = 500
MAX_HASH_MANIFEST_ENTRIES = 1000
MAX_HASH_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_HASH_VERIFICATION_BYTES = 2 * 1024 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 10000
MAX_ARCHIVE_COMPRESSION_RATIO = 1000.0
# Small system files that are mostly zeros shrink by up to 1032:1; below this size only
# the byte limits count.
ARCHIVE_RATIO_CHECK_MIN_BYTES = 16 * 1024 * 1024
MAX_ARCHIVE_COMPANION_MEMBERS = 2
EZTOOL_ARTIFACT_TYPES = ("evtx", "prefetch", "amcache", "registry", "ntfs")
ARCHIVE_COVERAGE_TYPES = (*EZTOOL_ARTIFACT_TYPES, "executable")
EXECUTABLE_MEMBER_SUFFIXES = {".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx"}
MIN_LEVELS = ("informational", "low", "medium", "high", "critical")
HAYABUSA_VERSION_RE = re.compile(r"Hayabusa\s+v([0-9]+(?:\.[0-9]+)+)", re.IGNORECASE)
ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{6,}")
UTF16LE_STRING_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
SHA256_MANIFEST_RE = re.compile(r"^([0-9a-fA-F]{64})(?:\s+\*?(.+?))?\s*$")
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

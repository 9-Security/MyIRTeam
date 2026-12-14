"""Schema versions, size, count, and time limits."""

from __future__ import annotations

import re
import subprocess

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
# JSON read sizes: an ingested report is untrusted input; an engine summary is
# produced by the verified engine but grows with the evidence.
MAX_INGESTED_REPORT_BYTES = 64 * 1024 * 1024
MAX_ENGINE_SUMMARY_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_ZIP_BYTES = 8 * 1024 * 1024 * 1024
DEFAULT_MAX_ZIP_MEMBER_BYTES = 4 * 1024 * 1024 * 1024
DEFAULT_MAX_ZIP_TOTAL_BYTES = 16 * 1024 * 1024 * 1024
MAX_ZIP_MEMBERS = 20000
MAX_ZIP_COMPRESSION_RATIO = 1000.0
# Windows keeps small system files that are mostly zeros, and deflate shrinks them by up
# to 1032:1. Below this size only the byte limits count.
ZIP_RATIO_CHECK_MIN_BYTES = 16 * 1024 * 1024
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

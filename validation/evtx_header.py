"""Bounded EVTX file/chunk header reader (stdlib only).

Offsets follow libevtx EVTX documentation:
https://github.com/libyal/libevtx/blob/main/documentation/Windows%20XML%20Event%20Log%20(EVTX).asciidoc

The returned ``record_count`` is the sum of (last - first + 1) over the chunks the
file header lists that pass magic and ordering checks; valid chunks found past the
listed count are reported in ``records_beyond_header`` only. That counts event *record numbers* reserved
in each chunk, not necessarily records EvtxECmd can parse when chunks are corrupt.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, TypedDict

FILE_HEADER_MAGIC = b"ElfFile\x00"
CHUNK_MAGIC = b"ElfChnk\x00"
FILE_HEADER_BLOCK_SIZE = 4096
CHUNK_SIZE = 65536
CHUNK_HEADER_BYTES = 128
# An empty chunk (no records written yet) stores 0xFFFFFFFFFFFFFFFF as its last record number.
EMPTY_CHUNK_LAST_RECORD = 0xFFFFFFFFFFFFFFFF
# A record is at least 24 bytes (header + size copy), so a 64 KiB chunk cannot hold more.
MAX_RECORDS_PER_CHUNK = (CHUNK_SIZE - 512) // 24
FILE_HEADER_CHUNK_COUNT_OFFSET = 42  # uint16 LE "number of chunks" per libevtx


class EvtxHeaderStats(TypedDict):
    record_count: int
    chunks_valid: int
    chunks_invalid: int
    chunks_beyond_header: int
    records_beyond_header: int
    error: str | None


def _empty_stats(error: str | None = None) -> EvtxHeaderStats:
    return {
        "record_count": 0,
        "chunks_valid": 0,
        "chunks_invalid": 0,
        "chunks_beyond_header": 0,
        "records_beyond_header": 0,
        "error": error,
    }


def _chunk_record_total(header: bytes) -> tuple[int, bool]:
    if len(header) < 24 or header[:8] != CHUNK_MAGIC:
        return 0, False
    first, last = struct.unpack_from("<QQ", header, 8)
    if last == EMPTY_CHUNK_LAST_RECORD:
        return 0, True
    if last < first or last - first + 1 > MAX_RECORDS_PER_CHUNK:
        return 0, False
    return int(last - first + 1), True


def read_evtx_header(path: Path) -> EvtxHeaderStats:
    """Read EVTX headers only (seek-based); never raises on untrusted input."""
    try:
        size = path.stat().st_size
    except OSError as exc:
        return _empty_stats(str(exc))

    if size < len(FILE_HEADER_MAGIC):
        return _empty_stats("file too small for EVTX header")

    chunk_cap = size // CHUNK_SIZE
    data_chunks = (
        max(0, (size - FILE_HEADER_BLOCK_SIZE) // CHUNK_SIZE) if size >= FILE_HEADER_BLOCK_SIZE else 0
    )

    try:
        with path.open("rb") as handle:
            file_head = handle.read(FILE_HEADER_CHUNK_COUNT_OFFSET + 2)
            if len(file_head) < FILE_HEADER_CHUNK_COUNT_OFFSET + 2:
                return _empty_stats("truncated EVTX file header")
            if file_head[:8] != FILE_HEADER_MAGIC:
                return _empty_stats("invalid EVTX file magic")
            header_chunk_count = struct.unpack_from("<H", file_head, FILE_HEADER_CHUNK_COUNT_OFFSET)[0]

            stats = _empty_stats()
            scan_listed = min(header_chunk_count, data_chunks, chunk_cap)

            for index in range(scan_listed):
                offset = FILE_HEADER_BLOCK_SIZE + index * CHUNK_SIZE
                handle.seek(offset)
                chunk_head = handle.read(CHUNK_HEADER_BYTES)
                records, valid = _chunk_record_total(chunk_head)
                if valid:
                    stats["chunks_valid"] += 1
                    stats["record_count"] += records
                else:
                    stats["chunks_invalid"] += 1

            index = header_chunk_count
            while index < data_chunks and index < chunk_cap:
                offset = FILE_HEADER_BLOCK_SIZE + index * CHUNK_SIZE
                if offset + CHUNK_SIZE > size:
                    break
                handle.seek(offset)
                chunk_head = handle.read(CHUNK_HEADER_BYTES)
                if len(chunk_head) < 8 or chunk_head[:8] != CHUNK_MAGIC:
                    break
                records, valid = _chunk_record_total(chunk_head)
                if not valid:
                    break
                # Chunks past the header's chunk count can hold stale records from before the
                # log wrapped, so they are reported separately and not added to record_count.
                stats["chunks_beyond_header"] += 1
                stats["records_beyond_header"] += records
                index += 1

            return stats
    except OSError as exc:
        return _empty_stats(str(exc))


def evtx_header_dict(path: Path) -> dict[str, Any]:
    """JSON-serializable view of :func:`read_evtx_header`."""
    stats = read_evtx_header(path)
    return dict(stats)

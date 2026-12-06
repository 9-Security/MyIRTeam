"""Bounded EVTX file/chunk header reader (stdlib only).

Offsets follow libevtx EVTX documentation:
https://github.com/libyal/libevtx/blob/main/documentation/Windows%20XML%20Event%20Log%20(EVTX).asciidoc

The returned ``record_count`` is the sum of (last - first + 1) over the chunks the
file header lists that pass magic and ordering checks; valid chunks found past the
listed count are reported in ``records_beyond_header`` only unless they are contiguous
continuations of the active log (``chunks_contiguous_beyond_header``). That counts event
*record numbers* reserved in each chunk, not necessarily records EvtxECmd can parse when
chunks are corrupt.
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
FILE_HEADER_FLAGS_OFFSET = 120  # uint32 LE file flags (0x1 dirty, 0x2 full)
MAX_BEYOND_HEADER_CHUNKS = 65536


class EvtxHeaderStats(TypedDict):
    record_count: int
    chunks_valid: int
    chunks_invalid: int
    chunks_beyond_header: int
    chunks_contiguous_beyond_header: int
    records_beyond_header: int
    file_flags: int | None
    error: str | None


def _empty_stats(error: str | None = None) -> EvtxHeaderStats:
    return {
        "record_count": 0,
        "chunks_valid": 0,
        "chunks_invalid": 0,
        "chunks_beyond_header": 0,
        "chunks_contiguous_beyond_header": 0,
        "records_beyond_header": 0,
        "file_flags": None,
        "error": error,
    }


def _chunk_record_total(header: bytes) -> tuple[int, bool, int | None]:
    """Return (record_total, valid, last_record_number)."""
    if len(header) < 24 or header[:8] != CHUNK_MAGIC:
        return 0, False, None
    first, last = struct.unpack_from("<QQ", header, 8)
    if first == 0:
        return 0, False, None
    if last == EMPTY_CHUNK_LAST_RECORD:
        return 0, True, None
    if last < first or last - first + 1 > MAX_RECORDS_PER_CHUNK:
        return 0, False, None
    return int(last - first + 1), True, int(last)


def read_evtx_header(path: Path) -> EvtxHeaderStats:
    """Read EVTX headers only (seek-based); never raises on untrusted input."""
    try:
        size = path.stat().st_size
    except OSError as exc:
        return _empty_stats(str(exc))

    if size < len(FILE_HEADER_MAGIC):
        return _empty_stats("file too small for EVTX header")
    if size < FILE_HEADER_BLOCK_SIZE:
        return _empty_stats("truncated EVTX file header")

    chunk_cap = size // CHUNK_SIZE
    data_chunks = (
        max(0, (size - FILE_HEADER_BLOCK_SIZE) // CHUNK_SIZE) if size >= FILE_HEADER_BLOCK_SIZE else 0
    )

    try:
        with path.open("rb") as handle:
            file_head = handle.read(FILE_HEADER_FLAGS_OFFSET + 4)
            if len(file_head) < FILE_HEADER_CHUNK_COUNT_OFFSET + 2:
                return _empty_stats("truncated EVTX file header")
            if file_head[:8] != FILE_HEADER_MAGIC:
                return _empty_stats("invalid EVTX file magic")
            header_chunk_count = struct.unpack_from("<H", file_head, FILE_HEADER_CHUNK_COUNT_OFFSET)[0]
            file_flags: int | None = None
            if len(file_head) >= FILE_HEADER_FLAGS_OFFSET + 4:
                file_flags = struct.unpack_from("<I", file_head, FILE_HEADER_FLAGS_OFFSET)[0]

            stats = _empty_stats()
            stats["file_flags"] = file_flags
            scan_listed = min(header_chunk_count, data_chunks, chunk_cap)

            highest_last_in_log: int | None = None
            listed_empty = False
            for index in range(scan_listed):
                offset = FILE_HEADER_BLOCK_SIZE + index * CHUNK_SIZE
                handle.seek(offset)
                chunk_head = handle.read(CHUNK_HEADER_BYTES)
                records, valid, last_num = _chunk_record_total(chunk_head)
                if valid:
                    stats["chunks_valid"] += 1
                    stats["record_count"] += records
                    if records == 0:
                        listed_empty = True
                    if last_num is not None:
                        highest_last_in_log = (
                            last_num
                            if highest_last_in_log is None
                            else max(highest_last_in_log, last_num)
                        )
                else:
                    stats["chunks_invalid"] += 1

            index = header_chunk_count
            beyond_scanned = 0
            # Contiguity ends at the first beyond-header chunk that does not continue the log.
            # It never starts after an invalid or empty listed chunk, or when the header lists
            # chunks but none of them holds a record number to continue from.
            contiguous_open = stats["chunks_invalid"] == 0 and not listed_empty and (
                header_chunk_count == 0 or highest_last_in_log is not None
            )
            while index < data_chunks and index < chunk_cap and beyond_scanned < MAX_BEYOND_HEADER_CHUNKS:
                offset = FILE_HEADER_BLOCK_SIZE + index * CHUNK_SIZE
                if offset + CHUNK_SIZE > size:
                    break
                handle.seek(offset)
                chunk_head = handle.read(CHUNK_HEADER_BYTES)
                if len(chunk_head) < 8 or chunk_head[:8] != CHUNK_MAGIC:
                    break
                records, valid, last_num = _chunk_record_total(chunk_head)
                if not valid:
                    break
                first_num = struct.unpack_from("<Q", chunk_head, 8)[0]
                # With no records in the listed chunks (for example a dirty file whose header
                # still lists 0 chunks), a log that starts at record 1 is the continuation.
                expected_first = 1 if highest_last_in_log is None else highest_last_in_log + 1
                if contiguous_open and records > 0 and first_num == expected_first:
                    stats["chunks_contiguous_beyond_header"] += 1
                    stats["record_count"] += records
                    if last_num is not None:
                        highest_last_in_log = last_num
                else:
                    contiguous_open = False
                    stats["chunks_beyond_header"] += 1
                    stats["records_beyond_header"] += records
                index += 1
                beyond_scanned += 1

            if header_chunk_count > data_chunks:
                stats["error"] = "file holds fewer chunks than its header lists"
            elif stats["chunks_valid"] == 0 and stats["chunks_invalid"] > 0:
                stats["error"] = "no valid chunk headers"

            return stats
    except OSError as exc:
        return _empty_stats(str(exc))


def evtx_header_dict(path: Path) -> dict[str, Any]:
    """JSON-serializable view of :func:`read_evtx_header`."""
    stats = read_evtx_header(path)
    return dict(stats)

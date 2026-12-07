"""Open an evidence ZIP with its central directory bounded before zipfile parses it.

``zipfile.ZipFile`` builds one ``ZipInfo`` per central-directory entry while it
is constructed, so a member-count check that runs after construction cannot
bound that allocation: a ZIP declaring millions of empty members costs
gigabytes before any limit is consulted (GHSA-gxv7-28pj-jx52).

``open_bounded_zip`` hands ``zipfile`` a file wrapper. While the archive is
being opened, any read larger than ``SMALL_READ_BYTES`` (only the central
directory read is that large) is first walked with constant memory: the entry
headers in exactly the byte range that zipfile is about to read are counted,
and the read is refused once the count or the range size passes its limit.
Watching the read zipfile actually performs avoids re-implementing its
end-of-central-directory logic, which differs between Python versions.

This file is kept identical in ``ir_collect`` and ``artifact_forensic``
(tests/test_untrusted_paths.py checks it).
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import os
from pathlib import Path
import struct
from typing import Any
import zipfile

CENTRAL_HEADER_SIGNATURE = b"PK\x01\x02"
CENTRAL_HEADER_SIZE = 46
# End-of-central-directory searches read at most 65,557 bytes; a read this
# small holds at most a few thousand entries.
SMALL_READ_BYTES = 128 * 1024
DEFAULT_MAX_DIRECTORY_BYTES = 64 * 1024 * 1024


class _CentralDirectoryGuard:
    """File wrapper that bounds the central-directory read while it is armed."""

    def __init__(self, raw: Any, max_members: int, max_directory_bytes: int) -> None:
        self._raw = raw
        self._max_members = max_members
        self._max_directory_bytes = max_directory_bytes
        self.armed = True

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw, name)

    def seek(self, offset: int, whence: int = 0) -> int:
        return int(self._raw.seek(offset, whence))

    def tell(self) -> int:
        return int(self._raw.tell())

    def read(self, size: int | None = -1) -> bytes:
        if self.armed:
            start = self._raw.tell()
            # The size is taken now, not when the file was opened, so a file
            # that grows while it is being opened cannot skip the walk.
            available = max(os.fstat(self._raw.fileno()).st_size - start, 0)
            wanted = available if size is None or size < 0 else size
            if wanted > SMALL_READ_BYTES:
                if wanted > self._max_directory_bytes:
                    raise ValueError(
                        f"ZIP central directory is {wanted} bytes; "
                        f"maximum is {self._max_directory_bytes}."
                    )
                self._check_directory(start, min(wanted, available))
            # Never read past what was walked, even if the file grows meanwhile.
            return bytes(self._raw.read(min(wanted, available) if wanted > SMALL_READ_BYTES else size))
        return bytes(self._raw.read(size))

    def _check_directory(self, start: int, length: int) -> None:
        entries = 0
        position = 0
        try:
            while position + CENTRAL_HEADER_SIZE <= length:
                self._raw.seek(start + position)
                header = self._raw.read(CENTRAL_HEADER_SIZE)
                if len(header) != CENTRAL_HEADER_SIZE or header[:4] != CENTRAL_HEADER_SIGNATURE:
                    break  # zipfile stops here too, with BadZipFile
                name_length, extra_length, comment_length = struct.unpack("<HHH", header[28:34])
                entries += 1
                if entries > self._max_members:
                    raise ValueError(
                        f"ZIP declares more than {self._max_members} members; "
                        "refused before reading its central directory."
                    )
                position += CENTRAL_HEADER_SIZE + name_length + extra_length + comment_length
        finally:
            self._raw.seek(start)


@contextmanager
def open_bounded_zip(
    path: Path,
    max_members: int,
    max_directory_bytes: int = DEFAULT_MAX_DIRECTORY_BYTES,
) -> Iterator[zipfile.ZipFile]:
    """Open ``path`` as a ZIP, refusing it before an oversized central directory is parsed.

    Raises ``ValueError`` when the limits are exceeded, and the usual
    ``zipfile.BadZipFile`` or ``OSError`` otherwise. A central directory small
    enough to skip the walk holds at most a few thousand entries, so callers
    still apply their own member-count limit to ``infolist()``.
    """
    with open(path, "rb") as raw:
        guard = _CentralDirectoryGuard(raw, max_members, max_directory_bytes)
        archive = zipfile.ZipFile(guard)
        guard.armed = False
        try:
            yield archive
        finally:
            archive.close()

"""Bounded, single-pass extraction of an untrusted TAR or gzip TAR.

UAC writes ``.tar.gz`` by default. The archive is read once as a stream, so a
gzip TAR is decompressed once and never seeked.

Headers are parsed here rather than by ``tarfile``. ``tarfile`` buffers a pax
or GNU long-name record whole before a caller can check it, follows chains of
extension headers recursively, ends quietly at a corrupt header, and changes
these internals between patch releases. This parser reads only what one rule
allows at a time:

* every header block must pass its checksum, and the archive must end with an
  all-zero block; anything else refuses the archive;
* a pax or GNU long-name record is at most ``MAX_EXTENSION_RECORD_BYTES``, and
  at most ``MAX_EXTENSION_HEADERS`` precede one member;
* a member's data is read only up to its declared size, which is checked
  against the member, total, and compression-ratio limits first, and every
  decompressed byte read counts against a total cap.

Only regular files and directories are written. Links, devices, FIFOs, sparse
files, and other entry types are skipped and counted: they carry no plain file
content to analyze, and writing them would let the archive point outside the
work folder.
"""

from __future__ import annotations

import gzip
import re
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import IO, Any, cast

from ir_collect.layout import NameLog
from ir_collect.unwrap import unwrap_collection
from ir_collect.limits import (
    DEFAULT_MAX_ZIP_BYTES,
    DEFAULT_MAX_ZIP_MEMBER_BYTES,
    DEFAULT_MAX_ZIP_TOTAL_BYTES,
    MAX_ZIP_COMPRESSION_RATIO,
    MAX_ZIP_MEMBERS,
)
from ir_collect.members import MemberNamer, shown_name, utf16_units

TAR_SUFFIXES = (".tar", ".tar.gz", ".tgz")
BLOCK = 512
MAX_EXTENSION_RECORD_BYTES = 64 * 1024
MAX_EXTENSION_HEADERS = 8
MAX_SPARSE_EXTENSION_BLOCKS = 1024
MAX_PAX_RECORDS = 1024
# pax attributes that change how a member is read; refused in a global header.
_GLOBAL_PAX_REFUSED = frozenset({"path", "linkpath", "size"})
_OCTAL = re.compile(rb"[0-7]+")
_DECIMAL = re.compile(r"[0-9]+")
# Decompressed bytes allowed beyond the declared member data, for all headers.
TOTAL_METADATA_BYTES = 128 * 1024 * 1024
MAX_REPORTED_SKIPPED = 20
COPY_CHUNK_BYTES = 1024 * 1024

_REGULAR = {b"0", b"\x00", b"7"}
_DIRECTORY = b"5"
_GNU_DUMPDIR = b"D"
_GNU_SPARSE = b"S"
_GNU_LONG_NAME = b"L"
_GNU_LONG_LINK = b"K"
_PAX_LOCAL = b"x"
_PAX_GLOBAL = b"g"
_EXTENSIONS = {_GNU_LONG_NAME, _GNU_LONG_LINK, _PAX_LOCAL, _PAX_GLOBAL}
_SKIPPED_KINDS = {
    b"1": "hard_link",
    b"2": "symbolic_link",
    b"3": "device_or_fifo",
    b"4": "device_or_fifo",
    b"6": "device_or_fifo",
    _GNU_SPARSE: "sparse_file",
}


def tar_kind(path: Path) -> str | None:
    """``"tar"`` or ``"tar.gz"`` from the file name, or None for another file."""
    name = path.name.lower()
    if name.endswith((".tar.gz", ".tgz")):
        return "tar.gz"
    if name.endswith(".tar"):
        return "tar"
    return None


class _CappedStream:
    """Reads from the decompressed stream, never past ``cap`` bytes in total."""

    def __init__(self, raw: IO[bytes], cap: int) -> None:
        self._raw = raw
        self._cap = cap
        self.consumed = 0

    def _raw_read(self, size: int) -> bytes:
        try:
            return self._raw.read(size)
        except (zlib.error, EOFError, gzip.BadGzipFile) as exc:
            raise ValueError(f"TAR gzip data is corrupt or truncated: {exc}") from None

    def read(self, size: int) -> bytes:
        """Up to ``size`` bytes; fewer only at the end of the stream."""
        if size < 0:
            raise ValueError("TAR reader was asked for a negative size; refusing the archive.")
        if self.consumed + size > self._cap:
            raise ValueError("TAR stream needs more decompressed data than its limits allow; refusing the archive.")
        chunks: list[bytes] = []
        remaining = size
        while remaining:
            data = self._raw_read(min(remaining, COPY_CHUNK_BYTES))
            if not data:
                break
            chunks.append(data)
            remaining -= len(data)
        data = b"".join(chunks)
        self.consumed += len(data)
        return data

    def read_exact(self, size: int, what: str) -> bytes:
        data = self.read(size)
        if len(data) != size:
            raise ValueError(f"TAR is truncated inside {what}.")
        return data

    def skip(self, size: int, what: str) -> None:
        if size < 0:
            raise ValueError(f"TAR declares a negative size for {what}.")
        while size:
            step = min(size, COPY_CHUNK_BYTES)
            self.read_exact(step, what)
            size -= step

    def drain(self) -> tuple[bool, int]:
        """Read to the end, within the cap; whether any byte was non-zero, and how many.

        Reading a gzip stream to its end makes ``gzip`` verify the CRC and size
        trailer, so a corrupt trailer refuses the archive.
        """
        nonzero = False
        total = 0
        while True:
            allowance = self._cap - self.consumed
            if allowance <= 0:
                # At the cap: the stream must end here. One more byte refuses it;
                # an empty read also lets gzip check its trailer.
                if self._raw_read(1):
                    raise ValueError(
                        "TAR stream needs more decompressed data than its limits allow; refusing the archive."
                    )
                return nonzero, total
            chunk = self.read(min(COPY_CHUNK_BYTES, allowance))
            if not chunk:
                return nonzero, total
            nonzero = nonzero or any(chunk)
            total += len(chunk)


def _padding(size: int) -> int:
    return -size % BLOCK


def _number(field: bytes, what: str) -> int:
    """A numeric header field: octal text, or GNU base-256 when the first byte is 0x80."""
    if field[:1] == b"\x80":
        return int.from_bytes(field[1:], "big")
    if field[:1] and field[0] & 0x80:
        raise ValueError(f"TAR header has a negative or unsupported {what}.")
    text = field.split(b"\x00", 1)[0].strip(b" ")
    if not text:
        return 0
    if not _OCTAL.fullmatch(text):
        raise ValueError(f"TAR header has an invalid {what}.")
    return int(text, 8)


def _checksum_ok(block: bytes) -> bool:
    stored = _number(block[148:156], "checksum")
    rest = block[:148] + b" " * 8 + block[156:]
    unsigned = sum(rest)
    signed = sum(byte - 256 if byte > 127 else byte for byte in rest)
    return stored in (unsigned, signed)


def _text(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", "surrogateescape")


def _pax_records(data: bytes) -> dict[str, str]:
    """Parse ``<length> <key>=<value>\\n`` records; refuse malformed framing."""
    records: dict[str, str] = {}
    position = 0
    for _ in range(MAX_PAX_RECORDS + 1):
        if position >= len(data):
            return records
        if data[position] == 0:
            if any(data[position:]):
                raise ValueError("TAR pax header has data after its padding.")
            return records
        space = data.find(b" ", position, position + 20)
        if space < 0:
            raise ValueError("TAR pax header has a malformed record.")
        digits = data[position:space]
        if not digits.isdigit() or not digits.isascii():
            raise ValueError("TAR pax header has a malformed record length.")
        length = int(digits)
        end = position + length
        if length <= space - position + 1 or end > len(data) or data[end - 1:end] != b"\n":
            raise ValueError("TAR pax header has a malformed record.")
        key, separator, value = data[space + 1:end - 1].partition(b"=")
        if not separator:
            raise ValueError("TAR pax header has a record without '='.")
        records[key.decode("utf-8", "surrogateescape")] = value.decode("utf-8", "surrogateescape")
        position = end
    raise ValueError(f"TAR pax header has more than {MAX_PAX_RECORDS} records.")


@dataclass
class _Member:
    name: str
    kind: bytes
    size: int


def _read_extension(stream: _CappedStream, size: int) -> bytes:
    if size < 0 or size > MAX_EXTENSION_RECORD_BYTES:
        raise ValueError(f"TAR extension header is {size} bytes, above {MAX_EXTENSION_RECORD_BYTES}.")
    data = stream.read_exact(size, "an extension header")
    stream.skip(_padding(size), "an extension header")
    return data


def _skip_sparse_extensions(stream: _CappedStream) -> None:
    """Old GNU sparse headers chain 512-byte extension blocks; bound the chain."""
    for _ in range(MAX_SPARSE_EXTENSION_BLOCKS):
        block = stream.read_exact(BLOCK, "a sparse header")
        if block[504] == 0:
            return
    raise ValueError("TAR sparse header chain is too long.")


def _check_global_pax(records: dict[str, str]) -> None:
    """A global pax header may not change member names or sizes: tar readers differ on it."""
    refused = sorted(_GLOBAL_PAX_REFUSED & records.keys())
    if refused:
        raise ValueError(f"TAR global pax header sets unsupported attributes: {', '.join(refused)}")


def _member_name(block: bytes, long_name: str | None, pax: dict[str, str]) -> str:
    if "path" in pax:
        return pax["path"]
    if long_name is not None:
        return long_name
    name = _text(block[0:100])
    if block[257:263] == b"ustar\x00":
        prefix = _text(block[345:500])
        if prefix:
            name = f"{prefix}/{name}"
    return name


def _member_size(block: bytes, pax: dict[str, str], name: str) -> int:
    size = _number(block[124:136], "size")
    if "size" in pax:
        if not _DECIMAL.fullmatch(pax["size"]):
            raise ValueError(f"TAR pax header has an invalid size: {shown_name(name)}")
        size = int(pax["size"])
    if size < 0:
        raise ValueError(f"TAR member declares a negative size: {shown_name(name)}")
    return size


def _next_member(stream: _CappedStream) -> _Member | None:
    """The next member header with its extensions applied, or None at the end."""
    long_name: str | None = None
    pax: dict[str, str] = {}
    pending = False
    for _ in range(MAX_EXTENSION_HEADERS + 1):
        block = stream.read(BLOCK)
        if len(block) != BLOCK:
            raise ValueError("TAR is truncated: it ends without an end-of-archive block.")
        if not any(block):
            if pending:
                raise ValueError("TAR extension header is followed by the end of the archive.")
            return None
        if not _checksum_ok(block):
            raise ValueError("TAR header is corrupt (checksum mismatch).")
        kind = block[156:157]
        if kind in _EXTENSIONS:
            data = _read_extension(stream, _number(block[124:136], "size"))
            if kind == _GNU_LONG_NAME:
                long_name = _text(data)
            elif kind == _PAX_LOCAL:
                pax.update(_pax_records(data))
            elif kind == _PAX_GLOBAL:
                _check_global_pax(_pax_records(data))
            pending = kind != _PAX_GLOBAL or pending
            continue
        name = _member_name(block, long_name, pax)
        size = _member_size(block, pax, name)
        if kind == _GNU_SPARSE and block[482]:
            _skip_sparse_extensions(stream)
        if kind in _REGULAR and name.endswith("/"):
            kind = _DIRECTORY
        if any(key.startswith("GNU.sparse.") for key in pax):
            kind = _GNU_SPARSE
        return _Member(name, kind, size)
    raise ValueError(f"TAR has more than {MAX_EXTENSION_HEADERS} extension headers before one member.")


class _Limits:
    def __init__(self, archive_size: int, max_member_bytes: int, max_total_bytes: int, max_members: int) -> None:
        self.archive_size = archive_size
        self.max_member_bytes = max_member_bytes
        self.max_total_bytes = max_total_bytes
        self.max_members = max_members


def _check_member(member: _Member, count: int, declared_total: int, gzip_stream: bool, limits: _Limits) -> None:
    if count > limits.max_members:
        raise ValueError(f"TAR contains more than {limits.max_members} members.")
    if member.size > limits.max_member_bytes:
        raise ValueError(
            f"TAR member is {member.size} bytes, above "
            f"IRCOLLECT_MAX_ZIP_MEMBER_BYTES={limits.max_member_bytes}: {shown_name(member.name)}"
        )
    if declared_total > limits.max_total_bytes:
        raise ValueError(f"TAR extraction size exceeds IRCOLLECT_MAX_ZIP_TOTAL_BYTES={limits.max_total_bytes}.")
    if gzip_stream:
        ratio = declared_total / max(limits.archive_size, 1)
        if ratio > MAX_ZIP_COMPRESSION_RATIO:
            raise ValueError(
                f"TAR expands {ratio:.1f} times its compressed size, above "
                f"the safety limit {MAX_ZIP_COMPRESSION_RATIO:.1f}."
            )


def _write_member(stream: _CappedStream, member: _Member, target: Path) -> int:
    target.parent.mkdir(parents=True, exist_ok=True)
    remaining = member.size
    with open(target, "xb") as output:
        while remaining:
            chunk = stream.read_exact(min(remaining, COPY_CHUNK_BYTES), f"member {shown_name(member.name)}")
            output.write(chunk)
            remaining -= len(chunk)
    stream.skip(_padding(member.size), "member padding")
    return member.size


def _trailing_data(stream: _CappedStream) -> str | None:
    """Describe data after the end-of-archive marker, or None.

    tar ignores everything after the marker, so content placed there is never
    extracted; it is reported instead of passing unnoticed. tar writers pad to
    a record with zeros, so only non-zero data is reported.
    """
    nonzero, _ = stream.drain()
    if nonzero:
        return "non-zero data follows the end-of-archive marker and was not extracted"
    return None


def _skip_kind(member: _Member) -> str | None:
    if member.kind in _REGULAR or member.kind in (_DIRECTORY, _GNU_DUMPDIR):
        return None
    return _SKIPPED_KINDS.get(member.kind, "other_entry_type")


class _Extraction:
    """Counters and the namer for one extraction."""

    def __init__(self, dest: Path, name_log: NameLog | None) -> None:
        self.dest = dest
        self.namer = MemberNamer(utf16_units(str(dest)), backslash_is_separator=False)
        self.name_log = name_log
        self.skipped: dict[str, int] = {}
        self.skipped_examples: list[dict[str, str]] = []
        self.count = 0
        self.declared_total = 0
        self.extracted_bytes = 0
        self.extracted_files = 0

    def note_name(self, member: _Member) -> None:
        if self.name_log is not None:
            self.name_log.add(member.name)

    def skip(self, stream: _CappedStream, member: _Member, kind: str) -> None:
        self.skipped[kind] = self.skipped.get(kind, 0) + 1
        if len(self.skipped_examples) < MAX_REPORTED_SKIPPED:
            self.skipped_examples.append({"kind": kind, "name": shown_name(member.name)})
        stream.skip(member.size + _padding(member.size), "a skipped member")

    def place(self, stream: _CappedStream, member: _Member) -> None:
        if member.kind in (_DIRECTORY, _GNU_DUMPDIR):
            relative = self.namer.directory(member.name)
            if relative is not None:
                self.dest.joinpath(*PurePosixPath(relative).parts).mkdir(parents=True, exist_ok=True)
            stream.skip(member.size + _padding(member.size), "a directory entry")
            return
        relative = self.namer.file(member.name)
        target = self.dest.joinpath(*PurePosixPath(relative).parts)
        if not target.resolve().is_relative_to(self.dest):
            raise ValueError(f"TAR member resolved outside the work folder: {shown_name(member.name)}")
        self.extracted_bytes += _write_member(stream, member, target)
        self.extracted_files += 1


def safe_extract_tar(
    tar_path: Path,
    dest: Path,
    *,
    gzip_stream: bool,
    name_log: NameLog | None = None,
    max_archive_bytes: int = DEFAULT_MAX_ZIP_BYTES,
    max_member_bytes: int = DEFAULT_MAX_ZIP_MEMBER_BYTES,
    max_total_bytes: int = DEFAULT_MAX_ZIP_TOTAL_BYTES,
    max_members: int = MAX_ZIP_MEMBERS,
) -> dict[str, Any]:
    """Stream a bounded TAR into ``dest``. Raises ValueError, OSError, or EOFError.

    ``name_log`` collects bounded file member names as they are read, so a
    caller can classify the layout even when extraction fails.
    """
    archive_size = tar_path.stat().st_size
    if archive_size > max_archive_bytes:
        raise ValueError(f"TAR is {archive_size} bytes, above IRCOLLECT_MAX_ZIP_BYTES={max_archive_bytes}.")
    limits = _Limits(archive_size, max_member_bytes, max_total_bytes, max_members)
    dest = dest.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    state = _Extraction(dest, name_log)
    cap = max_total_bytes + TOTAL_METADATA_BYTES
    if gzip_stream:
        cap = min(cap, int(MAX_ZIP_COMPRESSION_RATIO * archive_size) + TOTAL_METADATA_BYTES // 16)
    with open(tar_path, "rb") as raw_file:
        raw = cast(IO[bytes], gzip.GzipFile(fileobj=raw_file, mode="rb") if gzip_stream else raw_file)
        with raw:
            stream = _CappedStream(raw, cap)
            while (member := _next_member(stream)) is not None:
                state.count += 1
                state.declared_total += member.size
                _check_member(member, state.count, state.declared_total, gzip_stream, limits)
                if member.kind in _REGULAR:
                    state.note_name(member)
                kind = _skip_kind(member)
                if kind is not None:
                    state.skip(stream, member, kind)
                else:
                    state.place(stream, member)
            trailing = _trailing_data(stream)
    unwrapped = unwrap_collection(dest, state.namer)
    return {
        "archive_format": "tar.gz" if gzip_stream else "tar",
        "archive_size_bytes": archive_size,
        "member_count": state.count,
        "extracted_file_count": state.extracted_files,
        "declared_uncompressed_bytes": state.declared_total,
        "extracted_bytes": state.extracted_bytes,
        "skipped_member_count": sum(state.skipped.values()),
        "skipped_members_by_kind": dict(sorted(state.skipped.items())),
        "skipped_members": state.skipped_examples,
        "trailing_data_warning": trailing,
        **state.namer.report(),
        **unwrapped,
        "safety_limits": {
            "max_archive_bytes": max_archive_bytes,
            "max_member_bytes": max_member_bytes,
            "max_total_bytes": max_total_bytes,
            "max_members": max_members,
            "max_compression_ratio": MAX_ZIP_COMPRESSION_RATIO,
            "max_extension_record_bytes": MAX_EXTENSION_RECORD_BYTES,
            "max_extension_headers_per_member": MAX_EXTENSION_HEADERS,
        },
    }

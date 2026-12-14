"""Map untrusted archive member names onto safe Windows paths.

Archive members come from the evidence host. A UAC collection from Linux or
macOS can hold names that Windows cannot store: ``:`` and other reserved
characters, device names such as ``aux``, trailing dots or spaces, and names
that differ only by case. Refusing the whole archive for one such name would
make Unix collections unusable, so names are encoded instead, the same way the
IR_Collect engine encodes them in its own archive intake:

* a reserved character, a control character, ``%`` itself, or a trailing dot or
  space becomes ``%XXXX`` (four hex digits of the code point), so the encoding
  is reversible and never maps two names to one;
* a component whose stem is a Windows device name gets the prefix ``%005F``;
* a component longer than 120 characters is cut and gets a hash suffix;
* a path that would be too long for Windows goes under ``__longpath__/<hash>``
  (a member's own ``__longpath__`` folder is renamed, so the namespace is
  reserved). The file name stays whole when it fits; otherwise it is cut but
  keeps its extension, because parsers choose files by it.

Absolute paths, drive letters, ``..`` and NUL bytes are still refused: those
are never a naming accident. Each original folder gets its own target folder:
a folder or file whose encoded name collides with another original's (by case,
a later duplicate member, or a literal copy of a shortened name) gets a
``~dup-<hash>`` suffix, so no member overwrites another and no two original
folders merge. Every renamed member is reported with its original name,
which is evidence data, never a path to open.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from pathlib import PurePosixPath
from typing import Any

MAX_SHOWN_MEMBER_NAME = 160
MAX_COMPONENT_CHARS = 120
MAX_TARGET_PATH_CHARS = 240
MAX_REPORTED_RENAMES = 20
MAX_FOLDER_DEPTH = 64
# Distinct target folders one archive may create; bounds the namer's memory.
MAX_FOLDERS = 50_000
LONG_PATH_DIR = "__longpath__"
# Longest extension a cut file name keeps (``.journal~`` has 9 characters).
MAX_KEPT_SUFFIX_CHARS = 16
# Longest original path kept for the entry index; bounds the namer's memory.
MAX_INDEXED_PATH_CHARS = 4096
MAX_INDEXED_TOTAL_CHARS = 16 * 1024 * 1024
# Windows matches device names ignoring the extension and spaces before it.
WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"}
    | {f"{prefix}{suffix}" for prefix in ("COM", "LPT") for suffix in (*"0123456789", "¹", "²", "³")}
)
_ENCODED_CHARACTERS = frozenset('<>:"/\\|?*%')
# Every generated 8.3 short name (``PROGRA~1``, ``A~B~C~~1``) holds ``~`` and a
# digit, so encoding each such ``~`` keeps a member name from aliasing another
# folder's short name.
_SHORT_NAME_TILDE = re.compile(r"~(?=[0-9])")


def utf16_units(text: str) -> int:
    """Length as Windows counts it: UTF-16 code units, not code points."""
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def fold_key(path: str) -> str:
    """A collision key at least as broad as the NTFS case-insensitive comparison."""
    return path.upper().casefold()


def shown_name(name: str) -> str:
    """A member name for an error message: quoted, escaped, and bounded."""
    text = str(name)
    if len(text) > MAX_SHOWN_MEMBER_NAME:
        text = text[:MAX_SHOWN_MEMBER_NAME] + f"... ({len(str(name))} characters)"
    return repr(text)


def _hash_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


def _encode_character(character: str) -> str:
    return f"%{ord(character):04X}"


def encode_component(part: str) -> str:
    """Encode one path component so Windows stores it under a distinct name."""
    encoded = []
    last = len(part) - 1
    for index, character in enumerate(part):
        trailing = index == last and character in ". "
        hidden = unicodedata.category(character) == "Cf"  # bidi and zero-width marks
        if ord(character) < 32 or character in _ENCODED_CHARACTERS or trailing or hidden:
            encoded.append(_encode_character(character))
        else:
            encoded.append(character)
    safe = "".join(encoded)
    safe = _SHORT_NAME_TILDE.sub("%007E", safe)
    stem = safe.split(".", 1)[0].rstrip(" ")
    if stem.upper() in WINDOWS_RESERVED_NAMES:
        safe = "%005F" + safe
    if utf16_units(safe) > MAX_COMPONENT_CHARS:
        cut = safe[:80]
        while utf16_units(cut) > 80:
            cut = cut[:-1]
        safe = cut + "~" + _hash_text(part)[:20]
    return safe


def split_member_name(name: str, *, backslash_is_separator: bool = True) -> list[str]:
    """Split a member name into components, refusing absolute and traversal paths.

    ZIP writers on Windows use ``\\`` as a separator; in a tar from Linux or
    macOS it is an ordinary character, which ``encode_component`` encodes.
    Empty and ``.`` components are dropped, as tar writes ``./`` prefixes.
    Returns an empty list for a name with no components (for example ``./``).
    """
    candidate = str(name or "")
    if backslash_is_separator:
        candidate = candidate.replace("\\", "/")
    if "\x00" in candidate:
        raise ValueError(f"archive member path contains a NUL byte: {shown_name(name)}")
    # A drive prefix is absolute only for a Windows-made ZIP; in a tar, ``c:x``
    # is an ordinary name whose ``:`` is encoded.
    drive = backslash_is_separator and re.match(r"^[A-Za-z]:", candidate)
    if candidate.startswith("/") or drive:
        raise ValueError(f"unsafe archive member path (absolute): {shown_name(name)}")
    parts = [part for part in candidate.split("/") if part not in {"", "."}]
    if any(part == ".." for part in parts):
        raise ValueError(f"unsafe archive member path (traversal): {shown_name(name)}")
    return parts


def long_path_place(original: str, root_chars: int) -> str:
    """A short path under ``__longpath__`` for a file that already has a Windows name."""
    digest = _hash_text(original)
    holder = f"{LONG_PATH_DIR}/{digest[:24]}"
    leaf = original.rsplit("/", 1)[-1]
    if root_chars + 1 + utf16_units(f"{holder}/{leaf}") > MAX_TARGET_PATH_CHARS:
        suffix = PurePosixPath(leaf).suffix
        if utf16_units(suffix) > MAX_KEPT_SUFFIX_CHARS:
            suffix = ""
        head = leaf[: 40 - utf16_units(suffix)]
        while utf16_units(head + suffix) > 40:
            head = head[:-1]
        leaf = f"{head}~{digest[24:44]}{suffix}"
    place = f"{holder}/{leaf}"
    if root_chars + 1 + utf16_units(place) > MAX_TARGET_PATH_CHARS:
        raise ValueError(f"evidence file path is too long for the work folder: {shown_name(original)}")
    return place


_RESERVED_OWNER: tuple[str, str] = ("\x00reserved", "")


class MemberNamer:
    """Assign each archive member a unique safe relative path under one root.

    ``root_chars`` is the length of the extraction root, so the namer can keep
    the full Windows path under ``MAX_TARGET_PATH_CHARS``. Every original folder
    path owns one target folder; a target already owned by another original
    folder, or used by a file, is disambiguated with a ``~dup-`` suffix. A
    counter per base name keeps repeated collisions linear.
    """

    def __init__(self, root_chars: int, *, backslash_is_separator: bool = True) -> None:
        self._root_chars = root_chars
        self._backslash_is_separator = backslash_is_separator
        self._files: set[str] = set()
        # A folder's owner is (parent target folder, original component): an
        # entry costs one component, however deep the folder is.
        self._dir_owner: dict[str, tuple[str, str]] = {fold_key(LONG_PATH_DIR): _RESERVED_OWNER}
        self._dir_map: dict[tuple[str, str], str] = {}
        self._next_dup: dict[str, int] = {}
        # Files under __longpath__ as (original path, target), and the owner
        # keys of their top folders. A very long original is not kept.
        self.relocated: list[tuple[str, str]] = []
        self._relocated_tops: set[tuple[str, str]] = set()
        self._indexed_chars = 0
        self.unindexed_count = 0
        self.renamed_count = 0
        self.renames: list[dict[str, str]] = []

    def _fits(self, relative: str) -> bool:
        return self._root_chars + 1 + utf16_units(relative) <= MAX_TARGET_PATH_CHARS

    def _taken(self, candidate: str, owner: tuple[str, str] | None) -> bool:
        folded = fold_key(candidate)
        if folded in self._files:
            return True
        holder = self._dir_owner.get(folded)
        return holder is not None and holder != owner

    def _claim(self, name: str, base: str, owner: tuple[str, str] | None) -> str:
        """``base``, or ``base`` with a ``~dup-`` suffix, not taken by another owner."""
        if not self._taken(base, owner):
            return base
        path = PurePosixPath(base)
        suffix = "~dup-" + _hash_text(f"{name}|{base}")[:12]
        key = fold_key(base)
        counter = self._next_dup.get(key, 0)
        while True:
            tail = suffix if counter == 0 else f"{suffix}-{counter}"
            candidate = path.with_name(f"{path.stem}{tail}{path.suffix}").as_posix()
            counter += 1
            if not self._taken(candidate, owner):
                self._next_dup[key] = counter
                return candidate

    @staticmethod
    def _owner(parent: str, part: str) -> tuple[str, str]:
        return (parent, part if len(part) <= MAX_COMPONENT_CHARS else "\x00" + _hash_text(part))

    def relocated_folders(self) -> set[str | None]:
        """Target names of the top folders of all relocated files (None: not on disk)."""
        return {self._dir_map.get(owner) for owner in self._relocated_tops}

    def drop_top_folder(self, folder: str) -> None:
        """Update the reported targets after the content of ``folder`` moved to the top."""
        for rename in self.renames:
            rename["extracted_as"] = rename["extracted_as"].removeprefix(folder + "/")

    def _folder(self, name: str, parts: list[str]) -> str:
        """The target folder of the original folder ``parts`` ("" for the root)."""
        relative = ""
        for part in parts:
            # A fixed-size identity: the owner key never holds a long original.
            owner = self._owner(relative, part)
            known = self._dir_map.get(owner)
            if known is not None:
                relative = known
                continue
            if len(self._dir_map) >= MAX_FOLDERS:
                raise ValueError(f"archive creates more than {MAX_FOLDERS} distinct folders.")
            component = encode_component(part)
            base = f"{relative}/{component}" if relative else component
            relative = self._claim(name, base, owner)
            self._dir_owner[fold_key(relative)] = owner
            self._dir_map[owner] = relative
        return relative

    def _plain_length(self, parts: list[str]) -> int:
        """UTF-16 length of the encoded path before any ``~dup-`` suffix."""
        return sum(utf16_units(encode_component(part)) + 1 for part in parts) - 1

    def _long_path(self, name: str, parts: list[str]) -> str:
        """A short home under the reserved ``__longpath__`` folder."""
        digest = _hash_text("/".join(parts))
        holder = f"{LONG_PATH_DIR}/{digest[:24]}"
        self._dir_owner.setdefault(fold_key(holder), _RESERVED_OWNER)
        leaf = encode_component(parts[-1])
        relative = self._claim(name, f"{holder}/{leaf}", None)
        if not self._fits(relative):
            suffix = PurePosixPath(leaf).suffix
            if utf16_units(suffix) > MAX_KEPT_SUFFIX_CHARS:
                suffix = ""
            head = leaf[: 40 - utf16_units(suffix)]
            while utf16_units(head + suffix) > 40:
                head = head[:-1]
            relative = self._claim(name, f"{holder}/{head}~{digest[24:44]}{suffix}", None)
        if not self._fits(relative):
            raise ValueError(f"archive member path is too long for the work folder: {shown_name(name)}")
        self._relocated_tops.add(self._owner("", parts[0]))
        original = "/".join(parts)
        if len(original) <= MAX_INDEXED_PATH_CHARS and self._indexed_chars + len(original) <= MAX_INDEXED_TOTAL_CHARS:
            self._indexed_chars += len(original)
            self.relocated.append((original, relative))
        else:
            self.unindexed_count += 1
        return relative

    def _record(self, name: str, relative: str, parts: list[str]) -> None:
        if relative == "/".join(parts):
            return
        self.renamed_count += 1
        if len(self.renames) < MAX_REPORTED_RENAMES:
            self.renames.append({"original": shown_name(name), "extracted_as": relative})

    def _parts(self, name: str) -> list[str]:
        return split_member_name(name, backslash_is_separator=self._backslash_is_separator)

    def directory(self, name: str) -> str | None:
        """The target folder of a directory member, or None when none is created."""
        parts = self._parts(name)
        if not parts or len(parts) > MAX_FOLDER_DEPTH:
            return None
        if self._root_chars + 1 + self._plain_length(parts) > MAX_TARGET_PATH_CHARS:
            return None
        relative = self._folder(name, parts)
        return relative if self._fits(relative) else None

    def file(self, name: str) -> str:
        """The safe, unique relative path of a file member."""
        parts = self._parts(name)
        if not parts:
            raise ValueError(f"archive file member has an empty path: {shown_name(name)}")
        too_long = self._root_chars + 1 + self._plain_length(parts) > MAX_TARGET_PATH_CHARS
        if len(parts) > MAX_FOLDER_DEPTH or too_long:
            # A path that cannot fit gets no folder mappings at all: they would
            # only hold memory. It goes straight under __longpath__.
            relative = self._long_path(name, parts)
        else:
            parent = self._folder(name, parts[:-1])
            leaf = encode_component(parts[-1])
            base = f"{parent}/{leaf}" if parent else leaf
            relative = self._claim(name, base, None)
            if not self._fits(relative):
                relative = self._long_path(name, parts)
        self._files.add(fold_key(relative))
        self._record(name, relative, parts)
        return relative

    def report(self) -> dict[str, Any]:
        return {
            "renamed_member_count": self.renamed_count,
            "renamed_members": list(self.renames),
            "renamed_members_truncated": self.renamed_count > len(self.renames),
            "naming_note": (
                "Member names Windows cannot store were encoded as %XXXX (hex code point), "
                "device names got the prefix %005F, ~ before a digit became %007E, and names colliding with another member "
                "or folder got a ~dup- suffix. Original names are evidence data, not paths "
                "to open; each original is shown as a quoted, escaped, bounded string."
            ),
        }

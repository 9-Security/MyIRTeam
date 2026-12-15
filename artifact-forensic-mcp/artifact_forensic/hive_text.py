"""Bounded redaction of internal copy paths in returned diagnostic metadata."""

from __future__ import annotations

from collections.abc import Sequence
from functools import lru_cache
import os
from pathlib import Path
import re
from typing import Any

from artifact_forensic.common import _bounded_text
from artifact_forensic.limits import MAX_TEXT_FIELD

def _path_variants(path: Path) -> list[str]:
    """Return native, doubled-backslash (OSError repr), POSIX, and resolved forms."""
    forms: list[str] = []
    candidates = [path]
    try:
        candidates.append(path.resolve())
    except OSError:
        pass
    for candidate in candidates:
        for text in (str(candidate), candidate.as_posix()):
            if not text:
                continue
            for item in _windows_escaped_variants(text):
                if item not in forms:
                    forms.append(item)
    return forms


def path_spellings(text: str) -> list[str]:
    """Native, slash and extended drive/UNC spellings for path columns."""
    native = text.replace("/", "\\")
    forms = [text, text.replace("\\", "/")]
    if len(native) > 1 and native[1] == ":":
        forms.append("\\\\?\\" + native)
    elif native.startswith("\\\\") and not native.startswith("\\\\?\\"):
        forms.append("\\\\?\\UNC\\" + native[2:])
    return list(dict.fromkeys(forms + [item.replace("\\", "/") for item in forms]))


def _windows_escaped_variants(text: str) -> list[str]:
    forms = path_spellings(text)
    return forms + [item.replace("\\", "\\\\") for item in forms if "\\" in item]


def build_path_replacements(pairs: Sequence[tuple[Path, str]]) -> dict[str, str]:
    """Build a longest-first mapping from private paths to safe public text."""
    replacements: dict[str, str] = {}
    for private, public in pairs:
        for variant in _path_variants(private):
            if variant not in replacements:
                replacements[variant] = public
    return dict(sorted(replacements.items(), key=lambda item: len(item[0]), reverse=True))


@lru_cache(maxsize=16)
def _replacement_pattern(keys: tuple[str, ...]) -> re.Pattern[str]:
    return re.compile("|".join("(" + re.escape(key) + ")" for key in keys),
                      re.IGNORECASE if os.name == "nt" else 0)


def replace_private_paths(text: str, replacements: dict[str, str]) -> str:
    """Replace paths in one pass; cache the compiled alternation per response mapping."""
    pairs = sorted(((key, value) for key, value in replacements.items() if key),
                   key=lambda item: len(item[0]), reverse=True)
    if not pairs:
        return text
    pattern = _replacement_pattern(tuple(key for key, _ in pairs))
    return pattern.sub(lambda match: pairs[(match.lastindex or 1) - 1][1], text)



def sanitize_private_text(
    value: Any,
    replacements: dict[str, str],
    *,
    limit: int = MAX_TEXT_FIELD,
) -> str:
    """Scrub private paths from untrusted text and bound it with _bounded_text."""
    text = str(value)
    maxlen = max(map(len, replacements), default=0)
    prefix = text[:limit + maxlen]
    if len(text) > len(prefix):
        # Only the last maxlen - 1 characters of the cut text can hold the start of
        # a private path that the cut split. Drop them, unless a complete path
        # crosses that point, which the replacement below removes whole.
        return _cut_before_split_path(prefix, replacements, maxlen)[:limit] + "...[TRUNCATED]"
    return _bounded_text(replace_private_paths(prefix, replacements), limit) or ""


def _cut_before_split_path(prefix: str, replacements: dict[str, str], maxlen: int) -> str:
    """Replace private paths in a cut text and drop the raw text the cut may have split.

    One linear scan: complete paths become their public text wherever they are;
    raw text in the last maxlen - 1 characters is dropped, because a private path
    the cut split can only start there. This keeps no fragment and may lose up to
    maxlen - 1 characters of ordinary text in an already truncated diagnostic.
    Like replace_private_paths, it assumes keys do not overlap one another (they
    are spellings of a few private directories) and relies on the input being
    bounded to limit + maxlen for the regex scan.
    """
    pairs = sorted(((key, value) for key, value in replacements.items() if key),
                   key=lambda item: len(item[0]), reverse=True)
    if not pairs:
        return prefix
    unsafe = max(len(prefix) - max(maxlen - 1, 0), 0)
    parts: list[str] = []
    position = 0
    for match in _replacement_pattern(tuple(key for key, _ in pairs)).finditer(prefix):
        parts.append(prefix[position:min(match.start(), unsafe)] if position < unsafe else "")
        parts.append(pairs[(match.lastindex or 1) - 1][1])
        position = match.end()
    if position < unsafe:
        parts.append(prefix[position:unsafe])
    return "".join(parts)

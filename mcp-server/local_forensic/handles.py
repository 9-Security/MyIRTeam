"""Match a path against the rows of Sysinternals Handle, with 8.3 short names.

Handle shows a path as the process wrote it. A file opened as
``C:\\Users\\LONGNA~1\\x.txt`` is not found under its long path, and %TEMP% has such
a form for every user name of more than eight characters. So a path target lists all
named objects (ALL_PATHS) and the rows are compared here, as text only: the paths
are untrusted, and opening one could follow a link to a remote host.
"""

from __future__ import annotations

import re

ALL_PATHS = "\\"
# A full list is a few megabytes; more than this is refused instead of cut.
MAX_OUTPUT_BYTES = 128 * 1024 * 1024
# A process name has no colon, so a row is read in one pass.
_ROW = re.compile(r"[^:]{1,300}\spid: \d+\s+type: [A-Za-z ]{1,40}\s[0-9A-Fa-f]+: (?P<name>.*)\Z", re.DOTALL)
_SHORT = re.compile(r"(?P<base>[^.]{1,6})~\d{1,6}(?:\.(?P<ext>[^.]{1,3}))?\Z")
_HASHED = re.compile(r".{1,2}[0-9a-f]{4}\Z")


def _cleaned(text: str) -> str:
    return re.sub(r"[+,;=\[\]]", "_", text.replace(" ", "").replace(".", ""))


def may_be_short_name(short: str, name: str, partial: bool = False) -> bool:
    """Whether ``short`` can be the 8.3 form of ``name``; both case-folded.

    With ``partial``, ``name`` can be cut off anywhere and ``short`` in its extension.

    Windows can also build the name from two letters and four hex digits. Letters
    outside ASCII have no fixed short form, so only the part before them is compared.
    """
    match = _SHORT.match(short)
    if match is None:
        return False
    base, dot, ext = name.strip(" .").rpartition(".")
    if not dot:
        base, ext = ext, ""
    long_ext, short_ext = _cleaned(ext)[:3], match["ext"] or ""
    cut = partial and (long_ext.startswith(short_ext) or short_ext.startswith(long_ext))
    if ext.isascii() and long_ext != short_ext and not cut:
        return False
    long_base, short_base = _cleaned(base), match["base"]
    if not long_base.isascii():
        long_base = re.split(r"[^\x00-\x7f]", long_base, maxsplit=1)[0]
        short_base = short_base[: len(long_base)]
    if partial and long_base and not dot and short_base.startswith(long_base):
        return True
    return long_base.startswith(short_base) or (
        _HASHED.match(match["base"]) is not None and long_base.startswith(match["base"][:-4])
    )


def _same(left: str, right: str, partial: bool = False) -> bool:
    return left == right or may_be_short_name(left, right, partial) or may_be_short_name(right, left, partial)


def path_matches(wanted: str, name: str) -> bool:
    """Whether ``name`` contains the path ``wanted``, in long or short form."""
    # Windows shows a share as \\server\share or \Device\Mup\server\share.
    wanted = wanted.casefold()
    wanted = wanted.lstrip("\\") if wanted.startswith("\\\\") else wanted
    name = name.casefold()
    if wanted in name:
        return True
    if "~" not in wanted and "~" not in name:
        return False
    parts, names = wanted.split("\\"), name.split("\\")
    first, middle, last = parts[0], parts[1:-1], parts[-1]
    for start in range(len(names) - len(parts) + 1):
        if not (names[start].endswith(first) or _same(first, names[start])):
            continue
        end = names[start + len(parts) - 1]
        if not (end.startswith(last) or _same(last, end, partial=True)):
            continue
        if all(_same(part, names[start + 1 + index]) for index, part in enumerate(middle)):
            return True
    return False


def matching_rows(output: str, wanted: str) -> str:
    """The rows of ``output`` for the path ``wanted``, and every line that is not a row."""
    kept = []
    # Only "\n": a file name can contain the other separators of str.splitlines().
    for line in output.split("\n"):
        line = line.rstrip("\r")
        row = _ROW.match(line)
        if line.strip() and (row is None or path_matches(wanted, row["name"])):
            kept.append(line)
    return "\n".join(kept)

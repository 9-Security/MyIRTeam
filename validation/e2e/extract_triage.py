"""Extract a KapeTriage-like artifact set from an E01 into a ZIP with a C/... layout.

Usage: python -I extract_triage.py <image.E01> <out.zip>

Collects what KAPE's KapeTriage target would: event logs, registry hives and their
transaction logs, user hives, Amcache, Prefetch, $MFT, $UsnJrnl:$J, $LogFile, LNK and
Jump Lists, IE/Edge WebCache, SRUM and scheduled tasks. Executable files are skipped.

The image is untrusted: symbolic links are skipped, each file and the whole package are
size-capped, names are deduplicated case-insensitively (as artifact-forensic requires),
and a file is written to the ZIP only after it was read completely. Requires
dissect.target (Python 3.11-3.13). The output must not already exist.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from dissect.target import Target

GLOBS = [
    "Windows/System32/winevt/Logs/*.evtx",
    "Windows/System32/config/SAM*",
    "Windows/System32/config/SECURITY*",
    "Windows/System32/config/SOFTWARE*",
    "Windows/System32/config/SYSTEM*",
    "Windows/System32/config/DEFAULT*",
    "Windows/appcompat/Programs/Amcache.hve*",
    "Windows/Prefetch/*.pf",
    "Windows/System32/sru/*",
    "Windows/System32/Tasks/**/*",
    "Users/*/NTUSER.DAT*",
    "Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat*",
    "Users/*/AppData/Roaming/Microsoft/Windows/Recent/*.lnk",
    "Users/*/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/*",
    "Users/*/AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations/*",
    "Users/*/AppData/Local/Microsoft/Windows/WebCache/*",
    "Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/*",
]
NTFS = {"$MFT": "$MFT", "$LogFile": "$LogFile", "$Extend/$UsnJrnl:$J": "$Extend/$J"}
EXECUTABLE_SUFFIXES = {".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".ps1", ".bat", ".cmd", ".vbs", ".js"}
MAX_FILE_BYTES = 2 * 1024**3
MAX_TOTAL_BYTES = 16 * 1024**3
MAX_FILES = 20_000
CHUNK = 1 << 20


def read_to_temp(handle: Any, limit: int) -> tuple[Any, int, str]:
    """Copy ``handle`` into a temporary file; raise if it exceeds ``limit`` bytes."""
    spool = tempfile.TemporaryFile()
    digest = hashlib.sha256()
    size = 0
    try:
        while True:
            block = handle.read(CHUNK)
            if not block:
                break
            size += len(block)
            if size > limit:
                raise ValueError(f"larger than the {limit}-byte cap")
            digest.update(block)
            spool.write(block)
    except BaseException:
        spool.close()
        raise
    spool.seek(0)
    return spool, size, digest.hexdigest()


class Package:
    def __init__(self, archive: zipfile.ZipFile) -> None:
        self.archive = archive
        self.seen: set[str] = set()
        self.total = 0
        self.files: list[dict[str, Any]] = []
        self.errors: list[str] = []

    def add(self, name: str, opener: Any) -> None:
        key = name.casefold()
        if key in self.seen:
            return
        if len(self.files) >= MAX_FILES:
            raise RuntimeError(f"more than {MAX_FILES} files")
        try:
            with opener() as handle:
                spool, size, sha = read_to_temp(handle, min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - self.total))
        except Exception as exc:  # noqa: BLE001 - record the file as a gap and continue
            self.errors.append(f"{name}: {exc}")
            return
        with spool, self.archive.open(name, "w", force_zip64=True) as out:
            shutil.copyfileobj(spool, out, CHUNK)
        self.seen.add(key)
        self.total += size
        self.files.append({"path": name, "size": size, "sha256": sha})


def safe_relpath(path: Any, root: Any) -> str | None:
    """Return the path below ``root`` as a/b/c, or None when it is unsafe to collect.

    Every component from ``root`` down must be a plain name and not a symbolic link, so a
    linked directory or a crafted name inside the image cannot redirect the walk or the
    ZIP member name.
    """
    if path.is_symlink():
        return None
    parts = list(path.relative_to(root).parts)
    # A backslash inside one NTFS name would become a separator in the ZIP member name.
    if not parts or any(part in {"", ".", ".."} or "\x00" in part or "\\" in part or "/" in part for part in parts):
        return None
    rel = "/".join(parts)
    current = root
    for part in parts:
        current = current.joinpath(part)
        if current.is_symlink():
            return None
    return rel


def collect(target: Any, package: Package) -> None:
    root = target.fs.path("sysvol")
    for pattern in GLOBS:
        # Walk errors are recorded per pattern; write errors in package.add stay fatal.
        selected: list[tuple[str, Any]] = []
        try:
            for count, path in enumerate(root.glob(pattern)):
                if count >= MAX_FILES:
                    package.errors.append(f"glob {pattern}: stopped after {MAX_FILES} matches")
                    break
                try:
                    rel = safe_relpath(path, root)
                    if rel is None or not path.is_file():
                        continue
                except Exception as exc:  # noqa: BLE001
                    package.errors.append(f"{path}: {exc}")
                    continue
                if path.suffix.casefold() not in EXECUTABLE_SUFFIXES:
                    selected.append((rel, path))
        except Exception as exc:  # noqa: BLE001
            package.errors.append(f"glob {pattern}: {exc}")
        for rel, path in selected:
            package.add("C/" + rel, path.open)
    for source, dest in NTFS.items():
        package.add("C/" + dest, lambda source=source: root.joinpath(source).open())


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    image, out_zip = Path(sys.argv[1]), Path(sys.argv[2])
    manifest_path = out_zip.with_name(out_zip.name + ".manifest.json")
    for path in (out_zip, manifest_path):
        if path.exists():
            raise SystemExit(f"refusing to overwrite {path}")
    target = Target.open(image)
    with zipfile.ZipFile(out_zip, "x", zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
        package = Package(archive)
        collect(target, package)
    manifest = {"image": image.name, "files": package.files, "errors": package.errors}
    manifest_path.write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print(json.dumps({"files": len(package.files), "bytes": package.total, "errors": package.errors}, indent=1))


if __name__ == "__main__":
    main()

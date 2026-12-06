"""Extract a KapeTriage-like artifact set from an E01 into a ZIP with a C/... layout.

Usage: python -I extract_triage.py <image.E01> <out.zip>
Collects what KAPE's KapeTriage target would: event logs, registry hives and their
transaction logs, user hives, Amcache, Prefetch, $MFT, $UsnJrnl:$J, $LogFile, LNK and
Jump Lists, IE/Edge WebCache, SRUM and scheduled tasks. No executables are collected.
"""

from __future__ import annotations

import hashlib
import json
import sys
import zipfile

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
CHUNK = 1 << 20


def copy(handle, archive: zipfile.ZipFile, name: str) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with archive.open(name, "w", force_zip64=True) as out:
        while True:
            block = handle.read(CHUNK)
            if not block:
                break
            digest.update(block)
            size += len(block)
            out.write(block)
    return size, digest.hexdigest()


def main() -> None:
    image, out_zip = sys.argv[1], sys.argv[2]
    target = Target.open(image)
    root = target.fs.path("sysvol")
    manifest: list[dict[str, object]] = []
    errors: list[str] = []
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
        seen: set[str] = set()
        for pattern in GLOBS:
            for path in root.glob(pattern):
                rel = str(path.relative_to(root)).replace("\\", "/")
                if rel in seen:
                    continue
                try:
                    if not path.is_file():
                        continue
                    seen.add(rel)
                    with path.open() as handle:
                        size, sha = copy(handle, archive, "C/" + rel)
                    manifest.append({"path": "C/" + rel, "size": size, "sha256": sha})
                except Exception as exc:  # noqa: BLE001 - record and continue
                    errors.append(f"{rel}: {exc}")
        for source, dest in NTFS.items():
            try:
                with root.joinpath(source).open() as handle:
                    size, sha = copy(handle, archive, "C/" + dest)
                manifest.append({"path": "C/" + dest, "size": size, "sha256": sha})
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{source}: {exc}")
    print(json.dumps({"files": len(manifest), "errors": errors}, indent=1))
    with open(out_zip + ".manifest.json", "w", encoding="utf-8") as fh:
        json.dump({"image": image, "files": manifest, "errors": errors}, fh, indent=1)


if __name__ == "__main__":
    main()

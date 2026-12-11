"""Verify and repackage CAM-LDS archives as UAC-style collections."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import sys
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "validation" / "datasets.json"
MAX_MEMBER = 2 * 1024**3
MAX_TOTAL = 16 * 1024**3
MAX_MEMBERS = 100_000
BAD = '<>:"|?*'
SKIP_HOSTS = {"attacker", "wazuh"}


def safe_part(part: str) -> str | None:
    out = "".join(f"%{ord(c):02X}" if c in BAD or ord(c) < 32 else c for c in part)
    if out in ("", ".", ".."):
        return None
    out = out.rstrip(" .")
    # Windows devices are special even with an extension.
    if out.split(".")[0].upper() in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(10)), *(f"LPT{i}" for i in range(10))}:
        out = "%" + out
    return out or None


def repackage(zip_path: Path, out_root: Path, *, force: bool = False,
              registry: Path = REGISTRY) -> dict[str, int]:
    metadata: dict[str, Any] = json.loads(registry.read_text(encoding="utf-8"))
    archives = {a["name"]: a for d in metadata["datasets"] if d["id"] == "cam-lds" for a in d["archives"]}
    expected = archives.get(zip_path.name)
    if expected is None:
        raise ValueError("unknown CAM-LDS archive")
    scenario = zip_path.stem
    if safe_part(scenario) != scenario:
        raise ValueError("unsafe scenario name")
    root = out_root.resolve()
    base = root / scenario
    if base.is_symlink() or not base.resolve().is_relative_to(root):
        raise ValueError("unsafe output directory")
    if base.exists() and (not base.is_dir() or (any(base.iterdir()) and not force)):
        raise ValueError("scenario output is non-empty; use --force to overwrite")
    counts: dict[str, int] = {}
    hosts: set[str] = set()
    # Hash and extract through the same open handle.
    with zip_path.open("rb") as handle:
        digest = hashlib.sha256()
        for block in iter(lambda: handle.read(1024**2), b""):
            digest.update(block)
        if digest.hexdigest() != expected["sha256"]:
            raise ValueError("archive SHA-256 mismatch")
        handle.seek(0)
        with zipfile.ZipFile(handle) as archive:
            members = archive.infolist()
            if len(members) > MAX_MEMBERS or sum(i.file_size for i in members) > MAX_TOTAL:
                raise ValueError("archive exceeds member count or total byte cap")
            if any(i.file_size > MAX_MEMBER for i in members):
                raise ValueError("archive exceeds per-member byte cap")
            written = 0
            for info in members:
                name = info.filename
                parts = name.split("/")
                if (info.is_dir() or stat.S_ISLNK(info.external_attr >> 16)
                        or name.startswith(("/", "\\")) or "\\" in name
                        or any(p in ("", ".", "..") or re.match(r"^[A-Za-z]:", p) for p in parts)
                        or len(parts) < 4 or parts[0] != scenario):
                    continue
                host = parts[1]
                safe_host = safe_part(host)
                if safe_host is None:
                    continue
                if host == "attacker" and parts[2:] == ["logs", "attackmate.json"]:
                    rel = ["attackmate.json"]
                elif host in SKIP_HOSTS:
                    continue
                elif parts[2:4] == ["configs", "etc"] and len(parts) > 4:
                    rel = [safe_host, "[root]", "etc", *parts[4:]]
                elif parts[2:4] == ["logs", "log"] and len(parts) > 4:
                    rel = [safe_host, "[root]", "var", "log", *parts[4:]]
                else:
                    continue
                safe = [safe_part(p) for p in rel]
                if any(p is None for p in safe):
                    continue
                dest = base.joinpath(*(p for p in safe if p is not None))
                if not dest.resolve().is_relative_to(base.resolve()):
                    raise ValueError("destination escapes scenario directory")
                # Never follow existing links, including links within the scenario.
                if any(p.is_symlink() for p in (dest, *dest.parents) if p != root):
                    raise ValueError("destination contains a symlink")
                dest.parent.mkdir(parents=True, exist_ok=True)
                size = 0
                with archive.open(info) as src, dest.open("wb") as dst:
                    for block in iter(lambda: src.read(1024**2), b""):
                        size += len(block)
                        written += len(block)
                        if size > MAX_MEMBER or written > MAX_TOTAL:
                            raise ValueError("expanded archive exceeds byte cap")
                        dst.write(block)
                counts[host] = counts.get(host, 0) + 1
                if host not in SKIP_HOSTS:
                    hosts.add(safe_host)
    for host in sorted(hosts):
        log = base / host / "uac.log"
        if log.is_symlink() or not log.resolve().is_relative_to(base.resolve()):
            raise ValueError("unsafe uac.log destination")
        log.write_text(
            "2026-12-11 00:00:00 +0000 INF Unix-like Artifacts Collector 3.1.0\n"
            f"UAC version: 3.1.0\nOperating system: linux\nHostname: {host}\n"
            f"Note: repackaged from CAM-LDS {scenario} (CC BY 4.0, zenodo 18861762)\n",
            encoding="utf-8", newline="\n",
        )
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zip", type=Path, action="append", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    for path in args.zip:
        try:
            print(path.stem, repackage(path, args.out, force=args.force))
        except (ValueError, OSError, zipfile.BadZipFile) as exc:
            sys.exit(str(exc))


if __name__ == "__main__":
    main()

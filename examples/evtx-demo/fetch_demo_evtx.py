"""Download the four public EVTX files of the EVTX demo and check their SHA-256.

Usage: python -I fetch_demo_evtx.py <new_or_empty_folder_outside_the_repository>

The files come from mdecrevoisier/EVTX-to-MITRE-Attack (CC0-1.0) at a pinned commit.
They hold real attack traces that antivirus signatures may match: use a folder that
your antivirus excludes from real-time scanning, outside this repository.
Standard library only. Existing files are never overwritten, and the script refuses a
folder inside the repository.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import sys
import urllib.parse
import urllib.request
from pathlib import Path

REPOSITORY = "mdecrevoisier/EVTX-to-MITRE-Attack"
PINNED_COMMIT = "474856008f037ccd42753f02a631b42690195829"
FOLDER = "EVTX_full_APT_attack_steps"
MAX_BYTES = 4 * 1024 * 1024

# name -> (SHA-256, subfolder): "evidence" for the investigation, "aflag" for the -A check.
FILES = {
    "ID4688,5140,5145-WMIexec execution via SMB (GLOBAL).evtx": (
        "a9ab5847280f06ecad7598ff54a02bd73330ef2d093619d78c20728deeba6060",
        "evidence",
    ),
    "ID4688,4698,4699,5145,4624-ATexec remote trask creation (GLOBAL).evtx": (
        "befcc72aacc572fded5cb05f9022c00c9cf307044bebec66b5af8ae213a86752",
        "evidence",
    ),
    "ID5140-5145,4688,4697-Encrypted payload deployed with service over SMB (GLOBAL).evtx": (
        "46b69b857cb1663e4f2096a62d15e6388ddad5aa9528413ca97cefc7a9809501",
        "evidence",
    ),
    "ID4674,5142-Mimikatz print spool privileges requested.evtx": (
        "01a103032a0e14ad6bfb999b00a155a5e5efd5e03d0c9cd129e0bbb6387dec4b",
        "aflag",
    ),
}


def url_for(name: str) -> str:
    path = urllib.parse.quote(f"{FOLDER}/{name}")
    return f"https://raw.githubusercontent.com/{REPOSITORY}/{PINNED_COMMIT}/{path}"


def download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 - fixed https URL
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"download is larger than {MAX_BYTES} bytes: {url}")
    return data


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]


def output_problem(output: Path) -> str | None:
    resolved = output.resolve()
    if resolved == REPOSITORY_ROOT or resolved.is_relative_to(REPOSITORY_ROOT):
        return f"refusing to download attack logs into the repository: {resolved}"
    if output.is_symlink():
        return f"the output folder is a link: {output}"
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        return f"the output folder must be new or empty: {output}"
    return None


def write_new(path: Path, data: bytes) -> None:
    """Create path; fail if anything, even a dangling link, is already there."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "xb") as handle:
        handle.write(data)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("output", type=Path, help="new or empty folder outside the repository")
    output = parser.parse_args(argv).output
    problem = output_problem(output)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    failed = False
    for name, (expected, subfolder) in FILES.items():
        target = output / subfolder / name
        try:
            data = download(url_for(name))
        except (OSError, http.client.HTTPException, ValueError) as exc:
            print(f"download failed for {name}: {exc}", file=sys.stderr)
            failed = True
            continue
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected:
            print(f"SHA-256 mismatch for {name}: {actual}", file=sys.stderr)
            failed = True
            continue
        try:
            write_new(target, data)
            if subfolder == "evidence":
                # A sidecar for checking the copy later, for example with the
                # verify_sha256_manifest tool. The recorded run did not use it.
                write_new(target.with_name(name + ".sha256"), f"{actual} *{name}\n".encode())
        except OSError as exc:
            print(f"could not write {target}: {exc}", file=sys.stderr)
            failed = True
            continue
        print(f"ok {actual} {subfolder}/{name}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

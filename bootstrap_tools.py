"""User-run installer for external tools declared in external_tools_manifest.json.

MCP servers never download tools; run this script explicitly with --install.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import json
import os
import re
import shutil
import sys
import tempfile
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import unquote, urlparse
import urllib.request

MANIFEST_REL = Path("External Tools") / "external_tools_manifest.json"
USER_AGENT = "MyIRTeam-bootstrap"
READ_CHUNK = 256 * 1024
MEMBER_MAX_BYTES = 64 * 1024 * 1024
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
GITHUB_RELEASE_PREFIX = re.compile(
    r"^https://github\.com/[^/]+/[^/]+/releases/download/[^/]+/.+\Z"
)

# GitHub answers a release-asset URL with a redirect to one of these hosts.
REDIRECT_HOSTS = frozenset(
    {"objects.githubusercontent.com", "release-assets.githubusercontent.com"}
)

Fetcher = Callable[[str, Path, int], Path]


@dataclass(frozen=True)
class DownloadSpec:
    tool_id: str
    version: str
    sha256: str
    stable_relative_path: str
    url: str
    archive_sha256: str
    archive_size: int
    license: str
    members: dict[str, str]


def manifest_path(root: Path) -> Path:
    return root / MANIFEST_REL


def load_manifest(root: Path) -> dict[str, Any]:
    path = manifest_path(root)
    with open(path, encoding="utf-8") as handle:
        manifest = json.load(handle)
    if not isinstance(manifest, dict) or not isinstance(manifest.get("tools"), list):
        raise ValueError(f"manifest must be an object with a tools list: {path}")
    return manifest


def text_field(entry: dict[str, Any], key: str) -> str:
    """Return a manifest string field; a missing or non-string value reads as empty."""
    value = entry.get(key)
    return value.strip() if isinstance(value, str) else ""


def reject_url_endpoint(parsed: Any, *, label: str) -> None:
    if parsed.port is not None:
        raise ValueError(f"{label} must not specify an explicit port")
    if "@" in parsed.netloc:
        raise ValueError(f"{label} must not include userinfo")


def plain_dest_name(name: str) -> None:
    if not name or name in {".", ".."} or any(c in name for c in ("/", "\\", ":")):
        raise ValueError(f"invalid member destination name: {name!r}")
    if name != name.rstrip(". "):
        raise ValueError(f"invalid member destination name: {name!r}")
    if name != os.path.basename(name):
        raise ValueError(f"invalid member destination name: {name!r}")
    if ".." in PureWindowsPath(name).parts:
        raise ValueError(f"invalid member destination name: {name!r}")
    if PureWindowsPath(name).drive:
        raise ValueError(f"invalid member destination name: {name!r}")


def validate_stable_relative_path(stable: str, tool_id: str) -> None:
    if not stable.strip():
        raise ValueError(f"{tool_id}: stable_relative_path is required")
    if stable.startswith("/") or stable.startswith("\\"):
        raise ValueError(f"{tool_id}: stable_relative_path must be relative")
    if len(stable) >= 2 and stable[1] == ":":
        raise ValueError(f"{tool_id}: stable_relative_path must not be absolute")
    if "\\" in stable:
        raise ValueError(f"{tool_id}: stable_relative_path must use forward slashes")
    parts = PurePosixPath(stable).parts
    if len(parts) < 3 or parts[0] != "External Tools" or ".." in parts or "." in parts:
        raise ValueError(f"{tool_id}: stable_relative_path must stay under External Tools")


def external_tools_root(root: Path) -> Path:
    return (root / "External Tools").resolve()


def resolved_tool_path(root: Path, stable_relative_path: str) -> Path:
    validate_stable_relative_path(stable_relative_path, "tool")
    target = root / stable_relative_path
    if target.is_symlink():
        raise ValueError(f"refusing a symbolic link at {stable_relative_path}")
    # Resolve the folder only, so a link at the executable cannot move the destination.
    tool_dir = target.parent.resolve()
    if not tool_dir.is_relative_to(external_tools_root(root)) or tool_dir == external_tools_root(root):
        raise ValueError("stable_relative_path resolves outside a tool folder in External Tools")
    return tool_dir / target.name


def validate_download_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"download URL must use https: {url}")
    reject_url_endpoint(parsed, label="download URL")
    if parsed.hostname != "github.com":
        raise ValueError(f"download URL host must be github.com: {url}")
    if not GITHUB_RELEASE_PREFIX.match(url):
        raise ValueError(f"download URL must be a GitHub release asset: {url}")


def validate_redirect_url(url: str) -> None:
    """Allow GitHub's release-asset redirect targets; the pinned hashes do the rest."""
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if parsed.scheme != "https":
        raise ValueError(f"redirect must use https: {host}")
    reject_url_endpoint(parsed, label="redirect URL")
    if host != "github.com" and host not in REDIRECT_HOSTS:
        raise ValueError(f"redirect to an unexpected host: {host}")


def download_member_name(url: str) -> str:
    segment = unquote(urlparse(url).path.rsplit("/", 1)[-1])
    if not segment:
        raise ValueError(f"cannot derive archive name from URL: {url}")
    plain_dest_name(segment)
    return segment


def parse_members(raw_members: Any, tool_id: str) -> dict[str, str]:
    """Validate the archive-member to destination-name map of one download entry."""
    if not isinstance(raw_members, dict) or not raw_members:
        raise ValueError(f"{tool_id}: members must be a non-empty object")
    members: dict[str, str] = {}
    dest_folded: set[str] = set()
    for archive_name, dest_name in raw_members.items():
        if not isinstance(archive_name, str) or not isinstance(dest_name, str):
            raise ValueError(f"{tool_id}: invalid members entry")
        plain_dest_name(dest_name)
        folded = dest_name.casefold()
        if folded in dest_folded:
            raise ValueError(f"{tool_id}: duplicate member destination: {dest_name!r}")
        dest_folded.add(folded)
        members[archive_name] = dest_name
    return members


def parse_download_spec(entry: dict[str, Any]) -> DownloadSpec:
    tool_id = text_field(entry, "id")
    if not tool_id:
        raise ValueError("tool entry missing id")
    download = entry.get("download")
    if not isinstance(download, dict) or not download:
        raise ValueError(f"{tool_id}: missing download object")
    url = str(download.get("url", ""))
    validate_download_url(url)
    archive_sha256 = str(download.get("archive_sha256", "")).lower()
    if not HEX64.fullmatch(archive_sha256):
        raise ValueError(f"{tool_id}: invalid archive_sha256")
    archive_size = download.get("archive_size")
    if isinstance(archive_size, bool) or not isinstance(archive_size, int) or archive_size <= 0:
        raise ValueError(f"{tool_id}: archive_size must be a positive integer")
    license_name = text_field(download, "license")
    if not license_name:
        raise ValueError(f"{tool_id}: download.license is required")
    members = parse_members(download.get("members"), tool_id)
    stable = text_field(entry, "stable_relative_path")
    validate_stable_relative_path(stable, tool_id)
    exe_basename = PurePosixPath(stable).name
    exe_dests = [dest for dest in members.values() if dest == exe_basename]
    if len(exe_dests) != 1:
        raise ValueError(
            f"{tool_id}: exactly one member must map to {exe_basename!r}, found {len(exe_dests)}"
        )
    sha256 = text_field(entry, "sha256").lower()
    if not HEX64.fullmatch(sha256):
        raise ValueError(f"{tool_id}: tool sha256 pin is required for download installs")
    version = text_field(entry, "version")
    if not version:
        raise ValueError(f"{tool_id}: version is required for download installs")
    return DownloadSpec(
        tool_id=tool_id,
        version=version,
        sha256=sha256,
        stable_relative_path=stable,
        url=url,
        archive_sha256=archive_sha256,
        archive_size=archive_size,
        license=license_name,
        members=members,
    )


def load_download_specs(root: Path) -> dict[str, DownloadSpec]:
    manifest = load_manifest(root)
    specs: dict[str, DownloadSpec] = {}
    for entry in manifest.get("tools", []):
        if not isinstance(entry, dict):
            continue
        if "download" not in entry:
            continue
        spec = parse_download_spec(entry)
        if spec.tool_id in specs:
            raise ValueError(f"duplicate tool id: {spec.tool_id}")
        specs[spec.tool_id] = spec
    return specs


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(READ_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def executable_dest_for(spec: DownloadSpec) -> str:
    return Path(spec.stable_relative_path).name


class _HttpsGithubRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        validate_redirect_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def network_fetcher(url: str, dest_path: Path, archive_size: int) -> Path:
    validate_download_url(url)
    opener = urllib.request.build_opener(_HttpsGithubRedirectHandler())
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    total = 0
    with opener.open(request, timeout=60) as response:
        validate_redirect_url(response.geturl())
        with open(dest_path, "wb") as handle:
            while True:
                chunk = response.read(READ_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > archive_size:
                    raise ValueError("archive download exceeded declared archive_size")
                handle.write(chunk)
    if total != archive_size:
        raise ValueError(
            f"archive size {total} does not match declared archive_size {archive_size}"
        )
    return dest_path


def verify_installed(root: Path) -> int:
    try:
        manifest = load_manifest(root)
    except (OSError, ValueError) as exc:
        print(f"cannot read manifest: {exc}")
        return 2
    mismatch = False
    for entry in manifest["tools"]:
        if not isinstance(entry, dict):
            continue
        state = installed_state(root, entry)
        print(f"{text_field(entry, 'id') or 'unknown'}: {state}")
        mismatch = mismatch or state not in {"OK", "MISSING", "UNPINNED"}
    return 1 if mismatch else 0


def installed_state(root: Path, entry: dict[str, Any]) -> str:
    """Return OK, MISSING, UNPINNED, MISMATCH, or an ERROR line for one manifest entry."""
    pin = text_field(entry, "sha256").lower()
    if not pin:
        return "UNPINNED"
    try:
        tool_path = resolved_tool_path(root, text_field(entry, "stable_relative_path"))
        if not tool_path.is_file():
            return "MISSING"
        return "OK" if sha256_file(tool_path) == pin else "MISMATCH"
    except (OSError, ValueError) as exc:
        return f"ERROR ({exc})"


def read_zip_member(zf: zipfile.ZipFile, name: str) -> bytes:
    try:
        info = zf.getinfo(name)
    except KeyError as exc:
        raise ValueError(f"archive missing member: {name}") from exc
    if info.is_dir():
        raise ValueError(f"archive member is a directory: {name}")
    if info.file_size > MEMBER_MAX_BYTES:
        raise ValueError(f"archive member too large: {name}")
    chunks: list[bytes] = []
    total = 0
    with zf.open(info, "r") as handle:
        while True:
            chunk = handle.read(READ_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > MEMBER_MAX_BYTES:
                raise ValueError(f"archive member too large: {name}")
            chunks.append(chunk)
    return b"".join(chunks)


def fetch_member_payloads(spec: DownloadSpec, source: Fetcher, temp_dir: Path) -> dict[str, bytes]:
    """Fetch the archive, verify it, and return the verified member payloads by destination."""
    archive_path = source(spec.url, temp_dir / download_member_name(spec.url), spec.archive_size)
    if not archive_path.is_file():
        raise ValueError("fetcher did not produce an archive file")
    if archive_path.stat().st_size != spec.archive_size:
        raise ValueError("archive size does not match manifest archive_size")
    if sha256_file(archive_path) != spec.archive_sha256:
        raise ValueError("archive SHA-256 does not match manifest")
    payloads: dict[str, bytes] = {}
    with zipfile.ZipFile(archive_path) as zf:
        for archive_member, dest_name in spec.members.items():
            payloads[dest_name] = read_zip_member(zf, archive_member)
    exe_name = executable_dest_for(spec).casefold()
    for dest_name, payload in payloads.items():
        if dest_name.casefold() == exe_name and sha256_bytes(payload) != spec.sha256:
            raise ValueError("executable SHA-256 does not match manifest pin")
    return payloads


def differing_existing_file(tool_dir: Path, payloads: dict[str, bytes]) -> str | None:
    """Return the first existing destination whose content differs from its payload."""
    for dest_name, payload in payloads.items():
        final_path = tool_dir / dest_name
        if final_path.is_file() and sha256_file(final_path) != sha256_bytes(payload):
            return dest_name
    return None


def write_payloads(tool_dir: Path, payloads: dict[str, bytes], exe_name: str) -> None:
    """Stage every payload in tool_dir, then move companions first and the executable last."""
    tool_dir.mkdir(parents=True, exist_ok=True)
    order = sorted(payloads, key=lambda name: name.casefold() == exe_name.casefold())
    staged: list[tuple[Path, Path]] = []
    try:
        for dest_name in order:
            final_path = tool_dir / dest_name
            if final_path.is_symlink() or (final_path.exists() and not final_path.is_file()):
                raise ValueError(f"destination is not a regular file: {dest_name}")
        for dest_name in order:
            fd, temp_name = tempfile.mkstemp(dir=tool_dir, prefix=".bootstrap-", suffix=".tmp")
            staged.append((Path(temp_name), tool_dir / dest_name))
            with os.fdopen(fd, "wb") as handle:
                handle.write(payloads[dest_name])
        for temp_path, final_path in staged:
            os.replace(temp_path, final_path)
    finally:
        for temp_path, _final_path in staged:
            with contextlib.suppress(OSError):
                temp_path.unlink(missing_ok=True)


def install_tool(
    root: Path,
    spec: DownloadSpec,
    source: Fetcher,
    *,
    force: bool = False,
) -> bool:
    """Install one tool. Returns True on success."""
    try:
        exe_path = resolved_tool_path(root, spec.stable_relative_path)
        tool_dir = exe_path.parent
        pinned = exe_path.is_file() and sha256_file(exe_path) == spec.sha256
        if exe_path.is_file() and not pinned and not force:
            print(f"{spec.tool_id}: MISMATCH (refusing to overwrite without --force)")
            return False
        if pinned and not force and all((tool_dir / d).is_file() for d in spec.members.values()):
            print(f"{spec.tool_id}: OK (already installed)")
            return True
        temp_dir = Path(tempfile.mkdtemp(prefix="myirteam-bootstrap-"))
        try:
            payloads = fetch_member_payloads(spec, source, temp_dir)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)
        differing = differing_existing_file(tool_dir, payloads)
        if differing is not None and not force:
            print(f"{spec.tool_id}: {differing} differs (refusing to overwrite without --force)")
            return False
        write_payloads(tool_dir, payloads, executable_dest_for(spec))
        if sha256_file(exe_path) != spec.sha256:
            exe_path.unlink(missing_ok=True)
            raise ValueError("installed executable SHA-256 verification failed")
        print(f"{spec.tool_id}: installed")
        return True
    except (
        OSError,
        ValueError,
        RuntimeError,
        NotImplementedError,
        zlib.error,
        zipfile.BadZipFile,
        http.client.HTTPException,
    ) as exc:
        print(f"{spec.tool_id}: {exc}")
        return False


def print_next_steps() -> None:
    print(
        "Next: run `python portable_setup.py` to regenerate MCP configs if needed, "
        "then restart the MCP client."
    )


def install_tools(
    root: Path,
    tool_ids: list[str] | None,
    *,
    accept_licenses: bool,
    from_dir: Path | None,
    force: bool,
    fetcher: Fetcher,
) -> int:
    try:
        all_specs = load_download_specs(root)
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 2
    if tool_ids is None or len(tool_ids) == 0:
        selected = list(all_specs.values())
    else:
        selected = []
        for tool_id in tool_ids:
            spec = all_specs.get(tool_id)
            if spec is None:
                print(f"unknown or non-downloadable tool id: {tool_id}", file=sys.stderr)
                return 2
            selected.append(spec)
    if not accept_licenses:
        for spec in selected:
            print(f"{spec.tool_id} {spec.version} {spec.license} {spec.url}")
        print("Review each license, then re-run with --accept-licenses.")
        return 2

    def resolve_source(url: str, dest_path: Path, archive_size: int) -> Path:
        if from_dir is not None:
            local = from_dir / dest_path.name
            if not local.is_file():
                raise ValueError(f"archive not found in --from-dir: {local.name}")
            return local
        return fetcher(url, dest_path, archive_size)

    any_failed = False
    any_success = False
    for spec in selected:
        ok = install_tool(root, spec, resolve_source, force=force)
        if ok:
            any_success = True
        else:
            any_failed = True
    if any_success:
        print_next_steps()
    return 1 if any_failed else 0


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify or install pinned external tools.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--verify",
        action="store_true",
        help="report installed pin state (default when no install mode is given)",
    )
    mode.add_argument(
        "--install",
        nargs="*",
        metavar="TOOL_ID",
        help="install tools with manifest download entries (default: all)",
    )
    parser.add_argument(
        "--accept-licenses",
        action="store_true",
        help="required for --install; confirms you reviewed each tool license",
    )
    parser.add_argument(
        "--from-dir",
        type=Path,
        metavar="DIR",
        help="offline install: read release archives from DIR",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="replace an installed executable that does not match the pin",
    )
    args = parser.parse_args(argv)
    if args.install is None and (
        args.accept_licenses or args.from_dir is not None or args.force
    ):
        parser.error("--accept-licenses, --from-dir, and --force require --install")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    root = Path(__file__).resolve().parent
    if args.install is not None:
        return install_tools(
            root,
            args.install,
            accept_licenses=args.accept_licenses,
            from_dir=args.from_dir,
            force=args.force,
            fetcher=network_fetcher,
        )
    return verify_installed(root)


if __name__ == "__main__":
    raise SystemExit(main())

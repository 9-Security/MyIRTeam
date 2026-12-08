"""User-run installer for external tools declared in external_tools_manifest.json.

MCP servers never download tools; run this script explicitly with --install.
"""

from __future__ import annotations

import argparse
import contextlib
import http.client
import os
import shutil
import sys
import tempfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlparse
import urllib.request

_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import bootstrap_lib as lib
import bootstrap_signature as sig

MANIFEST_REL = lib.MANIFEST_REL
USER_AGENT = lib.USER_AGENT
READ_CHUNK = lib.READ_CHUNK
MEMBER_MAX_BYTES = lib.MEMBER_MAX_BYTES
HEX64 = lib.HEX64
GITHUB_RELEASE_PREFIX = lib.GITHUB_RELEASE_PREFIX
REDIRECT_HOSTS = lib.REDIRECT_HOSTS

Fetcher = lib.Fetcher

manifest_path = lib.manifest_path
load_manifest = lib.load_manifest
text_field = lib.text_field
reject_url_endpoint = lib.reject_url_endpoint
plain_dest_name = lib.plain_dest_name
validate_stable_relative_path = lib.validate_stable_relative_path
external_tools_root = lib.external_tools_root
resolved_tool_path = lib.resolved_tool_path
sha256_file = lib.sha256_file
sha256_bytes = lib.sha256_bytes
download_member_name = lib.download_member_name
read_zip_member = lib.read_zip_member

set_signature_checker = sig.set_signature_checker
check_signatures = sig.check_signatures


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


def validate_download_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"download URL must use https: {url}")
    lib.reject_url_endpoint(parsed, label="download URL")
    if parsed.hostname != "github.com":
        raise ValueError(f"download URL host must be github.com: {url}")
    if not GITHUB_RELEASE_PREFIX.match(url):
        raise ValueError(f"download URL must be a GitHub release asset: {url}")


def validate_redirect_url(url: str) -> None:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if parsed.scheme != "https":
        raise ValueError(f"redirect must use https: {host}")
    lib.reject_url_endpoint(parsed, label="redirect URL")
    if host != "github.com" and host not in REDIRECT_HOSTS:
        raise ValueError(f"redirect to an unexpected host: {host}")


def parse_members(raw_members: Any, tool_id: str) -> dict[str, str]:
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
    if entry.get("signature_trust"):
        raise ValueError(f"{tool_id}: use parse_signature_spec for signature-trust tools")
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
        if entry.get("signature_trust"):
            continue
        spec = parse_download_spec(entry)
        if spec.tool_id in specs:
            raise ValueError(f"duplicate tool id: {spec.tool_id}")
        specs[spec.tool_id] = spec
    return specs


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


def installed_state(root: Path, entry: dict[str, Any]) -> str:
    if entry.get("signature_trust"):
        return sig.signature_installed_state(root, entry)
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


def verify_installed(
    root: Path,
    *,
    check_signatures: bool = False,
    trust_thumbprint: str | None = None,
) -> int:
    try:
        manifest = load_manifest(root)
    except (OSError, ValueError) as exc:
        print(f"cannot read manifest: {exc}")
        return 2
    pins_warning: str | None = None
    try:
        sig.read_local_pins(root)
    except ValueError as exc:
        pins_warning = str(exc)
        print(f"local_pins.json: {pins_warning}")
    mismatch = False
    for entry in manifest["tools"]:
        if not isinstance(entry, dict):
            continue
        tool_id = text_field(entry, "id") or "unknown"
        if entry.get("signature_trust") and check_signatures:
            state = sig.signature_installed_state(
                root,
                entry,
                check_sigs=True,
                extra_thumbprint=trust_thumbprint,
            )
        else:
            state = installed_state(root, entry)
        print(f"{tool_id}: {state}")
        if entry.get("signature_trust"):
            if state in {"OK (tested build)", "MISSING"} or state.startswith("OK (signed build "):
                continue
            mismatch = True
            continue
        mismatch = mismatch or state not in {"OK", "MISSING", "UNPINNED"}
    if check_signatures:
        print("Note: --verify --signatures may contact certificate revocation services online.")
    return 1 if mismatch else 0


def fetch_member_payloads(spec: DownloadSpec, source: Fetcher, temp_dir: Path) -> dict[str, bytes]:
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
    for dest_name, payload in payloads.items():
        final_path = tool_dir / dest_name
        if final_path.is_file() and sha256_file(final_path) != sha256_bytes(payload):
            return dest_name
    return None


def write_payloads(tool_dir: Path, payloads: dict[str, bytes], exe_name: str) -> None:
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


def _resolve_source(
    from_dir: Path | None,
    fetcher: Fetcher,
    *,
    signature: bool,
) -> Fetcher:
    def resolve(url: str, dest_path: Path, size_or_cap: int) -> Path:
        if from_dir is not None:
            local = from_dir / dest_path.name
            if not local.is_file():
                raise ValueError(f"archive not found in --from-dir: {local.name}")
            return local
        if signature:
            return sig.ez_network_fetcher(url, dest_path, size_or_cap)
        return fetcher(url, dest_path, size_or_cap)

    return resolve


def install_tools(
    root: Path,
    tool_ids: list[str] | None,
    *,
    accept_licenses: bool,
    from_dir: Path | None,
    force: bool,
    upgrade: bool,
    fetcher: Fetcher,
    trust_thumbprint: str | None,
) -> int:
    try:
        archive_specs = load_download_specs(root)
        signature_specs = sig.load_signature_specs(root)
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 2
    all_specs: dict[str, tuple[str, object]] = {}
    for archive_spec in archive_specs.values():
        all_specs[archive_spec.tool_id] = ("archive", archive_spec)
    for signature_spec in signature_specs.values():
        all_specs[signature_spec.tool_id] = ("signature", signature_spec)

    if tool_ids is None or len(tool_ids) == 0:
        # --upgrade only applies to signature-trust tools; archive-pinned tools are
        # always the pinned build, so an implicit selection leaves them out.
        selected = [
            item for item in all_specs.items() if not upgrade or item[1][0] == "signature"
        ]
    else:
        selected = []
        for tool_id in tool_ids:
            item = all_specs.get(tool_id)
            if item is None:
                print(f"unknown or non-installable tool id: {tool_id}", file=sys.stderr)
                return 2
            selected.append((tool_id, item))

    if not accept_licenses:
        for _tool_id, (kind, spec) in selected:
            if kind == "archive":
                assert isinstance(spec, DownloadSpec)
                print(f"{spec.tool_id} {spec.version} {spec.license} {spec.url}")
            else:
                assert isinstance(spec, sig.SignatureSpec)
                print(f"{spec.tool_id} {spec.version} {spec.license} {spec.url}")
        print("Review each license, then re-run with --accept-licenses.")
        return 2

    extra_thumb: str | None = None
    if trust_thumbprint:
        extra_thumb = lib.validate_thumbprint(trust_thumbprint, label="--trust-thumbprint")

    source = _resolve_source(from_dir, fetcher, signature=False)
    any_failed = False
    any_success = False
    for tool_id, (kind, spec) in selected:
        if kind == "archive":
            assert isinstance(spec, DownloadSpec)
            if upgrade:
                print(f"{tool_id}: --upgrade applies only to signature-trust EZ Tools")
                any_failed = True
                continue
            ok = install_tool(root, spec, source, force=force)
        else:
            assert isinstance(spec, sig.SignatureSpec)
            sig_source = _resolve_source(from_dir, fetcher, signature=True)
            ok = sig.install_signature_tool(
                root,
                spec,
                sig_source,
                force=force,
                upgrade=upgrade,
                extra_thumbprint=extra_thumb,
            )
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
        "--upgrade",
        nargs="*",
        metavar="TOOL_ID",
        help="fetch the latest signed EZ Tools build (implies install)",
    )
    parser.add_argument(
        "--accept-licenses",
        action="store_true",
        help="required for --install/--upgrade; confirms you reviewed each tool license",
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
    parser.add_argument(
        "--trust-thumbprint",
        metavar="THUMBPRINT",
        help="additionally trust this Authenticode certificate thumbprint",
    )
    parser.add_argument(
        "--signatures",
        action="store_true",
        help="with --verify, re-check Authenticode signatures (may use the network)",
    )
    args = parser.parse_args(argv)
    installing = args.install is not None or args.upgrade is not None
    if not installing and (
        args.accept_licenses or args.from_dir is not None or args.force or args.trust_thumbprint
    ):
        parser.error(
            "--accept-licenses, --from-dir, --force, and --trust-thumbprint require --install or --upgrade"
        )
    if args.signatures and not args.verify:
        parser.error("--signatures requires --verify")
    if args.trust_thumbprint and not installing:
        parser.error("--trust-thumbprint requires --install or --upgrade")
    if args.upgrade is not None and args.install is not None:
        parser.error("--install and --upgrade cannot be combined")
    return args


def main(argv: list[str] | None = None) -> int:
    # A localized OS error message must not crash the report on a narrow console
    # code page (for example cp1252 printing a Chinese WinError).
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")
    args = parse_args(argv)
    root = Path(__file__).resolve().parent
    install_list = args.install if args.install is not None else args.upgrade
    if install_list is not None:
        return install_tools(
            root,
            install_list,
            accept_licenses=args.accept_licenses,
            from_dir=args.from_dir,
            force=args.force,
            upgrade=args.upgrade is not None,
            fetcher=network_fetcher,
            trust_thumbprint=args.trust_thumbprint,
        )
    trust_thumb: str | None = None
    if args.trust_thumbprint:
        trust_thumb = lib.validate_thumbprint(args.trust_thumbprint, label="--trust-thumbprint")
    return verify_installed(
        root,
        check_signatures=args.signatures,
        trust_thumbprint=trust_thumb,
    )


if __name__ == "__main__":
    raise SystemExit(main())

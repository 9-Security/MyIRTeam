"""Microsoft-signed Sysinternals install path for bootstrap_tools.py.

download.sysinternals.com serves only the newest build of each tool, at an
unversioned URL, signed by Microsoft with certificates that change about once
a year. A tested build is trusted by its SHA-256 (the manifest pin). Any other
build is installed only when its Authenticode signature is valid and
timestamped, its signer is Microsoft Corporation, its certificate chain runs
through one of the pinned Microsoft code-signing CAs to a pinned root, and its
version is no lower than the tested one. Every build's signature is checked.

Only the 64-bit command-line executable and the license text are installed,
into the folder the four tools share (``Sysinternals Suite``).
"""

from __future__ import annotations

import http.client
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlparse

_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import bootstrap_lib as lib
import bootstrap_signature as sig

TRUST_KEY = "ca_signature_trust"
# Besides the executable, only license text is installed.
TEXT_MEMBER_SUFFIX = ".txt"
# Signer, issuing CA, root: the shape of every Microsoft code-signing chain pinned here.
CHAIN_LENGTH = 3


@dataclass(frozen=True)
class SysinternalsSpec:
    tool_id: str
    version: str
    sha256: str
    stable_relative_path: str
    url: str
    license: str
    max_archive_size: int
    members: dict[str, str]
    signer_subject: str
    original_filename: str
    product_name: str
    intermediate_thumbprints: tuple[str, ...]
    root_thumbprints: tuple[str, ...]
    revoked_thumbprints: tuple[str, ...]
    require_timestamp: bool


@dataclass(frozen=True)
class ExeVerification:
    sha256: str
    version: str
    signer_thumbprint: str
    tested: bool


def is_sysinternals_entry(entry: dict[str, Any]) -> bool:
    return isinstance(entry.get(TRUST_KEY), dict) and bool(entry.get(TRUST_KEY))


def validate_sysinternals_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"download URL must use https: {url}")
    lib.reject_url_endpoint(parsed, label="download URL")
    if parsed.hostname != lib.SYSINTERNALS_HOST:
        raise ValueError(f"download URL host must be {lib.SYSINTERNALS_HOST}: {url}")
    if not lib.SYSINTERNALS_ZIP.fullmatch(parsed.path or ""):
        raise ValueError(f"download URL path must be /files/<Tool>.zip: {url}")


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """download.sysinternals.com serves the archives directly; any redirect is refused."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise ValueError(f"redirect refused: {newurl}")


def sysinternals_network_fetcher(url: str, dest_path: Path, max_archive_size: int) -> Path:
    validate_sysinternals_url(url)
    opener = urllib.request.build_opener(_RefuseRedirects())
    request = urllib.request.Request(url, headers={"User-Agent": lib.USER_AGENT})
    total = 0
    with opener.open(request, timeout=60) as response:
        validate_sysinternals_url(response.geturl())
        with open(dest_path, "wb") as handle:
            while True:
                chunk = response.read(lib.READ_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_archive_size:
                    raise ValueError("archive download exceeded max_archive_size")
                handle.write(chunk)
    return dest_path


def _thumbprint_list(raw: Any, tool_id: str, key: str, *, required: bool) -> tuple[str, ...]:
    if raw is None and not required:
        return ()
    if not isinstance(raw, list) or (required and not raw):
        raise ValueError(f"{tool_id}: {key} must be a {'non-empty ' if required else ''}list")
    values: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ValueError(f"{tool_id}: invalid {key} entry")
        values.append(lib.validate_thumbprint(item, label=f"{tool_id} {key}"))
    return tuple(values)


def _parse_members(raw: Any, tool_id: str, exe_name: str) -> dict[str, str]:
    if not isinstance(raw, dict) or not raw:
        raise ValueError(f"{tool_id}: members must be a non-empty object")
    members: dict[str, str] = {}
    folded: set[str] = set()
    for archive_name, dest_name in raw.items():
        if not isinstance(archive_name, str) or not isinstance(dest_name, str):
            raise ValueError(f"{tool_id}: invalid members entry")
        lib.plain_dest_name(dest_name)
        if dest_name.casefold() in folded:
            raise ValueError(f"{tool_id}: duplicate member destination: {dest_name!r}")
        folded.add(dest_name.casefold())
        if dest_name != exe_name and not dest_name.casefold().endswith(TEXT_MEMBER_SUFFIX):
            raise ValueError(f"{tool_id}: only the executable and .txt files may be installed: {dest_name!r}")
        members[archive_name] = dest_name
    if list(members.values()).count(exe_name) != 1:
        raise ValueError(f"{tool_id}: exactly one member must map to {exe_name!r}")
    return members


def parse_sysinternals_spec(entry: dict[str, Any]) -> SysinternalsSpec:
    tool_id = lib.text_field(entry, "id")
    if not tool_id:
        raise ValueError("tool entry missing id")
    download = entry.get("download")
    trust = entry.get(TRUST_KEY)
    if not isinstance(download, dict) or not download:
        raise ValueError(f"{tool_id}: missing download object")
    if not isinstance(trust, dict) or not trust:
        raise ValueError(f"{tool_id}: missing {TRUST_KEY} object")
    if entry.get("signature_trust") or "archive_sha256" in download:
        raise ValueError(f"{tool_id}: {TRUST_KEY} cannot be combined with another trust mode")
    url = str(download.get("url", ""))
    validate_sysinternals_url(url)
    max_archive_size = download.get("max_archive_size")
    if isinstance(max_archive_size, bool) or not isinstance(max_archive_size, int) or max_archive_size <= 0:
        raise ValueError(f"{tool_id}: max_archive_size must be a positive integer")
    license_name = lib.text_field(download, "license")
    if not license_name:
        raise ValueError(f"{tool_id}: download.license is required")
    stable = lib.text_field(entry, "stable_relative_path")
    lib.validate_stable_relative_path(stable, tool_id)
    if PurePosixPath(stable).parts[0] != lib.SHARED_TOOL_ROOT:
        raise ValueError(f"{tool_id}: stable_relative_path must be in {lib.SHARED_TOOL_ROOT}")
    sha256 = lib.text_field(entry, "sha256").lower()
    if not lib.HEX64.fullmatch(sha256):
        raise ValueError(f"{tool_id}: tool sha256 pin is required")
    version = lib.text_field(entry, "version")
    if not version:
        raise ValueError(f"{tool_id}: version is required")
    signer_subject = lib.text_field(trust, "signer_subject")
    if not signer_subject:
        raise ValueError(f"{tool_id}: signer_subject is required")
    require_timestamp = trust.get("require_timestamp")
    if not isinstance(require_timestamp, bool):
        raise ValueError(f"{tool_id}: require_timestamp must be boolean")
    # Microsoft signs thousands of programs with the same CA: the version resource
    # names which one this is, so another signed Microsoft program is refused.
    original_filename = lib.text_field(trust, "original_filename")
    product_name = lib.text_field(trust, "product_name")
    if not original_filename or not product_name:
        raise ValueError(f"{tool_id}: original_filename and product_name are required")
    return SysinternalsSpec(
        tool_id=tool_id,
        version=version,
        sha256=sha256,
        stable_relative_path=stable,
        url=url,
        license=license_name,
        max_archive_size=max_archive_size,
        members=_parse_members(download.get("members"), tool_id, PurePosixPath(stable).name),
        signer_subject=signer_subject,
        original_filename=original_filename,
        product_name=product_name,
        intermediate_thumbprints=_thumbprint_list(
            trust.get("intermediate_thumbprints"), tool_id, "intermediate_thumbprints", required=True
        ),
        root_thumbprints=_thumbprint_list(trust.get("root_thumbprints"), tool_id, "root_thumbprints", required=True),
        revoked_thumbprints=_thumbprint_list(
            trust.get("revoked_thumbprints"), tool_id, "revoked_thumbprints", required=False
        ),
        require_timestamp=require_timestamp,
    )


def load_sysinternals_specs(root: Path) -> dict[str, SysinternalsSpec]:
    specs: dict[str, SysinternalsSpec] = {}
    for entry in lib.load_manifest(root).get("tools", []):
        if not isinstance(entry, dict) or not is_sysinternals_entry(entry):
            continue
        spec = parse_sysinternals_spec(entry)
        if spec.tool_id in specs:
            raise ValueError(f"duplicate tool id: {spec.tool_id}")
        specs[spec.tool_id] = spec
    return specs


IMAGE_FILE_MACHINE_AMD64 = 0x8664


def pe_machine(path: Path) -> int | None:
    """The COFF Machine field of a PE file, or None if the file is not a PE image."""
    with open(path, "rb") as handle:
        header = handle.read(0x40)
        if len(header) < 0x40 or header[:2] != b"MZ":
            return None
        offset = int.from_bytes(header[0x3C:0x40], "little")
        if offset < 0x40 or offset > 0x10000:
            return None
        handle.seek(offset)
        pe = handle.read(6)
    if len(pe) < 6 or pe[:4] != b"PE\0\0":
        return None
    return int.from_bytes(pe[4:6], "little")


def verify_exe(path: Path, spec: SysinternalsSpec) -> ExeVerification:
    """Check one Sysinternals executable's signature, chain and, if untested, version."""
    if sys.platform != "win32" and sig._signature_checker is None:
        raise NotImplementedError("Authenticode signature verification requires Windows")
    digest = lib.sha256_file(path)
    name = path.name
    # The 32-bit builds carry the same names and signer but start an embedded
    # 64-bit image that no pin covers, so only an AMD64 image is accepted.
    if pe_machine(path) != IMAGE_FILE_MACHINE_AMD64:
        raise ValueError(f"{name}: not a 64-bit (AMD64) executable")
    info = sig.check_signatures([path])[path.resolve()]
    chain = info.chain_thumbprints
    revoked = set(spec.revoked_thumbprints)
    if any(thumbprint in revoked for thumbprint in chain):
        raise ValueError(f"{name}: a revoked certificate is in its signature chain")
    if info.status != "Valid":
        raise ValueError(f"{name}: Authenticode status {info.status} ({info.status_message})")
    if info.subject != spec.signer_subject:
        raise ValueError(f"{name}: signer subject mismatch ({info.subject!r})")
    if spec.require_timestamp and not info.has_timestamp:
        raise ValueError(f"{name}: signature timestamp is required")
    if (info.original_filename or "").casefold() != spec.original_filename.casefold() or (
        info.product_name or ""
    ).casefold() != spec.product_name.casefold():
        raise ValueError(
            f"{name}: not {spec.original_filename} ({spec.product_name}); "
            f"the file says {info.original_filename!r} ({info.product_name!r})"
        )
    if (
        len(chain) != CHAIN_LENGTH
        or chain[1] not in spec.intermediate_thumbprints
        or chain[-1] not in spec.root_thumbprints
    ):
        raise ValueError(f"{name}: the signature does not chain to a pinned Microsoft CA ({', '.join(chain)})")
    tested = digest == spec.sha256
    version = info.file_version_numeric or ""
    if not tested and not (version and lib.version_at_least(version, spec.version)):
        raise ValueError(f"{name}: version {version or 'unknown'} is lower than the tested {spec.version}")
    return ExeVerification(sha256=digest, version=version or spec.version, signer_thumbprint=chain[0], tested=tested)


def _accepted_hashes(root: Path, spec: SysinternalsSpec) -> set[str]:
    accepted = {spec.sha256}
    entry = sig.local_pin_entry(root, spec.tool_id)
    if entry and isinstance(entry.get("sha256"), str):
        accepted.add(str(entry["sha256"]).lower())
    return accepted


def _fetch_payloads(spec: SysinternalsSpec, source: lib.Fetcher, temp_dir: Path) -> dict[str, bytes]:
    archive_path = source(spec.url, temp_dir / lib.download_member_name(spec.url), spec.max_archive_size)
    if not archive_path.is_file():
        raise ValueError("fetcher did not produce an archive file")
    if archive_path.stat().st_size > spec.max_archive_size:
        raise ValueError("archive exceeds max_archive_size")
    with zipfile.ZipFile(archive_path) as archive:
        return {dest: lib.read_zip_member(archive, member) for member, dest in spec.members.items()}


def _install_impl(
    root: Path, spec: SysinternalsSpec, source: lib.Fetcher, *, force: bool, upgrade: bool
) -> bool:
    exe_path = lib.resolved_tool_path(root, spec.stable_relative_path)
    accepted = _accepted_hashes(root, spec)
    current = lib.sha256_file(exe_path) if exe_path.is_file() else None
    if current is not None and not upgrade and not force:
        if current in accepted:
            print(f"{spec.tool_id}: OK (already installed)")
            return True
        print(f"{spec.tool_id}: MISMATCH (refusing to overwrite without --force)")
        return False
    temp_dir = Path(tempfile.mkdtemp(prefix="myirteam-bootstrap-"))
    try:
        payloads = _fetch_payloads(spec, source, temp_dir)
        exe_name = exe_path.name
        staged = temp_dir / "staged" / exe_name
        staged.parent.mkdir()
        staged.write_bytes(payloads[exe_name])
        verification = verify_exe(staged, spec)
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
    already = current == verification.sha256
    if not already and current is not None and current not in accepted and not force:
        print(f"{spec.tool_id}: MISMATCH (refusing to overwrite without --force)")
        return False
    if not already:
        lib.write_payloads(exe_path.parent, payloads, exe_name)
        if lib.sha256_file(exe_path) != verification.sha256:
            exe_path.unlink(missing_ok=True)
            raise ValueError("installed executable SHA-256 verification failed")
    # Also when the file was already there: an interrupted install or a lost
    # local_pins.json must not leave a verified newer build without its pin.
    sig.write_local_pin(
        root,
        spec.tool_id,
        sha256=verification.sha256,
        tree_sha256="",
        version=verification.version,
        tested=verification.tested,
        signer_thumbprint=verification.signer_thumbprint,
        source_url=spec.url,
        trusted_thumbprint_additions=[],
    )
    label = "tested build" if verification.tested else f"signed, not yet tested by MyIRTeam; tested build is {spec.version}"
    action = "OK (already installed, pin recorded)" if already else "installed"
    print(f"{spec.tool_id}: {action} {verification.version} ({label})")
    return True


def install_sysinternals_tool(
    root: Path, spec: SysinternalsSpec, source: lib.Fetcher, *, force: bool = False, upgrade: bool = False
) -> bool:
    try:
        return _install_impl(root, spec, source, force=force, upgrade=upgrade)
    except (
        OSError,
        ValueError,
        RuntimeError,
        NotImplementedError,
        zlib.error,
        zipfile.BadZipFile,
        http.client.HTTPException,
        subprocess.SubprocessError,
    ) as exc:
        print(f"{spec.tool_id}: {exc}")
        return False


def folder_problems(folder: Path) -> list[str]:
    """Names in the shared folder that local-forensic's folder rule refuses."""
    from myirteam_common.pinned_files import HeldFiles
    from myirteam_common.tool_pins import SYSINTERNALS_FOLDER_RULE, folder_rule_violations

    with HeldFiles() as held:
        return folder_rule_violations(folder, SYSINTERNALS_FOLDER_RULE, held)


def installed_state(root: Path, entry: dict[str, Any], *, check_sigs: bool = False) -> str:
    try:
        spec = parse_sysinternals_spec(entry)
        exe_path = lib.resolved_tool_path(root, spec.stable_relative_path)
    except ValueError as exc:
        return f"ERROR ({exc})"
    if not exe_path.is_file():
        return "MISSING"
    digest = lib.sha256_file(exe_path)
    pin = sig.local_pin_entry(root, spec.tool_id)
    if digest == spec.sha256:
        state = "OK (tested build)"
    elif pin and str(pin.get("sha256", "")).lower() == digest:
        state = f"OK (signed build {pin.get('version', '?')}, not yet tested)"
    else:
        return "MISMATCH"
    try:
        refused = folder_problems(exe_path.parent)
    except OSError as exc:
        return f"ERROR (cannot check its folder: {exc})"
    if refused:
        return f"UNSAFE FOLDER (local-forensic refuses to run it next to: {', '.join(refused[:10])})"
    if check_sigs:
        try:
            verify_exe(exe_path, spec)
        except ValueError as exc:
            return f"MISMATCH ({exc})"
        except (OSError, RuntimeError, NotImplementedError, subprocess.SubprocessError) as exc:
            return f"ERROR (signature check could not run: {exc})"
    return state

"""Authenticode-trusted EZ Tools install path for bootstrap_tools.py."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlparse

_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import bootstrap_lib as lib
import http.client

SIGNATURE_PATHS_ENV = "MYIRTEAM_SIGNATURE_PATHS"

# Get-AuthenticodeSignature may contact certificate revocation services online.
_SIGNATURE_PS = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
$raw = [Environment]::GetEnvironmentVariable('MYIRTEAM_SIGNATURE_PATHS', 'Process')
if (-not $raw) { throw 'no signature paths in environment' }
# Windows PowerShell 5.1 passes a JSON array down the pipeline as one object, so
# bind it with -InputObject and enumerate it explicitly.
$paths = ConvertFrom-Json -InputObject $raw
$out = New-Object System.Collections.Generic.List[object]
foreach ($entry in $paths) {
  $p = [string]$entry
  $sig = Get-AuthenticodeSignature -LiteralPath $p
  $item = Get-Item -LiteralPath $p
  $version = $item.VersionInfo
  # The chain is built only to read which CAs issued the signer. Its result is
  # ignored: an older signer certificate has expired by now and is valid through
  # the signature's timestamp, which the status above already checked.
  $chain = @()
  if ($sig.SignerCertificate) {
    $builder = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $builder.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    [void]$builder.Build($sig.SignerCertificate)
    $chain = @($builder.ChainElements | ForEach-Object { [string]$_.Certificate.Thumbprint })
  }
  $out.Add([PSCustomObject]@{
    Path = $p
    Status = [string]$sig.Status
    StatusMessage = [string]$sig.StatusMessage
    Subject = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { $null }
    Issuer = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Issuer } else { $null }
    Thumbprint = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Thumbprint } else { $null }
    HasTimestamp = [bool]$sig.TimeStamperCertificate
    FileVersion = [string]$item.VersionInfo.FileVersion
    FileVersionNumeric = ('{0}.{1}.{2}.{3}' -f $version.FileMajorPart, $version.FileMinorPart, $version.FileBuildPart, $version.FilePrivatePart)
    ChainThumbprints = @($chain)
    OriginalFilename = [string]$item.VersionInfo.OriginalFilename
    ProductName = [string]$item.VersionInfo.ProductName
  })
}
ConvertTo-Json -InputObject @($out.ToArray()) -Depth 3 -Compress
""".strip()

SignatureChecker = Callable[[list[Path]], dict[Path, "SignatureInfo"]]


@dataclass(frozen=True)
class SignatureInfo:
    status: str
    status_message: str
    subject: str | None
    issuer: str | None
    thumbprint: str | None
    has_timestamp: bool
    file_version: str | None
    original_filename: str | None
    product_name: str | None
    # Signer first, root last; used by the Sysinternals CA-chain pins.
    chain_thumbprints: tuple[str, ...] = ()
    # From the version resource's numeric fields, not its display string
    # (Autoruns 14.30 displays "14.3").
    file_version_numeric: str | None = None


@dataclass(frozen=True)
class StagingVerification:
    exe_thumbprint: str
    exe_file_version: str | None
    tree_sha256: str
    tested: bool


@dataclass(frozen=True)
class SignatureSpec:
    tool_id: str
    version: str
    sha256: str
    stable_relative_path: str
    url: str
    license: str
    max_archive_size: int
    archive_root: str
    signer_subject: str
    signer_issuer: str
    signer_thumbprints: tuple[str, ...]
    revoked_thumbprints: tuple[str, ...]
    require_timestamp: bool
    unsigned_allowlist: dict[str, str]
    tested_tree_sha256: str


_signature_checker: SignatureChecker | None = None


def set_signature_checker(checker: SignatureChecker | None) -> None:
    global _signature_checker
    _signature_checker = checker


def windows_powershell_home() -> Path:
    return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0"


def powershell_executable() -> Path:
    path = windows_powershell_home() / "powershell.exe"
    if not path.is_file():
        raise RuntimeError(f"PowerShell not found: {path}")
    return path


def _parse_signature_rows(stdout: bytes, paths: list[Path]) -> dict[Path, SignatureInfo]:
    try:
        raw = json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("signature check returned invalid JSON") from exc
    rows = raw if isinstance(raw, list) else [raw]
    by_path: dict[str, SignatureInfo] = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("Path"), str):
            raise RuntimeError("signature check returned invalid entry")
        path_key = os.path.normcase(str(Path(row["Path"]).resolve()))
        by_path[path_key] = SignatureInfo(
            status=str(row.get("Status", "")),
            status_message=str(row.get("StatusMessage", "")),
            subject=row.get("Subject") if row.get("Subject") else None,
            issuer=row.get("Issuer") if row.get("Issuer") else None,
            thumbprint=(
                lib.normalize_thumbprint(str(row["Thumbprint"])) if row.get("Thumbprint") else None
            ),
            has_timestamp=bool(row.get("HasTimestamp")),
            file_version=str(row["FileVersion"]) if row.get("FileVersion") else None,
            original_filename=str(row["OriginalFilename"]) if row.get("OriginalFilename") else None,
            product_name=str(row["ProductName"]) if row.get("ProductName") else None,
            chain_thumbprints=_parse_chain(row.get("ChainThumbprints")),
            file_version_numeric=(
                str(row["FileVersionNumeric"]) if row.get("FileVersionNumeric") else None
            ),
        )
    out: dict[Path, SignatureInfo] = {}
    for path in paths:
        key = os.path.normcase(str(path.resolve()))
        if key not in by_path:
            raise RuntimeError(f"signature check missing results for: {path}")
        out[path.resolve()] = by_path[key]
    return out


def _parse_chain(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    items = raw if isinstance(raw, list) else [raw]
    if not all(isinstance(item, str) and item.strip() for item in items):
        raise RuntimeError("signature check returned an invalid certificate chain")
    return tuple(lib.normalize_thumbprint(item) for item in items)


def run_powershell_signature_check(paths: list[Path]) -> dict[Path, SignatureInfo]:
    if sys.platform != "win32":
        raise NotImplementedError("Authenticode signature verification requires Windows")
    if not paths:
        return {}
    env = os.environ.copy()
    # Load modules only from Windows PowerShell's own module folder: an inherited
    # PowerShell 7 path breaks module autoloading, and user module folders could
    # shadow Microsoft.PowerShell.Security.
    env["PSModulePath"] = str(windows_powershell_home() / "Modules")
    env[SIGNATURE_PATHS_ENV] = json.dumps(
        [str(path.resolve()) for path in paths],
        ensure_ascii=False,
    )
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    completed = subprocess.run(
        [str(powershell_executable()), "-NoProfile", "-NonInteractive", "-Command", _SIGNATURE_PS],
        env=env,
        capture_output=True,
        text=False,
        timeout=120,
        creationflags=creationflags,
        check=False,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or b"").decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"signature check failed: {detail or completed.returncode}")
    return _parse_signature_rows(completed.stdout, paths)


def check_signatures(paths: list[Path]) -> dict[Path, SignatureInfo]:
    checker = _signature_checker or run_powershell_signature_check
    return checker(paths)


def validate_ez_download_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"download URL must use https: {url}")
    lib.reject_url_endpoint(parsed, label="download URL")
    if parsed.hostname != lib.EZ_HOST:
        raise ValueError(f"download URL host must be {lib.EZ_HOST}: {url}")
    if not lib.EZ_NET_ZIP.fullmatch(parsed.path or ""):
        raise ValueError(f"download URL path must be /net/<Tool>.zip: {url}")


def validate_ez_redirect_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"redirect must use https: {url}")
    lib.reject_url_endpoint(parsed, label="redirect URL")
    if parsed.hostname != lib.EZ_HOST:
        raise ValueError(f"redirect to unexpected host: {parsed.hostname}")


class _HttpsEzRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        validate_ez_redirect_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def ez_network_fetcher(url: str, dest_path: Path, max_archive_size: int) -> Path:
    validate_ez_download_url(url)
    opener = urllib.request.build_opener(_HttpsEzRedirectHandler())
    request = urllib.request.Request(url, headers={"User-Agent": lib.USER_AGENT})
    total = 0
    with opener.open(request, timeout=60) as response:
        validate_ez_redirect_url(response.geturl())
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


def parse_unsigned_allowlist(raw: Any, tool_id: str) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise ValueError(f"{tool_id}: unsigned_allowlist must be an object")
    out: dict[str, str] = {}
    for name, digest in raw.items():
        if not isinstance(name, str) or not isinstance(digest, str):
            raise ValueError(f"{tool_id}: invalid unsigned_allowlist entry")
        lib.plain_dest_name(name)
        lowered = digest.lower()
        if not lib.HEX64.fullmatch(lowered):
            raise ValueError(f"{tool_id}: unsigned_allowlist hash must be 64 hex chars")
        out[name] = lowered
    return out


def parse_signature_thumbprints(raw: Any, tool_id: str) -> tuple[str, ...]:
    if not isinstance(raw, list) or not raw:
        raise ValueError(f"{tool_id}: signer_thumbprints must be a non-empty list")
    thumbprints: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ValueError(f"{tool_id}: invalid signer_thumbprints entry")
        thumbprints.append(lib.validate_thumbprint(item, label=f"{tool_id} signer_thumbprints"))
    return tuple(thumbprints)


def parse_revoked_thumbprints(raw: Any, tool_id: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValueError(f"{tool_id}: revoked_thumbprints must be a list")
    thumbprints: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ValueError(f"{tool_id}: invalid revoked_thumbprints entry")
        thumbprints.append(lib.validate_thumbprint(item, label=f"{tool_id} revoked_thumbprints"))
    return tuple(thumbprints)


def parse_tested_tree_sha256(raw: Any, tool_id: str) -> str:
    if not isinstance(raw, str):
        raise ValueError(f"{tool_id}: tested_tree_sha256 is required")
    digest = raw.lower()
    if not lib.HEX64.fullmatch(digest):
        raise ValueError(f"{tool_id}: tested_tree_sha256 must be a 64-char hex digest")
    return digest


def parse_signature_spec(entry: dict[str, Any]) -> SignatureSpec:
    tool_id = lib.text_field(entry, "id")
    if not tool_id:
        raise ValueError("tool entry missing id")
    download = entry.get("download")
    trust = entry.get("signature_trust")
    if not isinstance(download, dict) or not download:
        raise ValueError(f"{tool_id}: missing download object")
    if not isinstance(trust, dict) or not trust:
        raise ValueError(f"{tool_id}: missing signature_trust object")
    url = str(download.get("url", ""))
    validate_ez_download_url(url)
    max_archive_size = download.get("max_archive_size")
    if isinstance(max_archive_size, bool) or not isinstance(max_archive_size, int) or max_archive_size <= 0:
        raise ValueError(f"{tool_id}: max_archive_size must be a positive integer")
    archive_root = download.get("archive_root", "")
    if not isinstance(archive_root, str):
        raise ValueError(f"{tool_id}: archive_root must be a string")
    lib.validate_archive_root(archive_root, tool_id)
    license_name = lib.text_field(download, "license")
    if not license_name:
        raise ValueError(f"{tool_id}: download.license is required")
    signer_subject = lib.text_field(trust, "signer_subject")
    signer_issuer = lib.text_field(trust, "signer_issuer")
    if not signer_subject or not signer_issuer:
        raise ValueError(f"{tool_id}: signer_subject and signer_issuer are required")
    require_timestamp = trust.get("require_timestamp")
    if not isinstance(require_timestamp, bool):
        raise ValueError(f"{tool_id}: require_timestamp must be boolean")
    stable = lib.text_field(entry, "stable_relative_path")
    lib.validate_stable_relative_path(stable, tool_id)
    sha256 = lib.text_field(entry, "sha256").lower()
    if not lib.HEX64.fullmatch(sha256):
        raise ValueError(f"{tool_id}: tool sha256 pin is required for signature-trust installs")
    version = lib.text_field(entry, "version")
    if not version:
        raise ValueError(f"{tool_id}: version is required for signature-trust installs")
    return SignatureSpec(
        tool_id=tool_id,
        version=version,
        sha256=sha256,
        stable_relative_path=stable,
        url=url,
        license=license_name,
        max_archive_size=max_archive_size,
        archive_root=archive_root,
        signer_subject=signer_subject,
        signer_issuer=signer_issuer,
        signer_thumbprints=parse_signature_thumbprints(trust.get("signer_thumbprints"), tool_id),
        revoked_thumbprints=parse_revoked_thumbprints(trust.get("revoked_thumbprints", []), tool_id),
        require_timestamp=require_timestamp,
        unsigned_allowlist=parse_unsigned_allowlist(trust.get("unsigned_allowlist", {}), tool_id),
        tested_tree_sha256=parse_tested_tree_sha256(trust.get("tested_tree_sha256"), tool_id),
    )


def load_signature_specs(root: Path) -> dict[str, SignatureSpec]:
    manifest = lib.load_manifest(root)
    specs: dict[str, SignatureSpec] = {}
    for entry in manifest.get("tools", []):
        if not isinstance(entry, dict):
            continue
        has_archive, has_signature = lib.trust_mode_flags(entry)
        if not has_signature:
            continue
        if has_archive:
            raise ValueError(f"{entry.get('id', '?')}: cannot combine archive pins with signature_trust")
        spec = parse_signature_spec(entry)
        if spec.tool_id in specs:
            raise ValueError(f"duplicate tool id: {spec.tool_id}")
        specs[spec.tool_id] = spec
    return specs


def _member_relative_path(name: str, archive_root: str) -> str | None:
    if name.endswith("/"):
        return None
    if archive_root:
        if not name.startswith(archive_root):
            return None
        rel = name[len(archive_root) :]
    else:
        rel = name
    if not rel:
        return None
    return rel.replace("\\", "/")


def extract_signature_archive(
    archive_path: Path,
    spec: SignatureSpec,
    staging_dir: Path,
    *,
    exe_name: str,
) -> None:
    seen_folded: set[str] = set()
    member_count = 0
    total_bytes = 0
    exe_present = False
    staging_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive_path) as zf:
        for info in zf.infolist():
            rel = _member_relative_path(info.filename, spec.archive_root)
            if rel is None:
                continue
            lib.validate_relative_member_path(rel)
            # Compare normalized paths: "a//b.dll" and "./b.dll" name the same file
            # as "a/b.dll" and "b.dll".
            folded = PurePosixPath(rel).as_posix().casefold()
            if folded in seen_folded:
                raise ValueError(f"duplicate archive member path: {rel}")
            seen_folded.add(folded)
            member_count += 1
            if member_count > lib.SIG_MAX_MEMBERS:
                raise ValueError("archive has too many file members")
            payload = lib.read_zip_member(zf, info.filename)
            total_bytes += len(payload)
            if total_bytes > lib.SIG_TOTAL_MAX_BYTES:
                raise ValueError("extracted archive exceeds total size cap")
            dest = staging_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            # "xb": the staging folder is new, so an existing file means two members
            # map to one path (or a device name slipped through); never write over it.
            with open(dest, "xb") as handle:
                handle.write(payload)
            if rel.casefold() == exe_name.casefold():
                exe_present = True
    if not exe_present:
        raise ValueError(f"archive did not contain executable {exe_name!r} under archive_root")


def _signature_targets(staging_dir: Path) -> list[Path]:
    paths: list[Path] = []
    for path in staging_dir.rglob("*"):
        if not path.is_file():
            continue
        if path.suffix.casefold() in {".exe", ".dll"}:
            paths.append(path)
            continue
        if lib.file_starts_with_mz(path):
            paths.append(path)
    return sorted(paths, key=lambda item: str(item).casefold())


def allowed_signer_thumbprints(
    spec: SignatureSpec,
    root: Path,
    extra_thumbprint: str | None,
) -> set[str]:
    allowed = set(spec.signer_thumbprints)
    revoked = set(spec.revoked_thumbprints)
    entry = local_pin_entry(root, spec.tool_id)
    if entry and isinstance(entry.get("user_trusted_thumbprints"), list):
        for item in entry["user_trusted_thumbprints"]:
            if isinstance(item, str) and item.strip():
                allowed.add(lib.normalize_thumbprint(item))
    if extra_thumbprint:
        normalized = lib.normalize_thumbprint(extra_thumbprint)
        if normalized in revoked:
            raise ValueError(f"revoked signer thumbprint: {normalized}")
        allowed.add(normalized)
    allowed.difference_update(revoked)
    return allowed


def _verify_untested_build(
    paths: list[Path],
    infos: dict[Path, SignatureInfo],
    spec: SignatureSpec,
    *,
    exe_name: str,
) -> None:
    for path in paths:
        rel_name = path.name
        if rel_name in spec.unsigned_allowlist:
            continue
        info = infos[path.resolve()]
        original = info.original_filename or ""
        if original and original.casefold() != rel_name.casefold():
            raise ValueError(
                f"{rel_name}: OriginalFilename {original!r} does not match the file name"
            )
        if rel_name.casefold() == exe_name.casefold() and info.file_version:
            if not lib.version_at_least(info.file_version, spec.version):
                raise ValueError(
                    f"{rel_name}: FileVersion {info.file_version!r} is lower than manifest "
                    f"version {spec.version!r}"
                )


def verify_staging_signatures(
    staging_dir: Path,
    spec: SignatureSpec,
    *,
    root: Path,
    extra_thumbprint: str | None,
) -> StagingVerification:
    allowed = allowed_signer_thumbprints(spec, root, extra_thumbprint)
    paths = _signature_targets(staging_dir)
    if not paths:
        raise ValueError("no signed PE files found in staged tool")
    infos = check_signatures(paths)
    exe_name = Path(spec.stable_relative_path).name
    exe_thumbprint: str | None = None
    exe_file_version: str | None = None
    revoked = set(spec.revoked_thumbprints)
    for path in paths:
        rel_name = path.name
        digest = lib.sha256_file(path)
        if rel_name in spec.unsigned_allowlist:
            expected = spec.unsigned_allowlist[rel_name]
            if digest != expected:
                raise ValueError(
                    f"{rel_name}: SHA-256 {digest} does not match unsigned_allowlist pin {expected}"
                )
            continue
        info = infos[path.resolve()]
        thumb = info.thumbprint
        if thumb and thumb in revoked:
            raise ValueError(f"{rel_name}: revoked signer thumbprint {thumb}")
        if info.status != "Valid":
            raise ValueError(f"{rel_name}: Authenticode status {info.status} ({info.status_message})")
        if info.subject != spec.signer_subject:
            raise ValueError(f"{rel_name}: signer subject mismatch")
        if info.issuer != spec.signer_issuer:
            raise ValueError(f"{rel_name}: signer issuer mismatch")
        if spec.require_timestamp and not info.has_timestamp:
            raise ValueError(f"{rel_name}: signature timestamp is required")
        if thumb not in allowed:
            raise ValueError(
                f"{rel_name}: unknown certificate thumbprint {thumb}; "
                f"re-run with --trust-thumbprint {thumb}"
            )
        if rel_name.casefold() == exe_name.casefold():
            exe_thumbprint = thumb
            exe_file_version = info.file_version
    if not exe_thumbprint:
        raise ValueError(f"executable signature not verified: {exe_name}")
    tree_hash = lib.tree_digest(staging_dir)
    tested = tree_hash == spec.tested_tree_sha256
    if not tested:
        _verify_untested_build(paths, infos, spec, exe_name=exe_name)
    return StagingVerification(
        exe_thumbprint=exe_thumbprint,
        exe_file_version=exe_file_version,
        tree_sha256=tree_hash,
        tested=tested,
    )


def read_local_pins(root: Path) -> dict[str, Any] | None:
    path = lib.local_pins_path(root)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read local_pins.json: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != "1.0":
        raise ValueError("invalid local_pins.json schema")
    tools = data.get("tools")
    if not isinstance(tools, dict):
        raise ValueError("invalid local_pins.json tools object")
    return data


def local_pin_entry(root: Path, tool_id: str) -> dict[str, Any] | None:
    try:
        doc = read_local_pins(root)
    except ValueError:
        return None
    if doc is None:
        return None
    entry = doc.get("tools", {}).get(tool_id)
    return entry if isinstance(entry, dict) else None


def _merge_user_trusted(existing: Any, additions: list[str]) -> list[str]:
    merged: list[str] = []
    if isinstance(existing, list):
        for item in existing:
            if isinstance(item, str) and item.strip():
                normalized = lib.normalize_thumbprint(item)
                if normalized not in merged:
                    merged.append(normalized)
    for item in additions:
        normalized = lib.normalize_thumbprint(item)
        if normalized not in merged:
            merged.append(normalized)
    return merged


def write_local_pin(
    root: Path,
    tool_id: str,
    *,
    sha256: str,
    tree_sha256: str,
    version: str,
    tested: bool,
    signer_thumbprint: str,
    source_url: str,
    trusted_thumbprint_additions: list[str],
) -> None:
    path = lib.local_pins_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    doc: dict[str, Any]
    try:
        doc = read_local_pins(root) or {"schema_version": "1.0", "tools": {}}
    except ValueError:
        doc = {"schema_version": "1.0", "tools": {}}
    tools = doc.setdefault("tools", {})
    if not isinstance(tools, dict):
        tools = {}
        doc["tools"] = tools
    raw_previous = tools.get(tool_id)
    previous: dict[str, Any] = raw_previous if isinstance(raw_previous, dict) else {}
    tools[tool_id] = {
        "sha256": sha256.lower(),
        "tree_sha256": tree_sha256.lower(),
        "version": version,
        "tested": tested,
        "signer_thumbprint": lib.normalize_thumbprint(signer_thumbprint),
        "user_trusted_thumbprints": _merge_user_trusted(
            previous.get("user_trusted_thumbprints"),
            trusted_thumbprint_additions,
        ),
        "source_url": source_url,
        "installed_at_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    }
    payload = json.dumps(doc, indent=2) + "\n"
    fd, temp_name = tempfile.mkstemp(dir=path.parent, prefix=".local-pins-", suffix=".tmp")
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.replace(temp_path, path)
    finally:
        with contextlib.suppress(OSError):
            temp_path.unlink(missing_ok=True)


def _accepted_hashes(root: Path, spec: SignatureSpec) -> set[str]:
    accepted = {spec.sha256.lower()}
    entry = local_pin_entry(root, spec.tool_id)
    if entry and isinstance(entry.get("sha256"), str):
        accepted.add(str(entry["sha256"]).lower())
    return accepted


def _require_windows_for_signatures() -> None:
    """Fail before any download when the real (PowerShell) checker cannot run."""
    if _signature_checker is None and sys.platform != "win32":
        raise NotImplementedError(
            "signature-trust installs require Windows (Authenticode verification)"
        )


def _recover_interrupted_install(tool_dir: Path) -> None:
    previous = tool_dir.parent / f"{tool_dir.name}.previous"
    if not tool_dir.exists() and previous.exists():
        os.rename(previous, tool_dir)
        print(f"Note: restored {tool_dir.name} from a previous interrupted install.")


def _existing_install_short_circuit(
    root: Path,
    spec: SignatureSpec,
    exe_path: Path,
    *,
    upgrade: bool,
    force: bool,
) -> bool | None:
    if not exe_path.is_file() or upgrade:
        return None
    tool_dir = exe_path.parent
    tree = lib.tree_digest(tool_dir)
    if tree == spec.tested_tree_sha256:
        print(f"{spec.tool_id}: OK (already installed)")
        return True
    pin = local_pin_entry(root, spec.tool_id)
    if pin and str(pin.get("tree_sha256", "")).lower() == tree:
        print(f"{spec.tool_id}: OK (already installed)")
        return True
    if not force:
        current = lib.sha256_file(exe_path)
        if current not in _accepted_hashes(root, spec):
            print(f"{spec.tool_id}: MISMATCH (refusing to overwrite without --force)")
            return False
    return None


def swap_staging_into_place(
    staging_dir: Path,
    tool_dir: Path,
    exe_path: Path,
    expected_hash: str,
) -> None:
    previous = tool_dir.parent / f"{tool_dir.name}.previous"
    if previous.exists():
        shutil.rmtree(previous)
    had_previous = tool_dir.exists()
    if had_previous:
        os.rename(tool_dir, previous)
    try:
        os.rename(staging_dir, tool_dir)
    except OSError:
        if had_previous and not tool_dir.exists() and previous.exists():
            os.rename(previous, tool_dir)
        raise
    if lib.sha256_file(exe_path) != expected_hash:
        failed = tool_dir.parent / f"{tool_dir.name}.failed"
        if failed.exists():
            shutil.rmtree(failed)
        os.rename(tool_dir, failed)
        if previous.exists():
            os.rename(previous, tool_dir)
        raise ValueError("installed executable SHA-256 verification failed")
    if previous.exists():
        shutil.rmtree(previous)


def _report_installed(spec: SignatureSpec, *, version: str, tested: bool) -> None:
    if tested:
        print(f"{spec.tool_id}: installed {version} (tested build)")
        return
    print(
        f"{spec.tool_id}: installed {version} (signed, not yet tested by "
        f"MyIRTeam; tested build is {spec.version})"
    )


def _finalize_signature_install(
    root: Path,
    spec: SignatureSpec,
    staged_hash: str,
    verification: StagingVerification,
    *,
    extra_thumbprint: str | None,
) -> None:
    tested = verification.tested
    installed_version = verification.exe_file_version or spec.version
    trusted_add: list[str] = []
    if extra_thumbprint:
        trusted_add.append(extra_thumbprint)
    write_local_pin(
        root,
        spec.tool_id,
        sha256=staged_hash,
        tree_sha256=verification.tree_sha256,
        version=installed_version,
        tested=tested,
        signer_thumbprint=verification.exe_thumbprint,
        source_url=spec.url,
        trusted_thumbprint_additions=trusted_add,
    )
    _report_installed(spec, version=installed_version, tested=tested)


def _prepare_staged_tool(
    root: Path,
    spec: SignatureSpec,
    source: lib.Fetcher,
    exe_path: Path,
    tool_dir: Path,
    staging_dir: Path,
    temp_dir: Path,
    *,
    force: bool,
    upgrade: bool,
    extra_thumbprint: str | None,
) -> tuple[str, StagingVerification] | bool:
    """Fetch, extract, and verify into staging_dir; the caller owns staging_dir cleanup."""
    exe_name = exe_path.name
    archive_path = source(
        spec.url,
        temp_dir / lib.download_member_name(spec.url),
        spec.max_archive_size,
    )
    extract_signature_archive(archive_path, spec, staging_dir, exe_name=exe_name)
    lib.validate_staging_contents(staging_dir)
    staged_exe = staging_dir / exe_name
    if not staged_exe.is_file():
        raise ValueError("staged executable is missing at tool root")
    staged_hash = lib.sha256_file(staged_exe)
    if exe_path.is_file() and not force:
        current = lib.sha256_file(exe_path)
        if current not in _accepted_hashes(root, spec) and current != staged_hash:
            print(f"{spec.tool_id}: MISMATCH (refusing to overwrite without --force)")
            return False
    verification = verify_staging_signatures(
        staging_dir,
        spec,
        root=root,
        extra_thumbprint=extra_thumbprint,
    )
    if upgrade and exe_path.is_file() and not force:
        installed_tree = lib.tree_digest(tool_dir)
        if verification.tree_sha256 == installed_tree:
            print(f"{spec.tool_id}: OK (already installed)")
            return True
    return staged_hash, verification


def _install_signature_tool_impl(
    root: Path,
    spec: SignatureSpec,
    source: lib.Fetcher,
    *,
    force: bool,
    upgrade: bool,
    extra_thumbprint: str | None,
) -> bool:
    _require_windows_for_signatures()
    exe_path = lib.resolved_tool_path(root, spec.stable_relative_path)
    tool_dir = exe_path.parent
    _recover_interrupted_install(tool_dir)
    existing = _existing_install_short_circuit(
        root, spec, exe_path, upgrade=upgrade, force=force
    )
    if existing is not None:
        return existing
    temp_dir = Path(tempfile.mkdtemp(prefix="myirteam-bootstrap-"))
    staging_dir: Path | None = None
    try:
        tool_dir.parent.mkdir(parents=True, exist_ok=True)
        staging_dir = Path(
            tempfile.mkdtemp(dir=tool_dir.parent, prefix=f".bootstrap-{spec.tool_id}-")
        )
        prepared = _prepare_staged_tool(
            root,
            spec,
            source,
            exe_path,
            tool_dir,
            staging_dir,
            temp_dir,
            force=force,
            upgrade=upgrade,
            extra_thumbprint=extra_thumbprint,
        )
        if isinstance(prepared, bool):
            return prepared
        staged_hash, verification = prepared
        swap_staging_into_place(staging_dir, tool_dir, exe_path, staged_hash)
        staging_dir = None
        _finalize_signature_install(
            root,
            spec,
            staged_hash,
            verification,
            extra_thumbprint=extra_thumbprint,
        )
        return True
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
        if staging_dir is not None and staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)


def install_signature_tool(
    root: Path,
    spec: SignatureSpec,
    source: lib.Fetcher,
    *,
    force: bool = False,
    upgrade: bool = False,
    extra_thumbprint: str | None = None,
) -> bool:
    try:
        return _install_signature_tool_impl(
            root,
            spec,
            source,
            force=force,
            upgrade=upgrade,
            extra_thumbprint=extra_thumbprint,
        )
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


def signature_installed_state(
    root: Path,
    entry: dict[str, Any],
    *,
    check_sigs: bool = False,
    extra_thumbprint: str | None = None,
) -> str:
    tool_id = lib.text_field(entry, "id")
    reference = lib.text_field(entry, "sha256").lower()
    if not reference:
        return "UNPINNED"
    try:
        spec = parse_signature_spec(entry)
    except ValueError as exc:
        return f"ERROR ({exc})"
    try:
        exe_path = lib.resolved_tool_path(root, spec.stable_relative_path)
    except ValueError as exc:
        return f"ERROR ({exc})"
    if not exe_path.is_file():
        return "MISSING"
    tool_dir = exe_path.parent
    tree = lib.tree_digest(tool_dir)
    digest = lib.sha256_file(exe_path)
    pin = local_pin_entry(root, tool_id)
    pinned_tree = str(pin.get("tree_sha256", "")).lower() if pin else ""
    if pin and pinned_tree and tree != pinned_tree:
        return "MODIFIED"
    if tree == spec.tested_tree_sha256:
        state = "OK (tested build)"
    elif pin and str(pin.get("sha256", "")).lower() == digest:
        version = str(pin.get("version", spec.version))
        state = f"OK (signed build {version}, not yet tested)"
    elif digest == reference:
        state = "OK (exe matches reference pin; tree unverified)"
    else:
        return "MISMATCH"
    if check_sigs:
        try:
            if _signature_checker is None and sys.platform != "win32":
                return f"{state}; signatures require Windows"
            verify_staging_signatures(
                tool_dir,
                spec,
                root=root,
                extra_thumbprint=extra_thumbprint,
            )
        except ValueError as exc:
            return f"MISMATCH ({exc})"
        except (
            OSError,
            RuntimeError,
            NotImplementedError,
            subprocess.SubprocessError,
        ) as exc:
            return f"ERROR (signature check could not run: {exc})"
    return state

"""Shared helpers for bootstrap_tools.py, bootstrap_signature.py and bootstrap_sysinternals.py."""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import json
import os
import re
import tempfile
import time
import urllib.error
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import unquote, urlparse

MANIFEST_REL = Path("External Tools") / "external_tools_manifest.json"
LOCAL_PINS_REL = Path("External Tools") / "local_pins.json"
USER_AGENT = "MyIRTeam-bootstrap"
READ_CHUNK = 256 * 1024
MEMBER_MAX_BYTES = 64 * 1024 * 1024
SIG_MAX_MEMBERS = 5_000
SIG_TOTAL_MAX_BYTES = 512 * 1024 * 1024
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
HEX40 = re.compile(r"^[0-9A-F]{40}$")
GITHUB_RELEASE_PREFIX = re.compile(
    r"^https://github\.com/[^/]+/[^/]+/releases/download/[^/]+/.+\Z"
)
EZ_HOST = "download.ericzimmermanstools.com"
EZ_NET_ZIP = re.compile(r"^/net/[^/]+\.zip\Z")
SYSINTERNALS_HOST = "download.sysinternals.com"
SYSINTERNALS_ZIP = re.compile(r"^/files/[A-Za-z0-9]+\.zip\Z")
# The folder local-forensic runs the Sysinternals tools from (repository root).
SHARED_TOOL_ROOT = "Sysinternals Suite"

REDIRECT_HOSTS = frozenset(
    {"objects.githubusercontent.com", "release-assets.githubusercontent.com"}
)

Fetcher = Callable[[str, Path, int], Path]


def download_archive(
    opener: Any, request: Any, destination: Path, size: int,
    validate_url: Callable[[str], None], *, exact_size: bool = False,
) -> Path:
    """Download with bounded size, visible progress, and one retry for transport errors."""
    for attempt in range(2):
        try:
            _download_attempt(opener, request, destination, size, validate_url, exact_size)
            return destination
        except (OSError, urllib.error.URLError, http.client.HTTPException) as exc:
            if attempt:
                raise OSError(f"Download failed after one retry (socket timeout 60s): {exc}") from exc
            print(f"Download interrupted ({exc}); retrying once (socket timeout 60s).", flush=True)
    raise AssertionError("unreachable")


def _download_attempt(
    opener: Any, request: Any, destination: Path, size: int,
    validate_url: Callable[[str], None], exact_size: bool,
) -> None:
    total = 0
    last_progress = time.monotonic()
    with opener.open(request, timeout=60) as response:
        validate_url(response.geturl())
        with open(destination, "wb") as handle:
            while chunk := response.read(READ_CHUNK):
                total += len(chunk)
                if total > size:
                    raise ValueError("archive download exceeded declared archive_size or max_archive_size")
                handle.write(chunk)
                if time.monotonic() - last_progress >= 2:
                    print(f"  Downloaded {total:,} bytes (limit {size:,} bytes).", flush=True)
                    last_progress = time.monotonic()
    if exact_size and total != size:
        raise ValueError(f"archive size {total} does not match declared archive_size {size}")
    print(f"  Download complete: {total:,} bytes.", flush=True)


def manifest_path(root: Path) -> Path:
    return root / MANIFEST_REL


def local_pins_path(root: Path) -> Path:
    return root / LOCAL_PINS_REL


def load_manifest(root: Path) -> dict[str, Any]:
    path = manifest_path(root)
    with open(path, encoding="utf-8") as handle:
        manifest = json.load(handle)
    if not isinstance(manifest, dict) or not isinstance(manifest.get("tools"), list):
        raise ValueError(f"manifest must be an object with a tools list: {path}")
    return manifest


def text_field(entry: dict[str, Any], key: str) -> str:
    value = entry.get(key)
    return value.strip() if isinstance(value, str) else ""


def reject_url_endpoint(parsed: Any, *, label: str) -> None:
    if parsed.port is not None:
        raise ValueError(f"{label} must not specify an explicit port")
    if "@" in parsed.netloc:
        raise ValueError(f"{label} must not include userinfo")


# Windows matches a device name ignoring the extension and the spaces before it
# ("nul .txt" opens the NUL device), and COM/LPT also take superscript digits.
_WINDOWS_RESERVED_NAMES = frozenset(
    {"con", "prn", "aux", "nul", "conin$", "conout$", "clock$"}
    | {f"{prefix}{suffix}" for prefix in ("com", "lpt") for suffix in (*"0123456789", "\u00b9", "\u00b2", "\u00b3")}
)
_WINDOWS_DEVICE_SUFFIX = re.compile(r"^(com|lpt)[0-9]$", re.IGNORECASE)
_WINDOWS_INVALID_CHARS = frozenset('<>"|?*')
_SHORT_NAME_ALIAS = re.compile(r"~\d")


def plain_dest_name(name: str) -> None:
    if not name or name in {".", ".."} or any(c in name for c in ("/", "\\", ":")):
        raise ValueError(f"invalid member destination name: {name!r}")
    if any(c in _WINDOWS_INVALID_CHARS or ord(c) < 32 for c in name):
        raise ValueError(f"invalid member destination name: {name!r}")
    if name != name.rstrip(". "):
        raise ValueError(f"invalid member destination name: {name!r}")
    if name != os.path.basename(name):
        raise ValueError(f"invalid member destination name: {name!r}")
    if ".." in PureWindowsPath(name).parts:
        raise ValueError(f"invalid member destination name: {name!r}")
    if PureWindowsPath(name).drive:
        raise ValueError(f"invalid member destination name: {name!r}")
    base = name.split(".", 1)[0].rstrip(" ").casefold()
    if base in _WINDOWS_RESERVED_NAMES or _WINDOWS_DEVICE_SUFFIX.fullmatch(base):
        raise ValueError(f"invalid member destination name: {name!r}")
    if _SHORT_NAME_ALIAS.search(name):
        raise ValueError(f"invalid member destination name: {name!r}")


def validate_relative_member_path(rel: str) -> None:
    parts = PurePosixPath(rel).parts
    if not parts or "." in parts or ".." in parts:
        raise ValueError(f"invalid archive member path: {rel!r}")
    for part in parts:
        plain_dest_name(part)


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
    if parts and parts[0] == SHARED_TOOL_ROOT:
        # The Sysinternals tools share one folder at the repository root, the
        # folder local-forensic runs them from; nothing may sit deeper in it.
        if len(parts) != 2:
            raise ValueError(f"{tool_id}: stable_relative_path must name a file directly in {SHARED_TOOL_ROOT}")
        plain_dest_name(parts[1])
        return
    if len(parts) < 3 or parts[0] != "External Tools" or ".." in parts or "." in parts:
        raise ValueError(f"{tool_id}: stable_relative_path must stay under External Tools")


def external_tools_root(root: Path) -> Path:
    return (root / "External Tools").resolve()


def resolved_tool_path(root: Path, stable_relative_path: str) -> Path:
    validate_stable_relative_path(stable_relative_path, "tool")
    target = root / stable_relative_path
    if target.is_symlink():
        raise ValueError(f"refusing a symbolic link at {stable_relative_path}")
    tool_dir = target.parent.resolve()
    if PurePosixPath(stable_relative_path).parts[0] == SHARED_TOOL_ROOT:
        if tool_dir != (root / SHARED_TOOL_ROOT).resolve():
            raise ValueError(f"stable_relative_path resolves outside {SHARED_TOOL_ROOT}")
        return tool_dir / target.name
    if not tool_dir.is_relative_to(external_tools_root(root)) or tool_dir == external_tools_root(root):
        raise ValueError("stable_relative_path resolves outside a tool folder in External Tools")
    return tool_dir / target.name


def validate_archive_root(archive_root: str, tool_id: str) -> None:
    if archive_root == "":
        return
    if not archive_root.endswith("/"):
        raise ValueError(f"{tool_id}: archive_root must be empty or end with /")
    trimmed = archive_root.rstrip("/")
    if not trimmed:
        raise ValueError(f"{tool_id}: invalid archive_root")
    parts = PurePosixPath(trimmed).parts
    if not parts or "." in parts or ".." in parts:
        raise ValueError(f"{tool_id}: invalid archive_root")
    for part in parts:
        plain_dest_name(part)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(READ_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download_member_name(url: str) -> str:
    segment = unquote(urlparse(url).path.rsplit("/", 1)[-1])
    if not segment:
        raise ValueError(f"cannot derive archive name from URL: {url}")
    plain_dest_name(segment)
    return segment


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


def normalize_thumbprint(value: str) -> str:
    return value.strip().upper()


def validate_thumbprint(value: str, *, label: str) -> str:
    normalized = normalize_thumbprint(value)
    if not HEX40.fullmatch(normalized):
        raise ValueError(f"{label} must be a 40-character hex thumbprint")
    return normalized


def trust_mode_flags(entry: dict[str, Any]) -> tuple[bool, bool]:
    has_download = isinstance(entry.get("download"), dict) and bool(entry.get("download"))
    has_archive_pins = has_download and "archive_sha256" in entry.get("download", {})
    has_signature = isinstance(entry.get("signature_trust"), dict) and bool(entry.get("signature_trust"))
    return has_archive_pins, has_signature


FORBIDDEN_STAGING_EXTENSIONS = frozenset(
    {
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".vbs",
        ".js",
        ".jse",
        ".wsf",
        ".hta",
        ".lnk",
        ".msi",
        ".sys",
        ".ocx",
        ".cpl",
        ".scr",
        ".com",
        ".pif",
        ".config",
        ".manifest",
        ".local",
    }
)


def tree_digest(dirpath: Path) -> str:
    entries: list[tuple[str, str]] = []
    for path in dirpath.rglob("*"):
        if not path.is_file():
            continue
        rel = str(path.relative_to(dirpath)).replace("\\", "/")
        file_hash = sha256_file(path)
        entries.append((rel, file_hash))
    entries.sort(key=lambda item: item[0].casefold())
    outer = hashlib.sha256()
    for rel, file_hash in entries:
        outer.update(f"{rel}\0{file_hash}\n".encode("utf-8"))
    return outer.hexdigest()


def version_parts(value: str) -> tuple[int, int, int, int]:
    raw = value.strip()
    if not raw:
        return (0, 0, 0, 0)
    chunks = raw.split(".")
    numbers: list[int] = []
    for chunk in chunks[:4]:
        digits = ""
        for char in chunk:
            if char.isdigit():
                digits += char
            else:
                break
        numbers.append(int(digits) if digits else 0)
    while len(numbers) < 4:
        numbers.append(0)
    return (numbers[0], numbers[1], numbers[2], numbers[3])


def version_at_least(got: str, minimum: str) -> bool:
    return version_parts(got) >= version_parts(minimum)


def file_starts_with_mz(path: Path) -> bool:
    with open(path, "rb") as handle:
        return handle.read(2) == b"MZ"


def _reject_staging_basename(name: str) -> None:
    folded = name.casefold()
    if folded.endswith(".deps.json") or folded.endswith(".runtimeconfig.dev.json"):
        raise ValueError(f"forbidden staging file: {name}")
    if folded.endswith(".exe.config") or folded.endswith(".dll.config"):
        raise ValueError(f"forbidden staging file: {name}")
    suffix = Path(name).suffix.casefold()
    if suffix in FORBIDDEN_STAGING_EXTENSIONS:
        raise ValueError(f"forbidden file type in staging: {name}")


def _validate_framework_entry(raw: Any, *, label: str) -> None:
    if not isinstance(raw, dict):
        raise ValueError(f"{label}: framework entry must be an object")
    if raw.get("name") != "Microsoft.NETCore.App":
        raise ValueError(f"{label}: framework name must be Microsoft.NETCore.App")
    if not isinstance(raw.get("version"), str) or not raw.get("version", "").strip():
        raise ValueError(f"{label}: framework version must be a non-empty string")


def _validate_config_property_value(value: Any, *, label: str) -> None:
    if isinstance(value, bool):
        return
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return
    if isinstance(value, str):
        return
    raise ValueError(f"{label}: configProperties values must be boolean, number, or string")


def validate_runtimeconfig_document(doc: Any, *, label: str) -> None:
    if not isinstance(doc, dict):
        raise ValueError(f"{label}: runtimeconfig must be a JSON object")
    extra_top = set(doc) - {"runtimeOptions"}
    if extra_top:
        raise ValueError(f"{label}: unexpected top-level keys: {sorted(extra_top)}")
    runtime_options = doc.get("runtimeOptions")
    if not isinstance(runtime_options, dict):
        raise ValueError(f"{label}: runtimeOptions must be an object")
    allowed_option_keys = {"tfm", "framework", "frameworks", "rollForward", "configProperties"}
    extra_options = set(runtime_options) - allowed_option_keys
    if extra_options:
        raise ValueError(f"{label}: unexpected runtimeOptions keys: {sorted(extra_options)}")
    if "tfm" in runtime_options and not isinstance(runtime_options["tfm"], str):
        raise ValueError(f"{label}: tfm must be a string")
    if "rollForward" in runtime_options and not isinstance(runtime_options["rollForward"], str):
        raise ValueError(f"{label}: rollForward must be a string")
    if "framework" in runtime_options:
        _validate_framework_entry(runtime_options["framework"], label=f"{label} framework")
    if "frameworks" in runtime_options:
        frameworks = runtime_options["frameworks"]
        if not isinstance(frameworks, list) or not frameworks:
            raise ValueError(f"{label}: frameworks must be a non-empty list")
        for index, entry in enumerate(frameworks):
            _validate_framework_entry(entry, label=f"{label} frameworks[{index}]")
    if "configProperties" in runtime_options:
        props = runtime_options["configProperties"]
        if not isinstance(props, dict):
            raise ValueError(f"{label}: configProperties must be an object")
        for key, value in props.items():
            if not isinstance(key, str) or not key.startswith("System."):
                raise ValueError(f"{label}: configProperties key must start with System.: {key!r}")
            _validate_config_property_value(value, label=f"{label} configProperties.{key}")


def validate_runtimeconfig_json(text: str, *, label: str) -> None:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label}: invalid runtimeconfig JSON") from exc
    validate_runtimeconfig_document(doc, label=label)


def validate_staging_contents(staging_dir: Path) -> None:
    for path in staging_dir.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(staging_dir)
        _reject_staging_basename(path.name)
        if path.name.casefold().endswith(".runtimeconfig.json"):
            validate_runtimeconfig_json(
                path.read_text(encoding="utf-8"),
                label=str(relative).replace("\\", "/"),
            )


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

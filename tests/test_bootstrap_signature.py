"""Offline tests for signature-trust EZ Tools installs."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import zipfile
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parent.parent

ZIM_SUBJECT = "CN=ZimTech LLC, O=ZimTech LLC, S=Indiana, C=US"
ZIM_ISSUER = "CN=Sectigo Public Code Signing CA R36, O=Sectigo Limited, C=GB"
ZIM_THUMB = "6E4DFF698F9636009E8A072D3C147EA21DF60F21"
ALT_THUMB = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

EZ_2026_RUNTIMECONFIG = {
    "runtimeOptions": {
        "tfm": "net10.0",
        "framework": {"name": "Microsoft.NETCore.App", "version": "10.0.0"},
        "configProperties": {
            "System.GC.Server": True,
            "System.Runtime.Serialization.EnableUnsafeBinaryFormatterSerialization": False,
        },
    }
}


def load_modules() -> tuple[object, object, object]:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    loaded: list[object] = []
    for name, filename in (
        ("bootstrap_lib_test", "bootstrap_lib.py"),
        ("bootstrap_signature_test", "bootstrap_signature.py"),
        ("bootstrap_tools_test", "bootstrap_tools.py"),
    ):
        path = ROOT / filename
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        loaded.append(module)
    return loaded[0], loaded[1], loaded[2]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_sig_zip(
    exe_payload: bytes,
    *,
    prefix: str = "",
    extra: dict[str, bytes] | None = None,
) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr(f"{prefix}sample.exe", exe_payload)
        zf.writestr(
            f"{prefix}sample.runtimeconfig.json",
            json.dumps(EZ_2026_RUNTIMECONFIG).encode("utf-8"),
        )
        for name, payload in (extra or {}).items():
            zf.writestr(f"{prefix}{name}", payload)
    return buffer.getvalue()


def fixture_tree_digest(exe_payload: bytes, extra_files: dict[str, bytes] | None = None) -> str:
    lib, _, _ = load_modules()
    with tempfile.TemporaryDirectory() as temp_dir:
        staging = Path(temp_dir)
        (staging / "sample.exe").write_bytes(exe_payload)
        (staging / "sample.runtimeconfig.json").write_text(
            json.dumps(EZ_2026_RUNTIMECONFIG), encoding="utf-8"
        )
        for name, payload in (extra_files or {}).items():
            (staging / name).write_bytes(payload)
        return lib.tree_digest(staging)


def build_manifest(
    *,
    archive_root: str = "",
    unsigned_allowlist: dict[str, str] | None = None,
    bad_url: str | None = None,
    with_archive_pins: bool = False,
    tested_tree_sha256: str | None = None,
    revoked_thumbprints: list[str] | None = None,
    version: str = "9.9.0",
    extra_zip: dict[str, bytes] | None = None,
) -> tuple[dict, bytes, str]:
    exe_payload = b"signed-exe"
    exe_hash = sha256_bytes(exe_payload)
    archive = build_sig_zip(exe_payload, prefix=archive_root, extra=extra_zip)
    tested_tree = tested_tree_sha256 or fixture_tree_digest(exe_payload, extra_zip)
    manifest = {
        "schema_version": "1.0",
        "policy": {"auto_download": False, "bootstrap_script": "bootstrap_tools.py", "instructions": "t"},
        "tools": [
            {
                "id": "ezsample",
                "stable_relative_path": "External Tools/EZSample/sample.exe",
                "sha256": exe_hash,
                "version": version,
                "download": {
                    "url": bad_url or "https://download.ericzimmermanstools.com/net/Sample.zip",
                    "license": "MIT",
                    "max_archive_size": 67108864,
                    "archive_root": archive_root,
                },
                "signature_trust": {
                    "signer_subject": ZIM_SUBJECT,
                    "signer_issuer": ZIM_ISSUER,
                    "signer_thumbprints": [ZIM_THUMB],
                    "revoked_thumbprints": revoked_thumbprints or [],
                    "require_timestamp": True,
                    "unsigned_allowlist": unsigned_allowlist or {},
                    "tested_tree_sha256": tested_tree,
                },
            }
        ],
    }
    if with_archive_pins:
        manifest["tools"][0]["download"]["archive_sha256"] = sha256_bytes(archive)
        manifest["tools"][0]["download"]["archive_size"] = len(archive)
        manifest["tools"][0]["download"]["members"] = {"sample.exe": "sample.exe"}
    return manifest, archive, exe_hash


def install_root(manifest: dict, archive: bytes) -> tuple[Path, Path]:
    temp = tempfile.mkdtemp()
    root = Path(temp)
    (root / "External Tools").mkdir(parents=True)
    (root / "External Tools" / "external_tools_manifest.json").write_text(
        json.dumps(manifest), encoding="utf-8"
    )
    archives = root / "archives"
    archives.mkdir()
    (archives / "Sample.zip").write_bytes(archive)
    return root, archives


def good_checker(
    _lib: object,
    sig: object,
    *,
    thumbprint: str = ZIM_THUMB,
    file_version: str = "9.9.9",
    original_by_name: dict[str, str] | None = None,
):
    def _check(paths: list[Path]) -> dict[Path, object]:
        out = {}
        for path in paths:
            original = (original_by_name or {}).get(path.name, path.name)
            out[path.resolve()] = sig.SignatureInfo(
                status="Valid",
                status_message="",
                subject=ZIM_SUBJECT,
                issuer=ZIM_ISSUER,
                thumbprint=thumbprint,
                has_timestamp=True,
                file_version=file_version,
                original_filename=original,
                product_name="Sample",
            )
        return out

    return _check


def test_staging_content_guards() -> None:
    lib, _sig, _tools = load_modules()
    with tempfile.TemporaryDirectory() as temp_dir:
        staging = Path(temp_dir)
        (staging / "sample.exe").write_bytes(b"x")
        (staging / "sample.runtimeconfig.json").write_text(
            json.dumps(EZ_2026_RUNTIMECONFIG), encoding="utf-8"
        )
        lib.validate_staging_contents(staging)
        lib.validate_runtimeconfig_document(EZ_2026_RUNTIMECONFIG, label="fixture")
        (staging / "tool.deps.json").write_text("{}", encoding="utf-8")
        try:
            lib.validate_staging_contents(staging)
        except ValueError as exc:
            assert "deps.json" in str(exc)
        else:
            raise AssertionError("expected deps.json rejection")
        (staging / "tool.deps.json").unlink()
        (staging / "run.ps1").write_text("Write-Host x", encoding="utf-8")
        try:
            lib.validate_staging_contents(staging)
        except ValueError as exc:
            assert ".ps1" in str(exc)
        else:
            raise AssertionError("expected ps1 rejection")
        staging = Path(tempfile.mkdtemp())
        (staging / "sample.runtimeconfig.json").write_text(
            json.dumps(
                {
                    "runtimeOptions": {
                        "configProperties": {"STARTUP_HOOKS": "evil.dll"},
                    }
                }
            ),
            encoding="utf-8",
        )
        try:
            lib.validate_staging_contents(staging)
        except ValueError as exc:
            assert "System." in str(exc) or "configProperties" in str(exc)
        else:
            raise AssertionError("expected STARTUP_HOOKS rejection")
        shutil.rmtree(staging, ignore_errors=True)


def test_powershell_invocation_uses_env_and_absolute_exe() -> None:
    _lib, sig, _tools = load_modules()
    captured: dict[str, object] = {}

    def fake_run(args, **kwargs):  # type: ignore[no-untyped-def]
        captured["args"] = args
        captured["kwargs"] = kwargs

        class Result:
            returncode = 0
            stdout = b"[]"
            stderr = b""

        return Result()

    paths = [Path("C:/temp/sample.exe")]
    previous = sig.subprocess.run
    previous_platform = sig.sys.platform
    previous_exe = sig.powershell_executable
    sig.subprocess.run = fake_run
    sig.sys.platform = "win32"
    sig.powershell_executable = lambda: Path(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    )
    try:
        try:
            sig.run_powershell_signature_check(paths)
        except RuntimeError:
            pass
        args = captured["args"]
        assert args[0].endswith("powershell.exe")
        assert "WindowsPowerShell" in args[0]
        env = captured["kwargs"]["env"]
        assert sig.SIGNATURE_PATHS_ENV in env
        assert json.loads(env[sig.SIGNATURE_PATHS_ENV]) == [str(paths[0].resolve())]
        assert env["PSModulePath"].endswith("Modules")
        assert "WindowsPowerShell" in env["PSModulePath"]
        assert captured["kwargs"]["text"] is False
    finally:
        sig.subprocess.run = previous
        sig.sys.platform = previous_platform
        sig.powershell_executable = previous_exe


def test_parse_modes_and_rejections() -> None:
    lib, sig, _tools = load_modules()
    manifest, archive, _h = build_manifest()
    root, _a = install_root(manifest, archive)
    try:
        spec = sig.parse_signature_spec(manifest["tools"][0])
        assert spec.tool_id == "ezsample"
        bad = build_manifest(bad_url="https://evil.example/net/Sample.zip")[0]
        (root / "External Tools" / "external_tools_manifest.json").write_text(
            json.dumps(bad), encoding="utf-8"
        )
        try:
            sig.load_signature_specs(root)
        except ValueError as exc:
            assert "host" in str(exc).lower()
        else:
            raise AssertionError("expected bad host rejection")
        dual = build_manifest(with_archive_pins=True)[0]
        (root / "External Tools" / "external_tools_manifest.json").write_text(
            json.dumps(dual), encoding="utf-8"
        )
        try:
            sig.load_signature_specs(root)
        except ValueError as exc:
            assert "archive" in str(exc).lower() or "signature" in str(exc).lower()
        else:
            raise AssertionError("expected dual-mode rejection")
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_install_and_verify_local_pin() -> None:
    _lib, sig, tools = load_modules()
    manifest, archive, exe_hash = build_manifest()
    root, archives = install_root(manifest, archive)
    sig.set_signature_checker(good_checker(_lib, sig))
    try:
        ok = sig.install_signature_tool(
            root,
            sig.parse_signature_spec(manifest["tools"][0]),
            lambda _u, _d, _s: archives / "Sample.zip",
        )
        assert ok
        state = sig.signature_installed_state(root, manifest["tools"][0])
        assert state == "OK (tested build)"
        pins_path = root / "External Tools" / "local_pins.json"
        assert pins_path.is_file()
        pin = json.loads(pins_path.read_text(encoding="utf-8"))["tools"]["ezsample"]
        assert pin["sha256"] == exe_hash
        assert pin["tree_sha256"] == manifest["tools"][0]["signature_trust"]["tested_tree_sha256"]
        assert pin["tested"] is True
        code = tools.verify_installed(root)
        assert code == 0
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_unknown_thumbprint_and_trust_flag() -> None:
    _lib, sig, _tools = load_modules()
    manifest, archive, _h = build_manifest()

    def bad_thumb(paths: list[Path]) -> dict[Path, object]:
        info = good_checker(_lib, sig)(paths)
        for key in info:
            info[key] = sig.SignatureInfo(
                status="Valid",
                status_message="",
                subject=ZIM_SUBJECT,
                issuer=ZIM_ISSUER,
                thumbprint=ALT_THUMB,
                has_timestamp=True,
                file_version="9.9.9",
                original_filename=key.name,
                product_name="Sample",
            )
        return info

    root, archives = install_root(manifest, archive)
    sig.set_signature_checker(bad_thumb)
    try:
        ok = sig.install_signature_tool(
            root,
            sig.parse_signature_spec(manifest["tools"][0]),
            lambda _u, _d, _s: archives / "Sample.zip",
        )
        assert not ok
        ok = sig.install_signature_tool(
            root,
            sig.parse_signature_spec(manifest["tools"][0]),
            lambda _u, _d, _s: archives / "Sample.zip",
            extra_thumbprint=ALT_THUMB,
        )
        assert ok
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_user_trusted_thumbprint_allows_verify_without_flag() -> None:
    _lib, sig, _tools = load_modules()
    manifest, archive, _h = build_manifest()
    root, archives = install_root(manifest, archive)

    def alt_thumb(paths: list[Path]) -> dict[Path, object]:
        out = {}
        for path in paths:
            out[path.resolve()] = sig.SignatureInfo(
                status="Valid",
                status_message="",
                subject=ZIM_SUBJECT,
                issuer=ZIM_ISSUER,
                thumbprint=ALT_THUMB,
                has_timestamp=True,
                file_version="9.9.9",
                original_filename=path.name,
                product_name="Sample",
            )
        return out

    sig.set_signature_checker(alt_thumb)
    spec = sig.parse_signature_spec(manifest["tools"][0])
    try:
        assert sig.install_signature_tool(
            root,
            spec,
            lambda _u, _d, _s: archives / "Sample.zip",
            extra_thumbprint=ALT_THUMB,
        )
        sig.set_signature_checker(alt_thumb)
        state = sig.signature_installed_state(
            root,
            manifest["tools"][0],
            check_sigs=True,
            extra_thumbprint=None,
        )
        assert not state.startswith("MISMATCH")
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_tree_digest_determinism() -> None:
    lib, _sig, _tools = load_modules()
    payload = b"signed-exe"
    first = fixture_tree_digest(payload)
    second = fixture_tree_digest(payload)
    assert first == second
    assert len(first) == 64


def test_untested_build_when_dll_differs_from_tested_tree() -> None:
    _lib, sig, _tools = load_modules()
    extra = {"Sample.dll": b"MZ-extra-dll-bytes"}
    tested_only = fixture_tree_digest(b"signed-exe")
    manifest, archive, _h = build_manifest(
        tested_tree_sha256=tested_only,
        extra_zip=extra,
    )
    root, archives = install_root(manifest, archive)
    sig.set_signature_checker(good_checker(_lib, sig))
    try:
        assert sig.install_signature_tool(
            root,
            sig.parse_signature_spec(manifest["tools"][0]),
            lambda _u, _d, _s: archives / "Sample.zip",
        )
        pin = json.loads(
            (root / "External Tools" / "local_pins.json").read_text(encoding="utf-8")
        )["tools"]["ezsample"]
        assert pin["tested"] is False
        state = sig.signature_installed_state(root, manifest["tools"][0])
        assert "not yet tested" in state
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_original_filename_mismatch_refused() -> None:
    _lib, sig, _tools = load_modules()
    manifest, archive, _h = build_manifest(tested_tree_sha256="f" * 64)
    root, archives = install_root(manifest, archive)
    sig.set_signature_checker(
        good_checker(_lib, sig, original_by_name={"sample.exe": "other.exe"})
    )
    try:
        ok = sig.install_signature_tool(
            root,
            sig.parse_signature_spec(manifest["tools"][0]),
            lambda _u, _d, _s: archives / "Sample.zip",
        )
        assert not ok
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_file_version_lower_than_manifest_refused() -> None:
    _lib, sig, _tools = load_modules()
    manifest, archive, _h = build_manifest(tested_tree_sha256="f" * 64, version="9.9.0")
    root, archives = install_root(manifest, archive)
    sig.set_signature_checker(good_checker(_lib, sig, file_version="1.0.0"))
    try:
        ok = sig.install_signature_tool(
            root,
            sig.parse_signature_spec(manifest["tools"][0]),
            lambda _u, _d, _s: archives / "Sample.zip",
        )
        assert not ok
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_verify_reports_modified_when_tree_changes() -> None:
    _lib, sig, _tools = load_modules()
    manifest, archive, _h = build_manifest()
    root, archives = install_root(manifest, archive)
    sig.set_signature_checker(good_checker(_lib, sig))
    spec = sig.parse_signature_spec(manifest["tools"][0])
    try:
        assert sig.install_signature_tool(
            root, spec, lambda _u, _d, _s: archives / "Sample.zip"
        )
        tool_dir = root / "External Tools" / "EZSample"
        (tool_dir / "tamper.txt").write_text("x", encoding="utf-8")
        state = sig.signature_installed_state(root, manifest["tools"][0])
        assert state == "MODIFIED"
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_revoked_thumbprint_refused_on_install() -> None:
    _lib, sig, _tools = load_modules()
    manifest, archive, _h = build_manifest(revoked_thumbprints=[ZIM_THUMB])
    root, archives = install_root(manifest, archive)
    sig.set_signature_checker(good_checker(_lib, sig))
    try:
        ok = sig.install_signature_tool(
            root,
            sig.parse_signature_spec(manifest["tools"][0]),
            lambda _u, _d, _s: archives / "Sample.zip",
        )
        assert not ok
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_trust_thumbprint_cannot_override_revoked() -> None:
    _lib, sig, _tools = load_modules()
    manifest, archive, _h = build_manifest(revoked_thumbprints=[ALT_THUMB])
    root, archives = install_root(manifest, archive)
    sig.set_signature_checker(good_checker(_lib, sig, thumbprint=ALT_THUMB))
    try:
        ok = sig.install_signature_tool(
            root,
            sig.parse_signature_spec(manifest["tools"][0]),
            lambda _u, _d, _s: archives / "Sample.zip",
            extra_thumbprint=ALT_THUMB,
        )
        assert not ok
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_signer_thumbprint_in_pin_does_not_widen_trust() -> None:
    _lib, sig, _tools = load_modules()
    manifest, archive, _h = build_manifest()
    root, archives = install_root(manifest, archive)
    sig.set_signature_checker(good_checker(_lib, sig, thumbprint=ALT_THUMB))
    spec = sig.parse_signature_spec(manifest["tools"][0])
    try:
        assert sig.install_signature_tool(
            root,
            spec,
            lambda _u, _d, _s: archives / "Sample.zip",
            extra_thumbprint=ALT_THUMB,
        )
        pins_path = root / "External Tools" / "local_pins.json"
        doc = json.loads(pins_path.read_text(encoding="utf-8"))
        doc["tools"]["ezsample"]["user_trusted_thumbprints"] = []
        pins_path.write_text(json.dumps(doc), encoding="utf-8")
        sig.set_signature_checker(good_checker(_lib, sig, thumbprint=ALT_THUMB))
        state = sig.signature_installed_state(
            root, manifest["tools"][0], check_sigs=True
        )
        assert state.startswith("MISMATCH")
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_mz_bin_extension_is_signature_checked() -> None:
    _lib, sig, _tools = load_modules()
    extra = {"plugin.bin": b"MZfake"}
    manifest, archive, _h = build_manifest(extra_zip=extra)
    root, archives = install_root(manifest, archive)
    seen: list[str] = []

    def tracking_checker(paths: list[Path]) -> dict[Path, object]:
        seen.extend(p.name for p in paths)
        return good_checker(_lib, sig)(paths)

    sig.set_signature_checker(tracking_checker)
    try:
        assert sig.install_signature_tool(
            root,
            sig.parse_signature_spec(manifest["tools"][0]),
            lambda _u, _d, _s: archives / "Sample.zip",
        )
        assert "plugin.bin" in seen
        assert "sample.exe" in seen
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_rejects_manifest_and_local_extensions() -> None:
    lib, _sig, _tools = load_modules()
    for bad_name in ("tool.manifest", "auto.local", "sample.exe.config"):
        with tempfile.TemporaryDirectory() as temp_dir:
            staging = Path(temp_dir)
            (staging / "sample.exe").write_bytes(b"x")
            (staging / "sample.runtimeconfig.json").write_text(
                json.dumps(EZ_2026_RUNTIMECONFIG), encoding="utf-8"
            )
            (staging / bad_name).write_bytes(b"x")
            try:
                lib.validate_staging_contents(staging)
            except ValueError as exc:
                assert bad_name.split(".")[-2] in str(exc) or bad_name in str(exc)
            else:
                raise AssertionError(f"expected rejection for {bad_name}")


def test_plain_dest_name_reserved_and_tilde_alias() -> None:
    lib, _sig, _tools = load_modules()
    for bad in (
        "CON",
        "com1",
        "LPT9",
        "file~1.txt",
        "NUL .txt",  # Windows ignores spaces before the extension
        "CON .evtx",
        "AUX  .pf",
        "COM\u00b9.txt",  # superscript digits name devices too
        "lpt\u00b3",
        "CLOCK$",
        "a\x01b.dll",
        "tab\tname.dll",
        "bad|name.dll",
        "what?.dll",
    ):
        try:
            lib.plain_dest_name(bad)
        except ValueError:
            continue
        raise AssertionError(f"expected rejection for {bad!r}")


def test_restore_previous_after_interrupted_swap() -> None:
    _lib, sig, _tools = load_modules()
    manifest, archive, _h = build_manifest()
    root, archives = install_root(manifest, archive)
    previous = root / "External Tools" / "EZSample.previous"
    tool_dir = root / "External Tools" / "EZSample"
    previous.mkdir(parents=True)
    (previous / "sample.exe").write_bytes(b"signed-exe")
    (previous / "sample.runtimeconfig.json").write_text(
        json.dumps(EZ_2026_RUNTIMECONFIG), encoding="utf-8"
    )
    sig.set_signature_checker(good_checker(_lib, sig))
    buffer = io.StringIO()
    previous_stdout = sys.stdout
    sys.stdout = buffer
    try:
        assert sig.install_signature_tool(
            root,
            sig.parse_signature_spec(manifest["tools"][0]),
            lambda _u, _d, _s: (_ for _ in ()).throw(AssertionError("network")),
        )
        assert tool_dir.is_dir()
        assert (tool_dir / "sample.exe").read_bytes() == b"signed-exe"
        assert "restored" in buffer.getvalue().lower()
    finally:
        sys.stdout = previous_stdout
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_upgrade_fetches_before_tree_match_short_circuit() -> None:
    _lib, sig, _tools = load_modules()
    manifest, archive, _h = build_manifest()
    root, archives = install_root(manifest, archive)
    sig.set_signature_checker(good_checker(_lib, sig))
    spec = sig.parse_signature_spec(manifest["tools"][0])
    fetches = 0

    def fetch(_u: str, _d: Path, _s: int) -> Path:
        nonlocal fetches
        fetches += 1
        return archives / "Sample.zip"

    try:
        assert sig.install_signature_tool(root, spec, fetch) is True
        fetches = 0
        assert (
            sig.install_signature_tool(root, spec, fetch, upgrade=True) is True
        )
        assert fetches == 1
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_already_installed_skips_fetch() -> None:
    _lib, sig, _tools = load_modules()
    manifest, archive, _exe_hash = build_manifest()
    root, archives = install_root(manifest, archive)
    sig.set_signature_checker(good_checker(_lib, sig))
    spec = sig.parse_signature_spec(manifest["tools"][0])

    def fetch(_u: str, _d: Path, _s: int) -> Path:
        return archives / "Sample.zip"

    try:
        assert sig.install_signature_tool(root, spec, fetch) is True
        assert (
            sig.install_signature_tool(
                root,
                spec,
                lambda _u, _d, _s: (_ for _ in ()).throw(AssertionError("network")),
            )
            is True
        )
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_swap_rollback_on_post_verify_failure() -> None:
    _lib, sig, _tools = load_modules()
    manifest, archive, exe_hash = build_manifest()
    root, archives = install_root(manifest, archive)
    sig.set_signature_checker(good_checker(_lib, sig))
    spec = sig.parse_signature_spec(manifest["tools"][0])
    tool_dir = root / "External Tools" / "EZSample"
    tool_dir.mkdir(parents=True)
    (tool_dir / "sample.exe").write_bytes(b"previous-build")
    previous_hash = sha256_bytes(b"previous-build")
    original_sha = sig.lib.sha256_file

    def flaky_sha(path: Path) -> str:
        if (
            path.name.casefold() == "sample.exe"
            and path.parent.name == "EZSample"
            and path.is_file()
            and path.read_bytes() == b"signed-exe"
        ):
            return "bad"
        return original_sha(path)

    sig.lib.sha256_file = flaky_sha  # type: ignore[assignment]
    try:
        ok = sig.install_signature_tool(
            root,
            spec,
            lambda _u, _d, _s: archives / "Sample.zip",
            force=True,
        )
        assert not ok
        assert (tool_dir / "sample.exe").read_bytes() == b"previous-build"
        assert sha256_bytes((tool_dir / "sample.exe").read_bytes()) == previous_hash
        assert not (tool_dir.parent / "EZSample.previous").exists()
    finally:
        sig.lib.sha256_file = original_sha
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_windows_real_signature_checker() -> None:
    """Run the real PowerShell checker on several files, including a non-ASCII path."""
    if sys.platform != "win32":
        return
    _lib, sig, _tools = load_modules()
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    notepad = system32 / "notepad.exe"
    cmd = system32 / "cmd.exe"
    with tempfile.TemporaryDirectory() as temp_dir:
        odd_dir = Path(temp_dir) / "簽章 test"
        odd_dir.mkdir()
        odd_copy = odd_dir / "notepad copy.exe"
        shutil.copyfile(notepad, odd_copy)
        unsigned = odd_dir / "plain.dll"
        unsigned.write_bytes(b"MZ not a real image")
        sig.set_signature_checker(None)
        infos = sig.check_signatures([notepad, cmd, odd_copy, unsigned])
        assert set(infos) == {p.resolve() for p in (notepad, cmd, odd_copy, unsigned)}
        assert infos[cmd.resolve()].thumbprint is not None
        assert infos[unsigned.resolve()].status != "Valid"
        for path in (notepad, cmd):
            info = infos[path.resolve()]
            assert info.status == "Valid", (path, info)
            assert info.subject != ZIM_SUBJECT
        cmd_info = infos[cmd.resolve()]
        assert cmd_info.original_filename
        assert "cmd" in cmd_info.original_filename.casefold()
        single = sig.check_signatures([cmd])
        assert set(single) == {cmd.resolve()}


def test_extraction_refuses_members_that_map_to_one_file() -> None:
    _lib, sig, _tools = load_modules()
    manifest, _archive, _h = build_manifest()
    spec = sig.parse_signature_spec(manifest["tools"][0])
    for first, second in (("sample.exe", "./sample.exe"), ("a/b.dll", "a//b.dll")):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            if first != "sample.exe":
                zf.writestr("sample.exe", b"signed-exe")
            zf.writestr(first, b"first")
            zf.writestr(second, b"second")
        with tempfile.TemporaryDirectory() as temp_dir:
            archive = Path(temp_dir) / "x.zip"
            archive.write_bytes(buffer.getvalue())
            staging = Path(temp_dir) / "staging"
            try:
                sig.extract_signature_archive(archive, spec, staging, exe_name="sample.exe")
            except ValueError as exc:
                assert "duplicate" in str(exc), (first, second, exc)
            else:
                raise AssertionError(f"expected rejection for {first!r} + {second!r}")
            written = staging / first
            assert written.read_bytes() == b"first", (first, written.read_bytes())


def test_failed_extraction_leaves_no_staging_dir() -> None:
    _lib, sig, _tools = load_modules()
    manifest, _archive, _h = build_manifest()
    bad_archive = build_sig_zip(b"signed-exe", extra={"evil.ps1": b"x"})
    root, archives = install_root(manifest, bad_archive)
    sig.set_signature_checker(good_checker(_lib, sig))
    try:
        ok = sig.install_signature_tool(
            root,
            sig.parse_signature_spec(manifest["tools"][0]),
            lambda _u, _d, _s: archives / "Sample.zip",
        )
        assert not ok
        leftovers = [p.name for p in (root / "External Tools").iterdir() if p.name.startswith(".bootstrap-")]
        assert leftovers == [], leftovers
        assert not (root / "External Tools" / "EZSample").exists()
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_default_upgrade_skips_archive_pinned_tools() -> None:
    _lib, _sig, tools = load_modules()
    sig = tools.sig  # the module instance bootstrap_tools actually uses
    manifest, archive, _h = build_manifest()
    manifest["tools"].append(
        {
            "id": "ghsample",
            "stable_relative_path": "External Tools/GHSample/gh.exe",
            "sha256": "a" * 64,
            "version": "1.0.0",
            "download": {
                "url": "https://github.com/example/project/releases/download/v1.0.0/gh.zip",
                "archive_sha256": "b" * 64,
                "archive_size": 10,
                "license": "MIT",
                "members": {"gh.exe": "gh.exe"},
            },
        }
    )
    root, archives = install_root(manifest, archive)
    sig.set_signature_checker(good_checker(_lib, sig))
    try:
        code = tools.install_tools(
            root,
            None,
            accept_licenses=True,
            from_dir=archives,
            force=False,
            upgrade=True,
            fetcher=lambda _u, _d, _s: (_ for _ in ()).throw(AssertionError("network")),
            trust_thumbprint=None,
        )
        assert code == 0, code
        assert not (root / "External Tools" / "GHSample").exists()
        explicit = tools.install_tools(
            root,
            ["ghsample"],
            accept_licenses=True,
            from_dir=archives,
            force=False,
            upgrade=True,
            fetcher=lambda _u, _d, _s: (_ for _ in ()).throw(AssertionError("network")),
            trust_thumbprint=None,
        )
        assert explicit != 0
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def test_verify_signatures_reports_checker_failure() -> None:
    import subprocess

    _lib, _sig, tools = load_modules()
    sig = tools.sig  # the module instance bootstrap_tools actually uses
    manifest, archive, _h = build_manifest()
    root, archives = install_root(manifest, archive)
    sig.set_signature_checker(good_checker(_lib, sig))
    try:
        spec = sig.parse_signature_spec(manifest["tools"][0])
        assert sig.install_signature_tool(root, spec, lambda _u, _d, _s: archives / "Sample.zip")
        previous_platform = sig.sys.platform
        sig.sys.platform = "win32"
        for error in (RuntimeError("powershell failed"), subprocess.TimeoutExpired("ps", 120)):
            def broken(_paths: list[Path], _error: Exception = error) -> dict[Path, object]:
                raise _error

            sig.set_signature_checker(broken)
            state = sig.signature_installed_state(root, manifest["tools"][0], check_sigs=True)
            assert state.startswith("ERROR (signature check could not run"), state
            assert tools.verify_installed(root, check_signatures=True) != 0
        sig.sys.platform = previous_platform
    finally:
        sig.set_signature_checker(None)
        shutil.rmtree(root, ignore_errors=True)


def main() -> None:
    test_default_upgrade_skips_archive_pinned_tools()
    test_verify_signatures_reports_checker_failure()
    test_tree_digest_determinism()
    test_plain_dest_name_reserved_and_tilde_alias()
    test_rejects_manifest_and_local_extensions()
    test_failed_extraction_leaves_no_staging_dir()
    test_extraction_refuses_members_that_map_to_one_file()
    test_staging_content_guards()
    test_powershell_invocation_uses_env_and_absolute_exe()
    test_parse_modes_and_rejections()
    test_install_and_verify_local_pin()
    test_unknown_thumbprint_and_trust_flag()
    test_user_trusted_thumbprint_allows_verify_without_flag()
    test_signer_thumbprint_in_pin_does_not_widen_trust()
    test_untested_build_when_dll_differs_from_tested_tree()
    test_original_filename_mismatch_refused()
    test_file_version_lower_than_manifest_refused()
    test_verify_reports_modified_when_tree_changes()
    test_revoked_thumbprint_refused_on_install()
    test_trust_thumbprint_cannot_override_revoked()
    test_mz_bin_extension_is_signature_checked()
    test_restore_previous_after_interrupted_swap()
    test_upgrade_fetches_before_tree_match_short_circuit()
    test_already_installed_skips_fetch()
    test_swap_rollback_on_post_verify_failure()
    test_windows_real_signature_checker()
    print("bootstrap_signature tests passed.")


if __name__ == "__main__":
    main()

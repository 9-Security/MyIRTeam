"""Tests for bootstrap_tools.py without network access."""

from __future__ import annotations

import hashlib
import http.client
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent


def load_bootstrap_module() -> object:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location("bootstrap_tools_test", ROOT / "bootstrap_tools.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_fake_manifest(
    *,
    members: dict[str, str] | None = None,
    bad_dest: str | None = None,
    bad_url: str | None = None,
) -> tuple[dict, bytes, str, bytes, dict[str, str]]:
    exe_payload = b"pinned-exe-contents"
    exe_hash = sha256_bytes(exe_payload)
    member_map = members or {"tool.exe": "sample.exe"}
    if bad_dest is not None:
        member_map = {"tool.exe": bad_dest}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for archive_name, dest_name in member_map.items():
            payload = exe_payload if dest_name.endswith(".exe") else b"sidecar"
            zf.writestr(archive_name, payload)
    archive_bytes = buffer.getvalue()
    url = bad_url or "https://github.com/example/project/releases/download/v1.0.0/archive.zip"
    manifest = {
        "schema_version": "1.0",
        "policy": {
            "auto_download": False,
            "bootstrap_script": "bootstrap_tools.py",
            "instructions": "test",
        },
        "tools": [
            {
                "id": "sample",
                "stable_relative_path": "External Tools/Sample/sample.exe",
                "sha256": exe_hash,
                "version": "1.0.0",
                "download": {
                    "url": url,
                    "archive_sha256": sha256_bytes(archive_bytes),
                    "archive_size": len(archive_bytes),
                    "license": "MIT",
                    "members": member_map,
                },
            },
            {
                "id": "unpinned",
                "stable_relative_path": "External Tools/Sample/other.exe",
                "sha256": "",
                "version": "",
            },
        ],
    }
    return manifest, archive_bytes, exe_hash, exe_payload, member_map


def install_fake_root(manifest: dict, archive_bytes: bytes) -> tuple[Path, Path]:
    temp_dir = tempfile.mkdtemp()
    root = Path(temp_dir)
    manifest_dir = root / "External Tools"
    manifest_dir.mkdir(parents=True)
    (manifest_dir / "external_tools_manifest.json").write_text(
        json.dumps(manifest, indent=2),
        encoding="utf-8",
    )
    archive_dir = root / "archives"
    archive_dir.mkdir()
    (archive_dir / "archive.zip").write_bytes(archive_bytes)
    return root, archive_dir


def capture_main(module: object, argv: list[str], root: Path) -> tuple[int, str]:
    previous = module.__dict__.get("__file__")
    fake_script = root / "bootstrap_tools.py"
    fake_script.write_text("# stub\n", encoding="utf-8")
    module.__file__ = str(fake_script)
    buffer = io.StringIO()
    previous_stdout = sys.stdout
    sys.stdout = buffer
    try:
        code = module.main(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
    finally:
        sys.stdout = previous_stdout
        if previous is not None:
            module.__file__ = previous
    return code, buffer.getvalue()


def archive_fetcher(archive_dir: Path):
    def _fetch(_url: str, dest: Path, _size: int) -> Path:
        return archive_dir / "archive.zip"

    return _fetch


def test_real_manifest_download_specs_load() -> None:
    module = load_bootstrap_module()
    specs = module.load_download_specs(ROOT)
    for tool_id in ("hayabusa", "capa", "yara_x", "ir_collect"):
        assert tool_id in specs, tool_id
        module.validate_download_url(specs[tool_id].url)


def test_verify_states_and_exit_codes() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, exe_hash, exe_payload, member_map = build_fake_manifest()
    root, _archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        code, output = capture_main(module, [], root)
        assert "sample: MISSING" in output
        assert "unpinned: UNPINNED" in output
        assert code == 0

        tool_dir = root / "External Tools" / "Sample"
        tool_dir.mkdir(parents=True)
        (tool_dir / "sample.exe").write_bytes(exe_payload)
        code, output = capture_main(module, ["--verify"], root)
        assert "sample: OK" in output
        assert code == 0

        (tool_dir / "sample.exe").write_bytes(b"wrong")
        code, output = capture_main(module, ["--verify"], root)
        assert "sample: MISMATCH" in output
        assert code == 1
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_install_from_dir_writes_members() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, exe_hash, exe_payload, member_map = build_fake_manifest(
        members={"tool.exe": "sample.exe", "extra.txt": "extra.txt"}
    )
    root, archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        ok = module.install_tool(
            root,
            module.load_download_specs(root)["sample"],
            lambda url, dest, size: archive_dir / "archive.zip",
            force=False,
        )
        assert ok
        tool_dir = root / "External Tools" / "Sample"
        assert (tool_dir / "sample.exe").read_bytes() == exe_payload
        assert (tool_dir / "extra.txt").read_bytes() == b"sidecar"
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_archive_hash_mismatch_writes_nothing() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, _exe_hash, exe_payload, _member_map = build_fake_manifest()
    manifest["tools"][0]["download"]["archive_sha256"] = "0" * 64
    root, archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        ok = module.install_tool(
            root,
            module.parse_download_spec(manifest["tools"][0]),
            lambda url, dest, size: archive_dir / "archive.zip",
            force=False,
        )
        assert not ok
        assert not (root / "External Tools" / "Sample" / "sample.exe").exists()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_executable_hash_mismatch_writes_nothing() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, exe_hash, exe_payload, _member_map = build_fake_manifest()
    manifest["tools"][0]["sha256"] = "f" * 64
    root, archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        ok = module.install_tool(
            root,
            module.parse_download_spec(manifest["tools"][0]),
            lambda url, dest, size: archive_dir / "archive.zip",
            force=False,
        )
        assert not ok
        assert not (root / "External Tools" / "Sample" / "sample.exe").exists()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_missing_zip_member_fails() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, _exe_hash, _exe_payload, _member_map = build_fake_manifest()
    manifest["tools"][0]["download"]["members"]["missing.bin"] = "missing.bin"
    root, archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        ok = module.install_tool(
            root,
            module.parse_download_spec(manifest["tools"][0]),
            lambda url, dest, size: archive_dir / "archive.zip",
            force=False,
        )
        assert not ok
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_bad_manifest_destination_rejected() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, _exe_hash, _exe_payload, _member_map = build_fake_manifest(
        bad_dest="../evil.exe"
    )
    root, _archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        try:
            module.load_download_specs(root)
        except ValueError as exc:
            assert "invalid member destination" in str(exc)
        else:
            raise AssertionError("expected invalid destination rejection")
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_existing_mismatch_refused_without_force() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, exe_hash, exe_payload, _member_map = build_fake_manifest()
    root, archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        tool_dir = root / "External Tools" / "Sample"
        tool_dir.mkdir(parents=True)
        (tool_dir / "sample.exe").write_bytes(b"old-wrong")
        ok = module.install_tool(
            root,
            module.parse_download_spec(manifest["tools"][0]),
            lambda url, dest, size: archive_dir / "archive.zip",
            force=False,
        )
        assert not ok
        assert (tool_dir / "sample.exe").read_bytes() == b"old-wrong"
        ok = module.install_tool(
            root,
            module.parse_download_spec(manifest["tools"][0]),
            lambda url, dest, size: archive_dir / "archive.zip",
            force=True,
        )
        assert ok
        assert (tool_dir / "sample.exe").read_bytes() == exe_payload
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_install_without_accept_licenses_exits_2_no_fetch() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, _exe_hash, _exe_payload, _member_map = build_fake_manifest()
    root, _archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        calls: list[str] = []

        def fail_fetcher(url: str, dest: Path, size: int) -> Path:
            calls.append(url)
            raise AssertionError("fetcher must not run without --accept-licenses")

        original_install = module.install_tools

        def wrapped_install(*args, **kwargs):
            kwargs["fetcher"] = fail_fetcher
            return original_install(*args, **kwargs)

        module.install_tools = wrapped_install
        code, output = capture_main(module, ["--install", "sample"], root)
        module.install_tools = original_install
        assert code == 2
        assert not calls
        assert "accept-licenses" in output.lower()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_non_https_url_rejected() -> None:
    module = load_bootstrap_module()
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir)
        (root / "External Tools").mkdir()
        manifest, archive_bytes, _h, _p, _m = build_fake_manifest(
            bad_url="http://github.com/example/project/releases/download/v1.0.0/archive.zip"
        )
        (root / "External Tools" / "external_tools_manifest.json").write_text(
            json.dumps(manifest),
            encoding="utf-8",
        )
        try:
            module.load_download_specs(root)
        except ValueError as exc:
            assert "https" in str(exc)
        else:
            raise AssertionError("expected non-https rejection")


def test_oversize_stream_aborted() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, _exe_hash, exe_payload, _member_map = build_fake_manifest()
    root, archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        spec = module.parse_download_spec(manifest["tools"][0])

        def huge_fetcher(_url: str, dest: Path, archive_size: int) -> Path:
            dest.write_bytes(archive_bytes + b"overflow")
            return dest

        ok = module.install_tool(root, spec, huge_fetcher, force=False)
        assert not ok
        assert not (root / "External Tools" / "Sample" / "sample.exe").exists()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_redirect_hosts() -> None:
    module = load_bootstrap_module()
    for url in (
        "https://release-assets.githubusercontent.com/github-production-release-asset/1/x",
        "https://objects.githubusercontent.com/github-production-release-asset/1/x",
        "https://github.com/example/project/releases/download/v1.0.0/archive.zip",
    ):
        module.validate_redirect_url(url)
    for url in (
        "http://release-assets.githubusercontent.com/x",
        "https://example.com/archive.zip",
        "https://githubusercontent.com.example.net/x",
    ):
        try:
            module.validate_redirect_url(url)
        except ValueError:
            continue
        raise AssertionError(f"expected redirect rejection: {url}")


def test_plain_destination_names() -> None:
    module = load_bootstrap_module()
    for name in ("a/b.exe", r"a\b.exe", "C:x.exe", "..", ".", ""):
        try:
            module.plain_dest_name(name)
        except ValueError:
            continue
        raise AssertionError(f"expected destination rejection: {name!r}")
    module.plain_dest_name("hayabusa.exe")


class _FakeResponse:
    def __init__(self, chunks: list[bytes], final_url: str) -> None:
        self._chunks = list(chunks)
        self._final_url = final_url

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def geturl(self) -> str:
        return self._final_url

    def read(self, _size: int) -> bytes:
        return self._chunks.pop(0) if self._chunks else b""


class _FakeOpener:
    def __init__(self, response: _FakeResponse) -> None:
        self._response = response

    def open(self, _request: object, timeout: float) -> _FakeResponse:
        assert timeout > 0
        return self._response


def run_network_fetcher(module: object, chunks: list[bytes], final_url: str, size: int) -> str:
    url = "https://github.com/example/project/releases/download/v1.0.0/archive.zip"
    original = module.urllib.request.build_opener  # type: ignore[attr-defined]
    module.urllib.request.build_opener = lambda *_h: _FakeOpener(  # type: ignore[attr-defined]
        _FakeResponse(chunks, final_url)
    )
    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            try:
                module.network_fetcher(url, Path(temp_dir) / "archive.zip", size)  # type: ignore[attr-defined]
            except ValueError as exc:
                return str(exc)
            return "ok"
    finally:
        module.urllib.request.build_opener = original  # type: ignore[attr-defined]


def test_network_fetcher_limits() -> None:
    module = load_bootstrap_module()
    from contextlib import redirect_stdout
    from io import StringIO
    from unittest.mock import patch

    import bootstrap_lib as lib

    class RetryOpener:
        calls = 0

        def open(self, request, timeout):
            assert timeout == 60
            self.calls += 1
            if self.calls == 1:
                raise TimeoutError("synthetic timeout")
            return _FakeResponse([b"abc", b"def"], "https://example.invalid/archive.zip")

    with tempfile.TemporaryDirectory() as temp_dir:
        output = StringIO()
        opener = RetryOpener()
        with redirect_stdout(output), patch.object(lib.time, "monotonic", side_effect=range(0, 100, 3)):
            path = lib.download_archive(opener, object(), Path(temp_dir) / "retry.zip", 6, lambda url: None, exact_size=True)
        assert opener.calls == 2 and path.read_bytes() == b"abcdef"
        assert "retrying once" in output.getvalue() and "Downloaded" in output.getvalue()
        with patch.object(opener, "open", side_effect=TimeoutError("synthetic timeout")) as failing:
            try:
                lib.download_archive(opener, object(), path, 6, lambda url: None)
            except OSError as exc:
                assert "after one retry" in str(exc)
            else:
                raise AssertionError("timeout was ignored")
            assert failing.call_count == 2
    asset = "https://release-assets.githubusercontent.com/github-production-release-asset/1/x"
    assert run_network_fetcher(module, [b"abcd", b"ef"], asset, 6) == "ok"
    assert "exceeded" in run_network_fetcher(module, [b"abcd", b"efgh"], asset, 6)
    assert "does not match" in run_network_fetcher(module, [b"abc"], asset, 6)
    assert "unexpected host" in run_network_fetcher(module, [b"abcdef"], "https://example.com/x", 6)


def test_stable_path_traversal_rejected() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, *_rest = build_fake_manifest()
    manifest["tools"][0]["stable_relative_path"] = "External Tools/../evil/sample.exe"
    root, _archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        try:
            module.load_download_specs(root)
        except ValueError as exc:
            assert "External Tools" in str(exc)
        else:
            raise AssertionError("expected stable path rejection")
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_bad_archive_name_in_url_rejected() -> None:
    module = load_bootstrap_module()
    try:
        module.download_member_name(
            "https://github.com/example/project/releases/download/v1.0.0/%2e%2e%2fevil.zip"
        )
    except ValueError:
        pass
    else:
        raise AssertionError("expected bad archive name rejection")


def test_url_port_and_userinfo_rejected() -> None:
    module = load_bootstrap_module()
    for url in (
        "https://github.com:8443/example/project/releases/download/v1.0.0/archive.zip",
        "https://user:pass@github.com/example/project/releases/download/v1.0.0/archive.zip",
    ):
        try:
            module.validate_download_url(url)
        except ValueError:
            continue
        raise AssertionError(f"expected URL rejection: {url}")


def test_partial_install_repaired_on_rerun() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, _h, exe_payload, _m = build_fake_manifest(
        members={"tool.exe": "sample.exe", "extra.txt": "extra.txt"}
    )
    root, archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        code, output = capture_main(
            module,
            ["--install", "sample", "--accept-licenses", "--from-dir", str(archive_dir)],
            root,
        )
        assert code == 0
        tool_dir = root / "External Tools" / "Sample"
        (tool_dir / "extra.txt").unlink()
        code, output = capture_main(
            module,
            ["--install", "sample", "--accept-licenses", "--from-dir", str(archive_dir)],
            root,
        )
        assert code == 0
        assert (tool_dir / "extra.txt").is_file()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_companion_mismatch_refused_and_forced() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, _h, exe_payload, _m = build_fake_manifest(
        members={"tool.exe": "sample.exe", "extra.txt": "extra.txt"}
    )
    root, archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        tool_dir = root / "External Tools" / "Sample"
        tool_dir.mkdir(parents=True)
        (tool_dir / "extra.txt").write_bytes(b"stale")
        ok = module.install_tool(
            root,
            module.parse_download_spec(manifest["tools"][0]),
            archive_fetcher(archive_dir),
            force=False,
        )
        assert not ok
        assert (tool_dir / "extra.txt").read_bytes() == b"stale"
        ok = module.install_tool(
            root,
            module.parse_download_spec(manifest["tools"][0]),
            archive_fetcher(archive_dir),
            force=True,
        )
        assert ok
        assert (tool_dir / "extra.txt").read_bytes() == b"sidecar"
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_failed_replace_leaves_no_bootstrap_temps() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, _h, _p, _m = build_fake_manifest()
    root, archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        original_replace = os.replace

        def flaky_replace(src: str | Path, dst: str | Path) -> None:
            if str(src).endswith(".tmp"):
                raise OSError("simulated replace failure")
            original_replace(src, dst)

        os.replace = flaky_replace  # type: ignore[assignment]
        try:
            ok = module.install_tool(
                root,
                module.parse_download_spec(manifest["tools"][0]),
                archive_fetcher(archive_dir),
                force=False,
            )
        finally:
            os.replace = original_replace  # type: ignore[assignment]
        assert not ok
        tool_dir = root / "External Tools" / "Sample"
        leftovers = list(tool_dir.glob(".bootstrap-*")) if tool_dir.is_dir() else []
        assert not leftovers
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_duplicate_destinations_casefold_rejected() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, *_rest = build_fake_manifest(
        members={"tool.exe": "sample.exe", "other.exe": "SAMPLE.exe"}
    )
    root, _archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        try:
            module.load_download_specs(root)
        except ValueError as exc:
            assert "duplicate" in str(exc).lower()
        else:
            raise AssertionError("expected duplicate destination rejection")
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_oversize_zip_member_rejected() -> None:
    module = load_bootstrap_module()
    big = b"x" * (module.MEMBER_MAX_BYTES + 1)  # type: ignore[attr-defined]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("tool.exe", big)
    archive_bytes = buffer.getvalue()
    manifest, _, _exe_hash, _, _member_map = build_fake_manifest()
    manifest["tools"][0]["download"]["archive_sha256"] = sha256_bytes(archive_bytes)
    manifest["tools"][0]["download"]["archive_size"] = len(archive_bytes)
    manifest["tools"][0]["sha256"] = sha256_bytes(big)
    root, archive_dir = install_fake_root(manifest, archive_bytes)
    (archive_dir / "archive.zip").write_bytes(archive_bytes)
    try:
        ok = module.install_tool(
            root,
            module.parse_download_spec(manifest["tools"][0]),
            archive_fetcher(archive_dir),
            force=False,
        )
        assert not ok
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_directory_zip_member_rejected() -> None:
    module = load_bootstrap_module()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.mkdir("tool.exe")
    archive_bytes = buffer.getvalue()
    manifest, _, _h, _, _m = build_fake_manifest()
    manifest["tools"][0]["download"]["archive_sha256"] = sha256_bytes(archive_bytes)
    manifest["tools"][0]["download"]["archive_size"] = len(archive_bytes)
    root, archive_dir = install_fake_root(manifest, archive_bytes)
    (archive_dir / "archive.zip").write_bytes(archive_bytes)
    try:
        ok = module.install_tool(
            root,
            module.parse_download_spec(manifest["tools"][0]),
            archive_fetcher(archive_dir),
            force=False,
        )
        assert not ok
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_http_exception_handled() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, *_rest = build_fake_manifest()
    root, _archive_dir = install_fake_root(manifest, archive_bytes)

    def broken_fetcher(_url: str, _dest: Path, _size: int) -> Path:
        raise http.client.HTTPException()

    try:
        ok = module.install_tool(
            root,
            module.parse_download_spec(manifest["tools"][0]),
            broken_fetcher,
            force=False,
        )
        assert not ok
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_cli_install_only_flags_error() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, *_rest = build_fake_manifest()
    root, _archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        for argv in (["--force"], ["--accept-licenses"], ["--from-dir", str(root)]):
            code, _output = capture_main(module, argv, root)
            assert code == 2
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_verify_manifest_read_error_returns_2() -> None:
    module = load_bootstrap_module()
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir)
        (root / "External Tools").mkdir()
        (root / "External Tools" / "external_tools_manifest.json").write_text("{", encoding="utf-8")
        fake_script = root / "bootstrap_tools.py"
        fake_script.write_text("# stub\n", encoding="utf-8")
        previous = module.__file__
        module.__file__ = str(fake_script)
        try:
            code = module.verify_installed(root)  # type: ignore[attr-defined]
        finally:
            module.__file__ = previous
        assert code == 2


def test_redirect_request_handler() -> None:
    module = load_bootstrap_module()
    handler = module._HttpsGithubRedirectHandler()  # type: ignore[attr-defined]
    request = module.urllib.request.Request(  # type: ignore[attr-defined]
        "https://github.com/example/project/releases/download/v1.0.0/archive.zip"
    )
    allowed = handler.redirect_request(
        request,
        None,
        302,
        "Found",
        {},
        "https://release-assets.githubusercontent.com/github-production-release-asset/1/x",
    )
    assert allowed is not None
    try:
        handler.redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "https://evil.example.net/archive.zip",
        )
    except ValueError:
        pass
    else:
        raise AssertionError("expected redirect rejection")


def test_duplicate_tool_id_rejected() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, *_rest = build_fake_manifest()
    manifest["tools"].append(dict(manifest["tools"][0]))
    root, _archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        try:
            module.load_download_specs(root)
        except ValueError as exc:
            assert "duplicate" in str(exc).lower()
        else:
            raise AssertionError("expected duplicate tool id rejection")
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_next_steps_only_after_success() -> None:
    module = load_bootstrap_module()
    manifest, archive_bytes, *_rest = build_fake_manifest()
    root, _archive_dir = install_fake_root(manifest, archive_bytes)
    try:
        code, output = capture_main(module, ["--install", "sample"], root)
        assert code == 2
        assert "Next:" not in output
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_round_two_hardening() -> None:
    module = load_bootstrap_module()
    for stable in ("External Tools", "External Tools/sample.exe", r"External Tools/Sub\..\x.exe",
                   "External Tools/./x.exe"):
        try:
            module.validate_stable_relative_path(stable, "t")
        except ValueError:
            continue
        raise AssertionError(f"expected stable path rejection: {stable!r}")
    module.validate_stable_relative_path("External Tools/Sample/sample.exe", "t")
    for name in ("extra.txt.", "extra.txt "):
        try:
            module.plain_dest_name(name)
        except ValueError:
            continue
        raise AssertionError(f"expected trailing dot/space rejection: {name!r}")
    for url in ("https://@objects.githubusercontent.com/x", "https://:@objects.githubusercontent.com/x"):
        try:
            module.validate_redirect_url(url)
        except ValueError:
            continue
        raise AssertionError(f"expected userinfo rejection: {url}")
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir)
        (root / "External Tools").mkdir()
        manifest_file = root / "External Tools" / "external_tools_manifest.json"
        for bad in ("[]", '{"tools": null}'):
            manifest_file.write_text(bad, encoding="utf-8")
            assert module.verify_installed(root) == 2
            try:
                module.load_download_specs(root)
            except ValueError:
                pass
            else:
                raise AssertionError(f"expected manifest shape rejection: {bad}")
        manifest_file.write_text(
            json.dumps({"tools": [{"id": "n", "sha256": None, "stable_relative_path": "x"}]}),
            encoding="utf-8",
        )
        assert module.verify_installed(root) == 0


def main() -> None:
    test_round_two_hardening()
    test_real_manifest_download_specs_load()
    test_verify_states_and_exit_codes()
    test_install_from_dir_writes_members()
    test_archive_hash_mismatch_writes_nothing()
    test_executable_hash_mismatch_writes_nothing()
    test_missing_zip_member_fails()
    test_bad_manifest_destination_rejected()
    test_existing_mismatch_refused_without_force()
    test_install_without_accept_licenses_exits_2_no_fetch()
    test_non_https_url_rejected()
    test_oversize_stream_aborted()
    test_redirect_hosts()
    test_plain_destination_names()
    test_network_fetcher_limits()
    test_stable_path_traversal_rejected()
    test_bad_archive_name_in_url_rejected()
    test_url_port_and_userinfo_rejected()
    test_partial_install_repaired_on_rerun()
    test_companion_mismatch_refused_and_forced()
    test_failed_replace_leaves_no_bootstrap_temps()
    test_duplicate_destinations_casefold_rejected()
    test_oversize_zip_member_rejected()
    test_directory_zip_member_rejected()
    test_http_exception_handled()
    test_cli_install_only_flags_error()
    test_verify_manifest_read_error_returns_2()
    test_redirect_request_handler()
    test_duplicate_tool_id_rejected()
    test_next_steps_only_after_success()
    print("bootstrap_tools tests passed.")


if __name__ == "__main__":
    main()

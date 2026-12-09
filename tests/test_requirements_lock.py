"""The hash-locked requirement files and packages/requirements_lock.py (offline)."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import zipfile

ROOT = Path(__file__).resolve().parent.parent
HASH = "--hash=sha256:" + "a" * 64


def load() -> object:
    spec = importlib.util.spec_from_file_location("requirements_lock_test", ROOT / "packages" / "requirements_lock.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


LOCK = load()
parse = LOCK.parse_lock  # type: ignore[attr-defined]


def problems_of(text: str) -> list[str]:
    return parse(text)[2]


def test_repository_locks() -> None:
    problems = LOCK.check()  # type: ignore[attr-defined]
    assert not problems, "\n".join(problems)


def test_parser() -> None:
    good = "\n".join(
        [
            "# input-sha256: " + "b" * 64 + " core-mcp/requirements.txt",
            "mcp==2.3.0 \\",
            "    " + HASH + " \\",
            "    " + HASH,
            "    # via -r core-mcp/requirements.txt",
            "pywin32==312 ; sys_platform == 'win32' \\",
            "    " + HASH,
        ]
    )
    digests, versions, format_problems = parse(good)
    assert digests == {"core-mcp/requirements.txt": "b" * 64}
    assert versions == {"mcp": ["2.3.0"], "pywin32": ["312"]} and not format_problems, format_problems

    cases = {
        "mcp==2.3.0\n": "has no --hash",
        # A hash on its own line, not a continuation of the pin, is not part of it.
        "mcp==2.3.0\n    " + HASH + "\n": "not a name==version pin",
        "mcp==2.* \\\n    " + HASH + "\n": "not a concrete version",
        "mcp==2.3.0+local \\\n    " + HASH + "\n": "not a concrete version",
        "httpx>=0.27 \\\n    " + HASH + "\n": "not a name==version pin",
        "mcp==2.3.0 --index-url https://example.invalid \\\n    " + HASH + "\n": "unexpected option",
        "--extra-index-url https://example.invalid\n": "not a name==version pin",
        "mcp==2.3.0 \\\n": "continuation at end of file",
    }
    try:
        import packaging.markers  # noqa: F401
    except ImportError:
        pass
    else:
        cases["mcp==2.3.0 ; sys_platform === \\\n    " + HASH + "\n"] = "invalid marker"
    for text, expected in cases.items():
        found = problems_of(text)
        assert any(expected in item for item in found), (text, found)

    assert LOCK.canonical("Typing_Extensions") == "typing-extensions"  # type: ignore[attr-defined]
    in_range = LOCK.version_in_range  # type: ignore[attr-defined]
    if in_range("2.3.0", ">=2.3,<3") is not None:
        assert in_range("2.3.0", ">=2.3,<3") is True and in_range("3.0.0", ">=2.3,<3") is False


def fake_root(temp: Path) -> Path:
    """A root holding every lock input, with mcp, pytest and setuptools ranges."""
    root = temp / "root"
    for relative in LOCK.RUNTIME_INPUTS:  # type: ignore[attr-defined]
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_text("mcp>=2.3,<3\n", encoding="utf-8")
    (root / "requirements-dev.txt").write_text("mcp>=2.3,<3\npytest>=8\n", encoding="utf-8")
    (root / "requirements-test.txt").write_text("pytest>=8\n", encoding="utf-8")
    return root


def fake_runner(bodies: dict[str, str], fail_on: str | None = None, launch_error: bool = False) -> object:
    def run(command: list[str], **_: object) -> SimpleNamespace:
        if launch_error:
            raise FileNotFoundError("uv.exe")
        inputs = tuple(item for item in command if item.endswith(".txt"))
        key = inputs[0]
        if key == fail_on:
            return SimpleNamespace(returncode=2, stdout="", stderr="resolution failed")
        return SimpleNamespace(returncode=0, stdout=bodies[key], stderr="")

    return run


BODIES = {
    "core-mcp/requirements.txt": f"mcp==2.3.0 \\\n    {HASH}\n",
    "requirements-dev.txt": f"mcp==2.3.0 \\\n    {HASH}\npytest==9.2.0 \\\n    {HASH}\n",
    "requirements-test.txt": f"pytest==9.2.0 \\\n    {HASH}\n",
}


def snapshot(root: Path) -> dict[str, bytes | None]:
    return {
        name: (root / name).read_bytes() if (root / name).exists() else None
        for name in LOCK.LOCKS  # type: ignore[attr-defined]
    }


def test_update_and_check(temp: Path) -> None:
    root = fake_root(temp)
    update = LOCK.update  # type: ignore[attr-defined]
    check = LOCK.check  # type: ignore[attr-defined]
    assert any("is missing" in item for item in check(root))

    assert update(root, runner=fake_runner(BODIES), uv="uv") == 0
    assert check(root) == [], check(root)
    good = snapshot(root)
    assert not list(root.glob("*.new"))

    # A failure in a later compile, a launch error, or a resolution that fails the
    # check leaves every existing lock unchanged.
    assert update(root, runner=fake_runner(BODIES, fail_on="requirements-test.txt"), uv="uv") == 1
    assert snapshot(root) == good
    assert update(root, runner=fake_runner(BODIES, launch_error=True), uv="uv") == 1
    assert snapshot(root) == good
    conflicting = dict(BODIES, **{"requirements-test.txt": f"pytest==8.0.0 \\\n    {HASH}\n"})
    assert update(root, runner=fake_runner(conflicting), uv="uv") == 1
    assert snapshot(root) == good
    # The same out-of-range version in both locks: only the range check can refuse it.
    out_of_range = dict(
        BODIES,
        **{
            "core-mcp/requirements.txt": f"mcp==3.0.0 \\\n    {HASH}\n",
            "requirements-dev.txt": f"mcp==3.0.0 \\\n    {HASH}\npytest==9.2.0 \\\n    {HASH}\n",
        },
    )
    if LOCK.version_in_range("1", ">=1") is not None:  # type: ignore[attr-defined]
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            assert update(root, runner=fake_runner(out_of_range), uv="uv") == 1
        assert "mcp==3.0.0 is outside >=2.3,<3" in errors.getvalue(), errors.getvalue()
        assert snapshot(root) == good
    else:
        print("SKIP-PART: packaging is not installed; the range check was not exercised")
    # Malformed versions are reported, not raised.
    garbage = dict(BODIES, **{"core-mcp/requirements.txt": f"mcp==garbage \\\n    {HASH}\n"})
    assert update(root, runner=fake_runner(garbage), uv="uv") == 1
    assert snapshot(root) == good
    wildcard = {name: f"mcp==2.* \\\n    {HASH}\n" for name in LOCK.LOCKS}  # type: ignore[attr-defined]
    assert any("not a concrete version" in item for item in LOCK.check_texts(root, wildcard))  # type: ignore[attr-defined]

    # A malformed input range is reported, not raised.
    saved = (root / "core-mcp/requirements.txt").read_text(encoding="utf-8")
    (root / "core-mcp/requirements.txt").write_text("mcp>=2.3,<<3\n", encoding="utf-8")
    if LOCK.version_in_range("1", ">=1") is not None:  # type: ignore[attr-defined]
        assert any("invalid version range" in item for item in check(root)), check(root)
    (root / "core-mcp/requirements.txt").write_text(saved, encoding="utf-8")
    assert check(root) == [], check(root)

    test_replacement_failures(root, good)

    # An input changed after locking, or missing, fails check.
    (root / "requirements-test.txt").write_text("pytest>=8\nrequests\n", encoding="utf-8")
    found = check(root)
    assert any("changed since the lock was written" in item for item in found), found
    assert any("requests from requirements-test.txt is not locked" in item for item in found), found
    (root / "requirements-test.txt").unlink()
    assert any("cannot read input requirements-test.txt" in item for item in check(root))
    # Two locks pinning one package to different versions fail check.
    (root / "requirements-test.txt").write_text("pytest>=8\n", encoding="utf-8")
    text = (root / "requirements-test.lock.txt").read_text(encoding="utf-8")
    (root / "requirements-test.lock.txt").write_text(text.replace("pytest==9.2.0", "pytest==9.1.0"), encoding="utf-8")
    assert any("pytest is locked to" in item for item in check(root)), check(root)


NEWER = {
    "core-mcp/requirements.txt": f"mcp==2.3.1 \\\n    {HASH}\n",
    "requirements-dev.txt": f"mcp==2.3.1 \\\n    {HASH}\npytest==9.2.0 \\\n    {HASH}\n",
    "requirements-test.txt": f"pytest==9.2.0 \\\n    {HASH}\n",
}


def failing_after(count: int, real: object) -> object:
    calls = {"n": 0}

    def call(*args: object) -> object:
        calls["n"] += 1
        if calls["n"] == count + 1:  # one failure; later calls (the restore) work
            raise OSError(f"simulated failure on call {calls['n']}")
        return real(*args)  # type: ignore[operator]

    return call


def test_replacement_failures(root: Path, good: dict[str, bytes | None]) -> None:
    """Every lock is replaced, or none: originals survive a failed write or rename."""
    update = LOCK.update  # type: ignore[attr-defined]
    real_write, real_replace = LOCK._write_bytes, LOCK._os_replace  # type: ignore[attr-defined]

    def leftovers() -> list[str]:
        return sorted(path.name for path in root.iterdir() if path.suffix in {".new", ".old"})

    try:
        # Staging fails on the second lock: originals are never touched.
        LOCK._write_bytes = failing_after(1, real_write)  # type: ignore[attr-defined]
        assert update(root, runner=fake_runner(NEWER), uv="uv") == 1
        assert snapshot(root) == good and leftovers() == []
        LOCK._write_bytes = real_write  # type: ignore[attr-defined]

        # Renaming fails after the first lock was replaced: it is put back.
        for allowed in range(6):
            LOCK._os_replace = failing_after(allowed, real_replace)  # type: ignore[attr-defined]
            assert update(root, runner=fake_runner(NEWER), uv="uv") == 1, allowed
            LOCK._os_replace = real_replace  # type: ignore[attr-defined]
            assert snapshot(root) == good, allowed
            assert leftovers() == [], (allowed, leftovers())

        # A lock that did not exist before is removed again on rollback.
        missing = root / "requirements-test.lock.txt"
        kept = missing.read_bytes()
        missing.unlink()
        before = snapshot(root)
        for allowed in range(5):  # two renames per existing lock, one for the new one
            LOCK._os_replace = failing_after(allowed, real_replace)  # type: ignore[attr-defined]
            assert update(root, runner=fake_runner(NEWER), uv="uv") == 1, allowed
            LOCK._os_replace = real_replace  # type: ignore[attr-defined]
            assert snapshot(root) == before and not missing.exists(), allowed
            assert leftovers() == [], (allowed, leftovers())
        missing.write_bytes(kept)
        assert snapshot(root) == good

        # Restoration itself fails: the result says so instead of claiming success.
        calls = {"n": 0}

        def flaky(source: object, target: object) -> None:
            calls["n"] += 1
            if calls["n"] >= 4:
                raise OSError("disk gone")
            real_replace(source, target)  # type: ignore[operator]

        LOCK._os_replace = flaky  # type: ignore[attr-defined]
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            assert update(root, runner=fake_runner(NEWER), uv="uv") == 1
        assert "INCOMPLETE" in errors.getvalue(), errors.getvalue()
    finally:
        LOCK._write_bytes, LOCK._os_replace = real_write, real_replace  # type: ignore[attr-defined]
    # Put the fixture back for the remaining checks.
    for path in root.iterdir():
        if path.suffix in {".new", ".old"}:
            path.unlink()
    assert update(root, runner=fake_runner(BODIES), uv="uv") == 0
    assert snapshot(root) == good


def build_wheel(folder: Path) -> Path:
    """A minimal pure-Python wheel, built offline."""
    name = "lockprobe-1.0"
    files = {
        "lockprobe/__init__.py": b"",
        f"{name}.dist-info/METADATA": b"Metadata-Version: 2.1\nName: lockprobe\nVersion: 1.0\n",
        f"{name}.dist-info/WHEEL": b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    record = io.StringIO()
    for path, data in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        record.write(f"{path},sha256={digest},{len(data)}\n")
    record.write(f"{name}.dist-info/RECORD,,\n")
    wheel = folder / f"{name}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        for path, data in files.items():
            archive.writestr(path, data)
        archive.writestr(f"{name}.dist-info/RECORD", record.getvalue())
    return wheel


def test_pip_refuses_wrong_hash(temp: Path) -> None:
    """pip, as CI runs it, refuses a locked package whose file hash differs."""
    wheels = temp / "wheels"
    wheels.mkdir()
    wheel = build_wheel(wheels)
    right = hashlib.sha256(wheel.read_bytes()).hexdigest()
    target = temp / "target"

    def install(digest: str) -> subprocess.CompletedProcess[str]:
        lock = temp / "probe.lock.txt"
        lock.write_text(f"lockprobe==1.0 \\\n    --hash=sha256:{digest}\n", encoding="utf-8")
        return subprocess.run(
            [
                sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--no-index",
                "--find-links", str(wheels), "--require-hashes", "--only-binary=:all:",
                "--target", str(target), "-r", str(lock),
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    refused = install("0" * 64)
    assert refused.returncode != 0 and "DO NOT MATCH THE HASHES" in refused.stdout + refused.stderr, refused
    accepted = install(right)
    assert accepted.returncode == 0, accepted.stdout + accepted.stderr


def main() -> None:
    test_repository_locks()
    test_parser()
    with tempfile.TemporaryDirectory() as temp_dir:
        test_update_and_check(Path(temp_dir))
    pip_available = subprocess.run(
        [sys.executable, "-m", "pip", "--version"], capture_output=True, check=False
    ).returncode == 0
    if pip_available:
        with tempfile.TemporaryDirectory() as temp_dir:
            test_pip_refuses_wrong_hash(Path(temp_dir))
    print("requirements lock tests passed.")


if __name__ == "__main__":
    main()

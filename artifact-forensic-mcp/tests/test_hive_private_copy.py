"""Synthetic private-hive regression tests; run directly without pytest or EZ Tools."""

from __future__ import annotations

import csv
from dataclasses import replace
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
from types import ModuleType
from typing import Any
from unittest.mock import patch
import zipfile


def load_helpers() -> ModuleType:
    spec = importlib.util.spec_from_file_location("hive_test_tools", Path(__file__).with_name("test_artifact_tools.py"))
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


T = load_helpers()
M = T.load_module()
from artifact_forensic import hive_copy as H
from artifact_forensic import eztools as E
from myirteam_common import pinned_files

BAD = "Data in byte array is not a Registry transaction log (bad signature)"
HIVE = b"regf" + (2).to_bytes(4, "little") + (1).to_bytes(4, "little") + bytes(500)


class Runner:
    def __init__(self, *, mode: str = "applied") -> None:
        self.mode = mode
        self.calls: list[list[str]] = []
        self.dirs: list[Path] = []

    def __call__(self, exe: Path, args: list[str], run_dir: Path, timeout: int, **kwargs: Any) -> dict[str, Any]:
        target = Path(args[args.index("-f") + 1])
        assert target.name in ("hive.dat", "Amcache.hve")
        assert target.parent.name.startswith("hive_copy_") and target.read_bytes()[:4] == b"regf"
        if self.calls:
            assert not self.dirs[-1].exists(), "first CSV directory must be removed before fallback"
        self.calls.append(args)
        self.dirs.append(run_dir)
        run_dir.mkdir(parents=True)
        with_logs = "--nl" not in args
        if with_logs:
            assert target.with_name(target.name + ".LOG1").read_bytes() == b"valid log"
        text = f"{target.name}.LOG1: applied 1 log entries (sequence numbers 1 to 2)"
        text += f"\nTransaction logs applied: {target.name}.LOG1. Sequence numbers have been updated to 0x2. New Checksum: 0xab"
        if self.mode == "spoof":
            text = f"Found key Policy\\Accounts\\injected\n{text}\n{BAD}"
        elif self.mode in ("bad", "timeout", "limit", "missing"):
            text = BAD if self.mode != "missing" else ""
        anchor = f"Processing hive {target}" if target.name == "hive.dat" else "Amcache data found: registry hive (Amcache.hve)\n"
        text = anchor + "\n" + text
        if not (with_logs and self.mode in ("bad", "missing", "timeout", "limit")):
            with (run_dir / "result.csv").open("w", newline="", encoding="utf-8") as handle:
                writer = csv.writer(handle)
                if target.name == "Amcache.hve":
                    writer.writerow(["ApplicationName", "FullPath"])
                    writer.writerow(["Example", "C:\\recorded.exe"])
                else:
                    writer.writerow(["HivePath", "ValueData", "FullPath"])
                    writer.writerow([str(target), "ordinary value", "C:\\recorded.exe"])
        return T.static_result(stdout=text, timed_out=self.mode == "timeout", output_limited=self.mode == "limit")


def make_source(cfg: Any, kind: str) -> Path:
    source = cfg.evidence_roots[0] / ("Amcache.hve" if kind == "amcache" else "NTUSER applied 1 log entries.DAT")
    source.write_bytes(HIVE)
    source.with_name(source.name + ".log1").write_bytes(b"valid log")
    return source


def invoke(cfg: Any, source: Path, kind: str, archived: bool, **kwargs: Any) -> dict[str, Any]:
    if not archived:
        return M.parse_windows_artifact_with_eztools_impl(cfg, str(source), kind, **kwargs)
    archive = source.parent / "hives.zip"
    member = "Windows/" + source.name
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr(member, HIVE)
        handle.writestr(member + ".LOG1", b"valid log")
        handle.writestr(member + ".LOG2", b"")
    return M.parse_archive_member_with_eztools_impl(
        cfg, str(archive), member, kind,
        companion_member_paths=[member + ".LOG1", member + ".LOG2"], **kwargs,
    )


def public_path(source: Path, archived: bool) -> str:
    return f"{source.parent / 'hives.zip'}::Windows/{source.name}" if archived else str(source)


def string_leaves(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [leaf for item in value.values() for leaf in string_leaves(item)]
    if isinstance(value, (list, tuple)):
        return [leaf for item in value for leaf in string_leaves(item)]
    return []


def assert_private_absent(result: dict[str, Any]) -> None:
    for leaf in string_leaves(result):
        assert "hive_copy_" not in leaf and "archive_member_" not in leaf and "eztool_" not in leaf, leaf


def check_success(cfg: Any, kind: str, archived: bool) -> None:
    source = make_source(cfg, kind)
    runner = Runner()
    with patch.object(M, "run_static_tool", runner):
        result = invoke(cfg, source, kind, archived, contains_any=[public_path(source, archived)] if kind == "registry" else ["recorded.exe"])
    assert result.get("status") == "SUCCESS", result
    if kind == "registry":
        assert result["records"][0]["HivePath"] == public_path(source, archived)
    else:
        assert "HivePath" not in result["records"][0]
    assert result["records"][0]["FullPath"] == "C:\\recorded.exe"
    assert result["registry_transaction_logs_applied"] is True
    assert result["provenance"]["analyzed_copy_sha256"] == hashlib.sha256(HIVE).hexdigest()
    logs = result["input"]["transaction_logs"]
    assert len(logs) == 1 and logs == result["provenance"]["transaction_logs"]
    assert logs[0]["sha256"] == hashlib.sha256(b"valid log").hexdigest()
    assert logs[0]["size_bytes"] == len(b"valid log")
    assert logs[0]["path"] == public_path(source, archived) + (".LOG1" if archived else ".log1")
    if archived:
        assert len(result["input"]["companion_members"]) == 2
    assert_private_absent(result)
    T.assert_no_run_dirs(cfg)


def check_fallback(cfg: Any, kind: str, archived: bool) -> None:
    source = make_source(cfg, kind)
    for mode in ("bad", "missing", "spoof", "timeout", "limit"):
        runner = Runner(mode=mode)
        with patch.object(M, "run_static_tool", runner):
            result = invoke(cfg, source, kind, archived)
        assert len(runner.calls) == (2 if mode in ("bad", "missing") else 1), result
        if mode in ("timeout", "limit"):
            assert "error" in result and result["warnings"], result
        else:
            assert result["status"] == "DEGRADED" and result["records"], result
            assert result["registry_transaction_logs_applied"] is False
            assert "dirty" in result["note"]
        assert_private_absent(result)
        T.assert_no_run_dirs(cfg)


def check_console() -> None:
    for name in ("hive.dat", "Amcache.hve"):
        path = Path("C:/fake") / name
        anchor = f"Processing hive {str(path).swapcase().replace(chr(92), '/')}" if name == "hive.dat" else "Amcache data found: registry hive (Amcache.hve)\n"
        names = [name + ".LOG1", name + ".LOG2"]
        entry = f"{names[1]}: applied 1 log entries (sequence numbers 131 to 131)"
        block = entry + f"\n{names[0]}: applied 1 log entries (sequence numbers 132 to 132)"
        block += f"\nTransaction logs applied: {names[1]}, {names[0]}. Sequence numbers have been updated to 0x0084. New Checksum: 0x5AE12109"
        if name == "Amcache.hve":
            block += "\nhbin header incorrect at absolute offset 0x175000!!! Percent done: 97.14%"
            block += "\nExtra, non-zero data found beyond hive length! Check for erroneous data starting at 0x175000!\n" + block
        real = (anchor + "\n" + block + "\n\nFound key Policy\\Accounts\\test!").replace("\n", "\r\n")
        assert H.console_applied_transaction_logs(real, "", names, path)
        assert not H.console_applied_transaction_logs("", real, names, path)
        assert not H.console_reports_bad_transaction_log("", anchor + "\n" + BAD, path)
        bad = anchor + "\n" + BAD + f"\nThere was an error processing {path}: {BAD}\nSystem.ArgumentException: {BAD}"
        assert H.console_reports_bad_transaction_log(bad, "", path)
        assert not H.console_applied_transaction_logs(bad, "", names, path)
        for prefix in ("", anchor + "\n\n", anchor + "\nFound key Policy\\Accounts\\embedded\n"):
            spoof = prefix + block + "\n" + BAD
            assert not H.console_applied_transaction_logs(spoof, "", names, path)
            assert not H.console_reports_bad_transaction_log(spoof, "", path)
        for incomplete in (entry, block.replace("applied 1 log", "applied 0 log"), block.replace(names[0], "attacker.LOG1")):
            assert not H.console_applied_transaction_logs(anchor + "\n" + incomplete, "", names, path)
        assert not H.console_applied_transaction_logs(real, "", [], path)
        if name == "hive.dat":
            assert not H.console_applied_transaction_logs("Processing hive C:/wrong\n" + real, "", names, path)
    execution = T.static_result(stderr=bad)
    assert not E.should_retry_hive_without_logs(execution, {"output_files": ["result.csv"], "output_blocked": []}, path)
    execution = T.static_result(stdout=bad)
    assert not E.should_retry_hive_without_logs(execution, {"output_files": [], "output_blocked": ["blocked"]}, path)


def check_path_errors(cfg: Any, kind: str, archived: bool) -> None:
    source = make_source(cfg, kind)
    original_mkdir = H.mkdir_private

    def failed_mkdir(path: Path) -> None:
        original_mkdir(path)
        raise OSError(13, "denied", str(path / "private.dat"))

    def failed_unlink(copy: H.HiveCopy) -> None:
        raise OSError(13, "denied", str(copy.logs[0].copy_path))

    with patch.object(H, "mkdir_private", failed_mkdir):
        result = invoke(cfg, source, kind, archived)
    assert "could not prepare" in result["error"], result
    assert_private_absent(result)
    with patch.object(M, "run_static_tool", Runner(mode="bad")), patch.object(H.HiveCopy, "remove_copied_logs", failed_unlink):
        result = invoke(cfg, source, kind, archived)
    assert "execution failed" in result["error"], result
    assert_private_absent(result)
    T.assert_no_run_dirs(cfg)


def check_preparation_io_errors(cfg: Any, kind: str, archived: bool) -> None:
    source = make_source(cfg, kind)

    def denied(path: Path) -> Any:
        raise OSError(13, "private write/hash failed", str(path))

    for operation in ("open_private_create", "sha256_file"):
        with patch.object(H, operation, denied):
            result = invoke(cfg, source, kind, archived)
        assert "could not prepare" in result["error"], result
        assert_private_absent(result)
        T.assert_no_run_dirs(cfg)
    if archived:
        from artifact_forensic import archive as A

        with patch.object(A, "open_private_create", denied):
            result = invoke(cfg, source, kind, True)
        assert "could not safely analyze" in result["error"], result
        assert_private_absent(result)
        T.assert_no_run_dirs(cfg)


def check_sanitization() -> None:
    directory = Path(tempfile.gettempdir()) / "hive_copy_secret"
    replacements = H.build_path_replacements([(directory, H.PRIVATE_COPY_MARKER)])
    result = {
        "error": str(OSError(13, "denied", str(directory / "hive.dat"))),
        "details": {"nested": [str(directory), str(directory).replace("\\", "\\\\")]},
        "warnings": [str(directory) + "x" * 10000],
        "note": str(directory),
    }
    E.sanitize_response_fields(result, replacements)
    large = {"details": str(directory) + "x" * (16 * 1024 * 1024)}
    E.sanitize_response_fields(large, replacements)
    assert len(large["details"]) <= 4000
    assert_private_absent(large)
    from artifact_forensic.limits import MAX_TEXT_FIELD
    prefix = "x" * (MAX_TEXT_FIELD - 3)
    bounded = H.sanitize_private_text(prefix + str(directory) + "suffix", replacements)
    assert str(directory) not in bounded and bounded.startswith(prefix)
    # Short POSIX-style path, as on Linux CI: replacement shrinks nothing before it.
    short = "/tmp/hive_copy_secret"
    short_map = {short: H.PRIVATE_COPY_MARKER}
    kept = H.sanitize_private_text(prefix + short + "suffix" * 10, short_map)
    assert kept.startswith(prefix + H.PRIVATE_COPY_MARKER[:3]) and short not in kept, kept[-80:]
    for offset in range(1, len(short)):
        split = "y" * (MAX_TEXT_FIELD + len(short) - offset) + short + "z" * 50
        cut = H.sanitize_private_text(split, short_map)
        assert cut.endswith("...[TRUNCATED]") and "/tmp" not in cut and "hive_copy" not in cut, (offset, cut[-60:])
        assert cut.startswith("y" * (MAX_TEXT_FIELD - len(short))), offset
    # Complete paths are replaced anywhere; raw text that may hold a split path is dropped.
    cases = [
        ("/tmp/secretABCDEFGHIJKLMN/tmp/secrettail", {"/tmp/secret": "X"}, 20),
        ("/abc/ab------/abc/abc/abtail", {"/abc/ab": "X"}, 14),
        ("/tmp/abc-------/tmp/a!tail", {"/tmp/a": "A", "/tmp/abc": "B"}, 13),
        ("/tmp/abc-------/tmp/abctail", {"/tmp/a": "A", "/tmp/abc": "B"}, 13),
    ]
    for text, mapping, limit in cases:
        out = H.sanitize_private_text(text, mapping, limit=limit)
        assert out.endswith("...[TRUNCATED]"), out
        body = out[:-len("...[TRUNCATED]")]
        assert len(body) <= limit and "/" not in body and "ab" not in body.replace("ABCDEFGHIJ", ""), out
    assert H.sanitize_private_text("/tmp/abc-------/tmp/a!tail", {"/tmp/a": "A", "/tmp/abc": "B"}, limit=13) == "B------A...[TRUNCATED]"
    started = time.monotonic()
    H.sanitize_private_text("z" * 8101, {"/" + "a" * 7999: "X"}, limit=100)
    assert time.monotonic() - started < 2, "sanitizing must stay linear"
    error = E.eztool_missing_output_error(
        type("Cfg", (), {"work_dir": directory, "static_timeout": 10})(), "RECmd",
        T.static_result(stdout="x" * (16 * 1024 * 1024)),
        {"output_files": [], "output_blocked": [], "record_count": 0}, {},
    )
    assert error is not None
    E.sanitize_response_fields(error, replacements)
    assert len(error["details"]) <= 4000
    assert_private_absent(result)
    assert all(len(text) <= M.MAX_TEXT_FIELD + len("...[TRUNCATED]") for text in string_leaves(result))


def check_cleanup_retry(cfg: Any) -> None:
    directory = cfg.work_dir / "retry"
    directory.mkdir(parents=True)
    real_remove = H.shutil.rmtree
    attempts = 0

    def transient(path: Path) -> None:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise FileNotFoundError(2, "child disappeared", str(path / "gone.csv"))
        real_remove(path)

    with patch.object(H.shutil, "rmtree", transient), patch.object(H.time, "sleep") as sleep:
        assert H.remove_private_dir(directory) is None
    assert attempts == 3 and sleep.call_count == 2 and not directory.exists()
    directory.mkdir()
    with patch.object(H.shutil, "rmtree", side_effect=FileNotFoundError("child")), patch.object(H.os, "lstat", side_effect=PermissionError("denied")):
        assert H.remove_private_dir(directory, attempts=1) is not None
    real_remove(directory)


def check_cleanup(cfg: Any, kind: str, archived: bool) -> None:
    source = make_source(cfg, kind)
    real_remove = H.shutil.rmtree

    def denied(path: Path, *args: Any, **kwargs: Any) -> None:
        raise PermissionError(13, "sharing violation", str(path))

    with patch.object(H.shutil, "rmtree", denied), patch.object(H.time, "sleep"), patch.object(M, "run_static_tool", Runner()):
        result = invoke(cfg, source, kind, archived)
    assert result["status"] == "DEGRADED" and "could not be deleted" in result["note"], result
    assert_private_absent(result)
    for path in cfg.work_dir.iterdir():
        real_remove(path)
    with patch.object(H.shutil, "rmtree", denied), patch.object(H.time, "sleep"), patch.object(M, "run_static_tool", Runner(mode="bad")):
        result = invoke(cfg, source, kind, archived)
    assert "first-run CSV" in result["error"] and "could not be deleted" in result["note"], result
    assert_private_absent(result)
    for path in cfg.work_dir.iterdir():
        real_remove(path)
    if archived:
        def nested_denied(path: Path, *args: Any, **kwargs: Any) -> None:
            if path.name.startswith("hive_copy_"):
                raise PermissionError("nested hive remains")
            real_remove(path, *args, **kwargs)
        with patch.object(H.shutil, "rmtree", nested_denied), patch.object(H.time, "sleep"), patch.object(M, "run_static_tool", Runner()):
            result = invoke(cfg, source, kind, True)
        assert "deleted before return" not in result["copy_note"]
        assert "did not complete" in result["copy_note"]
        assert result["private_cleanup_complete"] is False
        assert all(not path.name.startswith("archive_member_") for path in cfg.work_dir.iterdir())
        for path in cfg.work_dir.iterdir():
            real_remove(path)


def check_final_paths(cfg: Any, kind: str) -> None:
    source = make_source(cfg, kind)
    outside = source.parent.parent / "outside.bin"
    real_final = pinned_files.final_path

    def outside_final(handle: Any, path: Path) -> Path:
        return outside if path == source else real_final(handle, path)

    with patch.object(H, "_is_windows", return_value=True), patch.object(pinned_files, "final_path", outside_final):
        result = invoke(cfg, source, kind, False)
    assert "outside configured evidence roots" in result["error"], result

    def final(handle: Any, path: Path) -> Path:
        return source if path == source else source.parent / "other" / path.name

    with patch.object(H, "_is_windows", return_value=True), patch.object(pinned_files, "final_path", final):
        copied = H.prepare_hive_copy(source, cfg, artifact_type=kind)
    assert not copied.logs and "outside the hive directory" in copied.warnings[0]
    copied.cleanup()
    T.assert_no_run_dirs(cfg)


def check_permissions(cfg: Any) -> None:
    if sys.platform == "win32":
        print("SKIP POSIX mode test on Windows")
        return
    source = make_source(cfg, "registry")
    old_umask = os.umask(0o777)
    try:
        copy = H.prepare_hive_copy(source, cfg)
    finally:
        os.umask(old_umask)
    try:
        assert stat.S_IMODE(copy.work_dir.stat().st_mode) == 0o700
        for path in (copy.hive_path, *(log.copy_path for log in copy.logs)):
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
    finally:
        copy.cleanup()


def check_csv_scope(cfg: Any) -> None:
    source = make_source(cfg, "registry")
    copy = H.prepare_hive_copy(source, cfg)
    run = cfg.work_dir / "csv-scope"
    run.mkdir()
    try:
        private = str(copy.hive_path)
        with (run / "result.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["HivePath", "ValueData", "FullPath"])
            for spelling in H.path_spellings(private):
                for suffix in ("", "\\child"):
                    writer.writerow([spelling + suffix, private, private])
        result = M.read_csv_outputs(run, 1, M.validate_row_selection(1, [str(source)], None), column_path_rewrites=E.hive_csv_rewrites(copy, str(source)))
        row = result["records"][0]
        assert row["HivePath"] == str(source) + "\\child"
        assert row["ValueData"] == row["FullPath"] == private
        assert result["matched_record_count"] == 2 * len(H.path_spellings(private))
    finally:
        copy.cleanup()
        H.remove_private_dir(run)


def check_unc_csv(cfg: Any) -> None:
    source = make_source(cfg, "registry")
    copy = H.prepare_hive_copy(source, cfg)
    unc = Path(r"\\server\share\hive.dat")
    synthetic = replace(copy, hive_path=unc)
    run = cfg.work_dir / "unc-csv"
    run.mkdir()
    try:
        with patch.object(Path, "resolve", side_effect=OSError("no network access")):
            rewrites = E.hive_csv_rewrites(synthetic, str(source))
        forms = [r"\\?\UNC\server\share\hive.dat", "//?/UNC/server/share/hive.dat"]
        with (run / "result.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["HivePath", "ValueData"])
            for form in forms:
                writer.writerow([form, form])
        result = M.read_csv_outputs(run, 1, M.validate_row_selection(1, [str(source)], None), column_path_rewrites=rewrites)
        assert result["matched_record_count"] == 2
        assert result["records"][0]["HivePath"] == str(source)
        assert result["records"][0]["ValueData"] == forms[1]
    finally:
        copy.cleanup()
        H.remove_private_dir(run)


def check_vetting(cfg: Any) -> None:
    source = make_source(cfg, "registry")
    log = source.with_name(source.name + ".log1")
    for content, limit, rejected in ((b"", cfg.max_file_bytes, False), (b"x" * 600, len(HIVE), True)):
        log.write_bytes(content)
        copy = H.prepare_hive_copy(source, replace(cfg, max_file_bytes=limit))
        assert not copy.logs and copy.rejected_candidates is rejected
        assert bool(copy.warnings) is rejected
        copy.cleanup()
    log.unlink()
    os.link(source, log)
    copy = H.prepare_hive_copy(source, cfg)
    assert not copy.logs and "hard link" in copy.warnings[0]
    copy.cleanup()
    log.unlink()
    try:
        log.symlink_to(source)
    except OSError:
        print("SKIP symlink test: creation unavailable")
    else:
        copy = H.prepare_hive_copy(source, cfg)
        assert not copy.logs and "symbolic link" in copy.warnings[0]
        copy.cleanup()
        log.unlink()
    T.assert_no_run_dirs(cfg)


def check_hash_and_clean_hive(cfg: Any) -> None:
    source = make_source(cfg, "amcache")
    real_hash = M.sha256_file

    def source_error(path: Path) -> str:
        if path == source:
            raise OSError("source hash unavailable")
        return str(real_hash(path))

    with patch.object(M, "sha256_file", source_error):
        result = invoke(cfg, source, "amcache", False)
    assert "could not hash the source" in result["error"]
    with patch.object(M, "registry_hive_sequence_numbers", side_effect=OSError("unreadable")):
        result = invoke(cfg, source, "amcache", False)
    assert "could not read the hive header" in result["error"]
    with patch.object(M, "sha256_file", return_value="changed"), patch.object(M, "run_static_tool") as runner:
        result = invoke(cfg, source, "amcache", False)
    assert "the hive changed while it was being copied; parse it again" == result["error"]
    runner.assert_not_called()
    for dirty in (False, True):
        source.write_bytes(HIVE if dirty else b"regf" + (1).to_bytes(4, "little") * 2 + bytes(500))
        with patch.object(M, "run_static_tool", Runner(mode="spoof")):
            result = invoke(cfg, source, "amcache", False)
        assert result["records"] and result["registry_hive_dirty"] is dirty
        assert ("dirty" in (result.get("note") or "")) is dirty
    source.write_bytes(HIVE)
    assert H.dirty_hive_warning("hive", (1, 1), logs_requested=False, logs_applied=False,
                               logs_fallback_skipped=False, rejected_candidates=False) is None
    copy = H.prepare_hive_copy(source, cfg, artifact_type="amcache")
    try:
        copy.logs[0].source_path.write_bytes(b"changed log")
        warnings = H.verify_original_logs_unchanged(copy.logs, cfg.max_file_bytes,
                    evidence_roots=cfg.evidence_roots, expected_dir=source.parent)
        assert "changed during analysis" in warnings[0]
    finally:
        copy.cleanup()
    T.assert_no_run_dirs(cfg)


def check_posix_identity(cfg: Any) -> None:
    if sys.platform == "win32":
        return
    source = make_source(cfg, "registry")
    prior = source.lstat()
    with source.open("rb") as handle:
        source.unlink()
        source.write_bytes(HIVE)
        try:
            H._verify_open_handle(handle, source, prior, evidence_roots=cfg.evidence_roots)
        except ValueError as exc:
            assert "identity changed" in str(exc)
        else:
            raise AssertionError("replaced inode was accepted")


def check_round4(cfg: Any) -> None:
    from artifact_forensic import archive as A

    for char in ("\u00df", "\u0130", "\ufb01"):
        directory = cfg.work_dir / ("Wei" + char) / "hive_copy_secret"
        private = directory / "Amcache.hve"
        public = "evidence.zip::Wei" + char + "/Amcache.hve"
        replacements = H.build_path_replacements([(private, public), (directory, "<private copy>")])
        assert H.replace_private_paths(str(private), replacements) == public
        assert H.sanitize_private_text(str(private), replacements) == public
        run = cfg.work_dir / "unicode-csv"
        run.mkdir(parents=True)
        try:
            with (run / "result.csv").open("w", newline="", encoding="utf-8") as handle:
                writer = csv.writer(handle)
                writer.writerow(["HivePath"])
                writer.writerow([str(private) + "\\child"])
            parsed = M.read_csv_outputs(run, 10, column_path_rewrites=(frozenset({"hivepath"}), ((str(private), public),)))
            assert parsed["records"][0]["HivePath"] == public + "\\child"
        finally:
            H.remove_private_dir(run)
        unicode_cfg = replace(cfg, work_dir=cfg.work_dir / ("Wei" + char))
        source = make_source(unicode_cfg, "registry")
        archive = source.parent / "unicode.zip"
        member = "Wei" + char + "/" + source.name
        with zipfile.ZipFile(archive, "w") as handle:
            handle.writestr(member, HIVE)
        with patch.object(M, "run_static_tool", Runner(mode="spoof")):
            result = M.parse_archive_member_with_eztools_impl(unicode_cfg, str(archive), member, "registry")
        assert result["records"][0]["HivePath"] == f"{archive}::{member}"
        assert_private_absent(result)
        H.remove_private_dir(unicode_cfg.work_dir)
    secret = "C:/long-private-directory/hive_copy_secret"
    bounded = H.sanitize_private_text((secret + "|") * 100, {secret: "X"}, limit=200)
    marker = "...[TRUNCATED]"
    assert bounded.endswith(marker), bounded
    assert set(bounded.removesuffix(marker)) <= {"X", "|"}, bounded
    bounded = H.sanitize_private_text((secret + "|") * 2000, {secret: "X"}, limit=1000)
    assert bounded.endswith(marker) and len(bounded) <= 1000 + len(marker), bounded
    assert set(bounded.removesuffix(marker)) <= {"X", "|"}, bounded
    source = make_source(cfg, "amcache")
    real_sequences = M.registry_hive_sequence_numbers

    def changing_header(path: Path) -> tuple[int, int] | None:
        source.write_bytes(b"regf" + (1).to_bytes(4, "little") * 2 + bytes(500))
        assert path != source and path.parent.name.startswith("hive_copy_")
        return real_sequences(path)

    with patch.object(M, "registry_hive_sequence_numbers", changing_header), patch.object(M, "run_static_tool", Runner(mode="spoof")):
        result = invoke(cfg, source, "amcache", False)
    assert result["registry_hive_dirty"] is True
    real_remove = H.shutil.rmtree
    real_hash = A.sha256_file

    def nested_denied(path: Path, *args: Any, **kwargs: Any) -> None:
        if path.name.startswith("hive_copy_"):
            raise PermissionError(13, "nested hive remains", str(path))
        real_remove(path, *args, **kwargs)

    for failure in ("member", "zip", "both", "long", "unexpected"):
        source = make_source(cfg, "amcache")
        zip_hashes = 0

        def hash_failure(path: Path, failure: str = failure) -> str:
            nonlocal zip_hashes
            if path.suffix == ".zip":
                zip_hashes += 1
                if failure in ("zip", "both", "long") and zip_hashes == 2:
                    raise OSError("ZIP hash failed")
            elif failure in ("member", "both"):
                raise OSError("member hash failed")
            elif failure == "long":
                # The private path straddles the error bound: it must be replaced, not cut.
                text = str(path)
                cut = text.index("archive_member_") + 8  # the error bound falls inside this name
                prefix = "could not safely analyze archive member: " + " member hash failed at "
                raise OSError("x" * (2000 - len(prefix) - cut) + " member hash failed at " + text)
            return str(real_hash(path))

        def unexpected(exe: Path, args: list[str], run_dir: Path, timeout: int, **kwargs: Any) -> dict[str, Any]:
            raise TypeError("unexpected analyzer failure: " + args[args.index("-f") + 1])

        with patch.object(A, "sha256_file", hash_failure), patch.object(H.shutil, "rmtree", nested_denied), patch.object(H.time, "sleep"), patch.object(M, "run_static_tool", unexpected if failure == "unexpected" else Runner()):
            result = invoke(cfg, source, "amcache", True)
        assert "error" in result and result["private_cleanup_complete"] is False, result
        envelope = M.artifact_response("evidence_v1", "parse_archive_member_with_eztools",
                                      result, "archive_member", public_path(source, True))
        assert envelope["status"] == "FAILED", envelope
        if failure != "unexpected":
            assert result["status"] == envelope["data"]["status"] == "FAILED", result
        if failure == "long":
            work_text = str(cfg.work_dir.resolve()).casefold()
            assert work_text not in result["error"].casefold(), result["error"][-300:]
        if failure == "both":
            assert "member hash failed; could not re-hash ZIP" in result["error"], result
            assert "ZIP hash failed" in result["error"], result
        assert "could not be deleted" in result["note"]
        assert "deleted before return" not in result["copy_note"]
        assert_private_absent(result)
        for path in cfg.work_dir.iterdir():
            real_remove(path)
    assert M._finalize_eztool_cleanup(None, hive_copy=None, hive_work_dir=None,
        normalized="amcache", public_source="public", all_run_dirs=[], pending_run_dirs=[]) is True
    with patch.object(E, "remove_private_dir", return_value="sharing violation"):
        assert M._finalize_eztool_cleanup(None, hive_copy=None, hive_work_dir=cfg.work_dir / "unavailable",
            normalized="amcache", public_source="public", all_run_dirs=[], pending_run_dirs=[]) is False
    invalid = M.parse_windows_artifact_with_eztools_impl(cfg, str(source.parent / "missing.hve"), "amcache")
    assert "error" in invalid and "private_cleanup_complete" not in invalid


def main() -> None:
    check_console()
    assert "\\\\?\\UNC\\server\\share\\hive" in H.path_spellings("\\\\server\\share\\hive")
    check_sanitization()
    with tempfile.TemporaryDirectory() as temp:
        cfg, _ = T.make_fixture(M, Path(temp).resolve())
        profile = Path(temp) / "DFIRBatch.reb"
        profile.write_bytes(b"Description: synthetic test\n")
        M.DEFAULT_RECMD_BATCH_DIR = profile.parent
        M.RECMD_PROFILES = {"dfir": (profile.name, hashlib.sha256(profile.read_bytes()).hexdigest())}
        for kind in ("registry", "amcache"):
            for archived in (False, True):
                check_success(cfg, kind, archived)
                check_fallback(cfg, kind, archived)
                check_path_errors(cfg, kind, archived)
                check_preparation_io_errors(cfg, kind, archived)
                check_cleanup(cfg, kind, archived)
            check_final_paths(cfg, kind)
        check_round4(cfg)
        check_csv_scope(cfg)
        check_unc_csv(cfg)
        check_permissions(cfg)
        check_vetting(cfg)
        check_hash_and_clean_hive(cfg)
        check_cleanup_retry(cfg)
        check_posix_identity(cfg)
    print("private hive copy tests passed (round-5 regressions included).")


if __name__ == "__main__":
    main()

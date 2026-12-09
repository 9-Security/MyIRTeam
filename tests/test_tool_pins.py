"""Tests for myirteam_common.tool_pins folder rules (no external tools needed)."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from myirteam_common.tool_pins import (  # noqa: E402
    FolderRule,
    ToolIntegrityError,
    ToolPins,
    hold_verified,
    verify_pins,
)

HAYABUSA_LIKE = FolderRule.of(names=("PLACE_TOOL_HERE.txt",), subfolders={"logs": (".log",)})
SUITE_LIKE = FolderRule.of(suffixes=(".exe", ".chm", ".txt"))


def make_tool(folder: Path, name: str = "tool.exe", content: bytes = b"tool") -> tuple[Path, str]:
    folder.mkdir(parents=True, exist_ok=True)
    exe = folder / name
    exe.write_bytes(content)
    return exe, hashlib.sha256(content).hexdigest()


def status(pins: ToolPins) -> dict:
    return verify_pins(pins)


def check_exact_names(root: Path) -> None:
    exe, sha = make_tool(root / "exact", "hayabusa-3.10.0-win-x64.exe")
    pins = ToolPins("Tool", exe, sha, companions={}, folder_rule=HAYABUSA_LIKE)
    # The pinned executable is allowed whatever its name; the placeholder too.
    (exe.parent / "PLACE_TOOL_HERE.txt").write_text("placeholder", encoding="utf-8")
    ok = status(pins)
    assert ok["status"] == "SUCCESS" and ok["folder_rule_verified"] is True, ok

    # Names compare case-insensitively, as NTFS does.
    (exe.parent / "PLACE_TOOL_HERE.txt").rename(exe.parent / "place_tool_here.TXT")
    assert status(pins)["status"] == "SUCCESS"

    # Any other file is refused, whatever its extension.
    for planted in ("version.dll", "tool.exe.manifest", "notes.txt", "x.dll"):
        (exe.parent / planted).write_bytes(b"planted")
        refused = status(pins)
        assert refused["status"] == "FAILED", (planted, refused)
        assert planted in refused["unexpected_files"], refused
        (exe.parent / planted).unlink()

    # A .local redirection folder (or any folder not named) is refused.
    local = exe.parent / f"{exe.name}.local"
    local.mkdir()
    refused = status(pins)
    assert refused["status"] == "FAILED" and f"{exe.name}.local/" in refused["unexpected_files"], refused
    local.rmdir()


def check_companions_allowed(root: Path) -> None:
    exe, sha = make_tool(root / "companions")
    (exe.parent / "rules.yml").write_bytes(b"rules")
    pins = ToolPins(
        "Tool", exe, sha,
        companions={"rules.yml": hashlib.sha256(b"rules").hexdigest()},
        folder_rule=FolderRule.of(),
    )
    assert status(pins)["status"] == "SUCCESS"


def check_subfolders(root: Path) -> None:
    exe, sha = make_tool(root / "logs_case")
    pins = ToolPins("Tool", exe, sha, folder_rule=HAYABUSA_LIKE)
    logs = exe.parent / "logs"
    logs.mkdir()
    (logs / "errorlog-1.log").write_text("old", encoding="utf-8")
    assert status(pins)["status"] == "SUCCESS"

    # Only the named extensions, and no folders inside the allowed folder.
    (logs / "evil.dll").write_bytes(b"x")
    refused = status(pins)
    assert refused["status"] == "FAILED" and "logs/evil.dll" in refused["unexpected_files"], refused
    (logs / "evil.dll").unlink()
    (logs / "deeper").mkdir()
    refused = status(pins)
    assert refused["status"] == "FAILED" and "logs/deeper" in refused["unexpected_files"], refused
    (logs / "deeper").rmdir()

    # A suffix alone is not a name: ".log" does not match a file named ".log".
    (logs / ".log").write_text("x", encoding="utf-8")
    assert status(pins)["status"] == "FAILED"
    (logs / ".log").unlink()


def check_suffix_rule(root: Path) -> None:
    exe, sha = make_tool(root / "suite", "autorunsc64.exe")
    pins = ToolPins("Tool", exe, sha, folder_rule=SUITE_LIKE)
    for name in ("Eula.txt", "tcpview.chm", "handle64.exe"):
        (exe.parent / name).write_bytes(b"x")
    assert status(pins)["status"] == "SUCCESS"
    for planted in ("dbghelp.dll", "autorunsc64.exe.config", "x.sys"):
        (exe.parent / planted).write_bytes(b"x")
        assert status(pins)["status"] == "FAILED", planted
        (exe.parent / planted).unlink()
    sub = exe.parent / "sub"
    sub.mkdir()
    assert status(pins)["status"] == "FAILED"
    sub.rmdir()


def check_no_rule_is_unchanged(root: Path) -> None:
    exe, sha = make_tool(root / "no_rule")
    (exe.parent / "anything.dll").write_bytes(b"x")
    assert status(ToolPins("Tool", exe, sha))["status"] == "SUCCESS"


def check_hash_still_first(root: Path) -> None:
    exe, _ = make_tool(root / "bad_hash")
    refused = status(ToolPins("Tool", exe, "0" * 64, folder_rule=HAYABUSA_LIKE))
    assert refused["status"] == "FAILED" and "SHA-256 does not match" in refused["error"], refused


def check_added_during_run(root: Path) -> None:
    exe, sha = make_tool(root / "during_run")
    pins = ToolPins("Tool", exe, sha, folder_rule=HAYABUSA_LIKE)
    logs = exe.parent / "logs"
    logs.mkdir()
    try:
        with hold_verified(pins):
            # Even an allowed name in an allowed folder must not appear while it runs.
            (logs / "new.log").write_text("x", encoding="utf-8")
    except ToolIntegrityError as exc:
        assert exc.integrity["added_files"] == ["logs/new.log"], exc.integrity
    else:
        raise AssertionError("a file added while the tool ran must be reported")


def check_links_refused(root: Path) -> None:
    if sys.platform != "win32":
        return
    import _winapi

    exe, sha = make_tool(root / "linked")
    target = root / "elsewhere"
    target.mkdir()
    pins = ToolPins("Tool", exe, sha, folder_rule=HAYABUSA_LIKE)
    _winapi.CreateJunction(str(target), str(exe.parent / "logs"))
    try:
        refused = status(pins)
        assert refused["status"] == "FAILED" and "reparse point" in refused["error"], refused
    finally:
        os.rmdir(exe.parent / "logs")


def main() -> None:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        check_exact_names(root)
        check_companions_allowed(root)
        check_subfolders(root)
        check_suffix_rule(root)
        check_no_rule_is_unchanged(root)
        check_hash_still_first(root)
        check_added_during_run(root)
        check_links_refused(root)
    print("tool pin folder-rule tests passed.")


if __name__ == "__main__":
    main()

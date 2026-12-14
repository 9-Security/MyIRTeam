"""An antivirus that takes a tool's output away must not look like an empty result.

The lock and the removal are simulated; no malicious content is used.
"""
from __future__ import annotations

import builtins
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT.parent))

from artifact_forensic import common  # noqa: E402


def with_opener(denied: dict[str, int], call: Any) -> Any:
    """Run ``call`` while opening each named file fails: n times locked, then removed for n < 0."""
    clock = [0.0]

    def fake_open(path: Any, *args: Any, **kwargs: Any) -> Any:
        name = Path(path).name
        left = denied.get(name, 0)
        if left > 0:
            denied[name] = left - 1
            raise PermissionError(13, "Permission denied", str(path))
        if left < 0:
            denied[name] = left + 1
            if left == -1:
                Path(path).unlink()
                return builtins.open(path, *args, **kwargs)
            raise PermissionError(13, "Permission denied", str(path))
        return builtins.open(path, *args, **kwargs)

    original_time = common.time
    common.open = fake_open  # type: ignore[attr-defined]
    common.time = SimpleNamespace(  # type: ignore[assignment]
        monotonic=lambda: clock[0], sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds)
    )
    try:
        return call()
    finally:
        del common.open  # type: ignore[attr-defined]
        common.time = original_time  # type: ignore[assignment]


def main() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        run = Path(temp_dir)

        def rows() -> dict[str, Any]:
            return common.read_csv_outputs(run, 10)

        def write(name: str) -> None:
            (run / name).write_text("A,B\n1,2\n", encoding="utf-8")

        # A scanner that only looks at the file delays the result.
        write("result.csv")
        partial = common.read_csv_outputs(run, 10, observed_outputs=["result.csv", "gone.csv"])
        assert partial["record_count"] == 1 and not partial["scan_complete"]
        assert partial["output_blocked"] == [{"name": "gone.csv", "state": "removed"}]
        message = common.output_blocked_message("Tool", [{"name": "timeline.jsonl", "state": "missing"}], run)
        assert "cause is unknown" in message and "priority lead" not in message
        try:
            common.wait_for_output(run / "never_created.jsonl")
        except common.OutputBlockedError as exc:
            assert exc.blocked["state"] == "missing"
        else:
            raise AssertionError("missing output was accepted")
        parsed = with_opener({"result.csv": 5}, rows)
        assert parsed["record_count"] == 1 and parsed["output_blocked"] == [] and parsed["scan_complete"], parsed

        # Locked, then removed: no rows, and the scan is not complete.
        parsed = with_opener({"result.csv": -20}, rows)
        assert parsed["output_blocked"] == [{"name": "result.csv", "state": "removed"}], parsed
        assert parsed["record_count"] == 0 and not parsed["scan_complete"] and parsed["truncated"], parsed

        # One of two outputs stays locked: the other one is still read.
        write("a.csv")
        write("b.csv")
        parsed = with_opener({"b.csv": 10_000}, rows)
        assert parsed["record_count"] == 1 and not parsed["scan_complete"], parsed
        assert parsed["output_blocked"] == [{"name": "b.csv", "state": "locked"}], parsed

        timeline = run / "timeline.jsonl"
        timeline.write_text('{"RuleTitle": "x"}\n', encoding="utf-8")
        try:
            with_opener({"timeline.jsonl": -20}, lambda: common.read_jsonl(timeline, 10))
        except common.OutputBlockedError as exc:
            message = common.output_blocked_message("Hayabusa", [exc.blocked], run)
        else:
            raise AssertionError("a removed timeline was read")
        for part in ("priority lead", "never shows that activity did not occur", "timeline.jsonl (removed)", str(run)):
            assert part in message, message
    print("output blocked tests passed.")


if __name__ == "__main__":
    main()

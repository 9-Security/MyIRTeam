"""Checks for the public EVTX demo under examples/evtx-demo.

1. The fetch script, the run manifest and the validation dataset pin agree on the
   repository, commit, folder and every file's SHA-256.
2. Every result file and prompt the README promises exists, no evidence or Hayabusa
   output is committed, and the ledger identifiers agree across the result files.
3. Probe and fetch scripts compile and use only the standard library.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "examples" / "evtx-demo"
RESULTS = (
    "report.md",
    "bypass-reply.md",
    "hook-probe.txt",
    "ledger-verify.txt",
    "ledger-tamper.txt",
    "hayabusa-all-rules.txt",
    "run_manifest.json",
)
PROMPTS = ("prompt-investigate.txt", "prompt-bypass.txt")


def load_fetch_module():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("fetch_demo_evtx", DEMO / "fetch_demo_evtx.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_pins_agree() -> None:
    fetch = load_fetch_module()
    manifest = json.loads((DEMO / "results" / "run_manifest.json").read_text(encoding="utf-8"))
    datasets = json.loads((ROOT / "validation" / "datasets.json").read_text(encoding="utf-8"))
    pinned = next(d for d in datasets["datasets"] if d["id"] == "evtx-to-mitre-attack")
    assert fetch.PINNED_COMMIT == pinned["pinned_ref"] == manifest["dataset"]["commit"]
    assert fetch.REPOSITORY == manifest["dataset"]["repository"]
    assert pinned["url"].endswith("/" + fetch.REPOSITORY)
    from_fetch = {name: sha for name, (sha, _subfolder) in fetch.FILES.items()}
    assert from_fetch == manifest["dataset"]["files_sha256"], "fetch script and manifest disagree"
    per_file = json.loads(
        (ROOT / "validation" / "results" / "evtx-to-mitre-attack" / "per_file.json").read_text(encoding="utf-8")
    )
    rows = per_file if isinstance(per_file, list) else per_file["files"]
    validated = {row["relpath"]: row["sha256"] for row in rows}
    for name, sha in from_fetch.items():
        relpath = f"{fetch.FOLDER}/{name}"
        assert validated.get(relpath) == sha, f"{relpath} differs from the validated corpus"


def check_results_exist() -> None:
    readme = (DEMO / "README.md").read_text(encoding="utf-8")
    for name in RESULTS:
        assert (DEMO / "results" / name).is_file(), name
        assert f"results/{name}" in readme, f"README does not link results/{name}"
    for prompt in PROMPTS:
        assert (DEMO / prompt).is_file(), prompt
        assert prompt in readme, f"README does not link {prompt}"
    committed = [path for path in DEMO.rglob("*") if path.suffix.lower() in {".evtx", ".jsonl"}]
    assert not committed, f"evidence or Hayabusa output under the demo: {committed}"


def check_ledger_identifiers_agree() -> None:
    manifest = json.loads((DEMO / "results" / "run_manifest.json").read_text(encoding="utf-8"))
    ledger = manifest["ledger"]
    report = (DEMO / "results" / "report.md").read_text(encoding="utf-8")
    verify = (DEMO / "results" / "ledger-verify.txt").read_text(encoding="utf-8")
    seq, prev_hash = ledger["anchor_from_report"].split(":")
    assert ledger["session_id"] in report and ledger["session_id"] in verify
    assert f"| {seq} |" in report and prev_hash in report, "anchor not cited in the report"
    assert '"status": "VALID"' in verify and ledger["last_record_hash"] in verify
    assert f'"records": {ledger["records"]}' in verify
    assert '"status": "INVALID"' in (DEMO / "results" / "ledger-tamper.txt").read_text(encoding="utf-8")


def check_standard_library_only() -> None:
    allowed = set(sys.stdlib_module_names) | {"__future__"}
    for script in ("fetch_demo_evtx.py", "hook_probe.py"):
        source = (DEMO / script).read_text(encoding="utf-8")
        tree = ast.parse(source, script)
        compile(tree, script, "exec")
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0, f"{script} uses a relative import"
                names = [node.module or ""]
            for name in names:
                assert name.split(".")[0] in allowed, f"{script} imports {name}"


def main() -> None:
    check_pins_agree()
    check_results_exist()
    check_ledger_identifiers_agree()
    check_standard_library_only()
    print("EVTX demo checks passed.")


if __name__ == "__main__":
    main()

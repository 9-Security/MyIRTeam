# Phase A: tool-level accuracy validation

This directory holds a **reproducible, deterministic (no LLM)** harness that measures how well
MyIRTeam's **artifact-forensic** EVTX tools surface known activity in public labeled EVTX
corpora and how noisy they are on benign logs. Phase A calls the same `*_impl` entry points
in `artifact-forensic-mcp/server.py` that agents use through MCP, with a normal `Config` —
not the raw vendor executables alone.

**Levels:** Phase A is **tool level** (EvtxECmd + Hayabusa via MyIRTeam). End-to-end workflow
validation (resolver, workflows, agent reasoning) is planned separately.

## Circularity caveat

EVTX-to-MITRE-Attack is copied into
[Yamato-Security/hayabusa-sample-evtx](https://github.com/Yamato-Security/hayabusa-sample-evtx),
which Hayabusa's CI exercises, and the dataset author also writes Sigma rules against it.
SigmaHQ runs rules against **evtx-baseline** and whitelists known false positives. Phase A
metrics are therefore a **pipeline and recall check** of MyIRTeam's tool layer, not an
independent accuracy estimate. Hayabusa runs with the `standard` profile through MyIRTeam and
does not return ATT&CK tags in tool output, so **technique-level matching is out of scope**
for phase A.

## Datasets (keep outside the repository)

Never copy raw `.evtx` files into this repo. Download each corpus into its own empty directory.

### EVTX-to-MITRE-Attack (labeled attack)

- URL: https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack  
- Pin: commit `474856008f037ccd42753f02a631b42690195829`  
- License: CC0-1.0 (`datasets.json` → SPDX `CC0-1.0`)  
- Clone example:  
  `git clone https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack.git evtx-to-mitre-attack`  
  `cd evtx-to-mitre-attack && git checkout 474856008f037ccd42753f02a631b42690195829`

### evtx-baseline (benign goodware)

- URL: https://github.com/NextronSystems/evtx-baseline  
- Release: **v0.8.5**  
- License: Apache-2.0  
- Archives (verify SHA-256 after download):  
  - `win10-client.tgz` → `d48f1b328d48db6c6dfaa9b6e232dbb454d93e833c6e1248efc0faf690b6808e`  
  - `win2022-evtx.tgz` → `29406757f9761b56372d40550c9bef4eb2bf82ec21ba15115910742b03c4aab2`  
- Safe extraction (Python 3.11+):

```python
import hashlib, tarfile
from pathlib import Path

def extract(archive: Path, dest: Path, expected_sha256: str) -> None:
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != expected_sha256:
        raise SystemExit("sha256 mismatch")
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as tf:
        tf.extractall(dest, filter="data")
```

Unpack both archives under one parent (for example `D:\dfir-datasets\evtx-baseline\extracted\`)
so `win10-client` and `win2022-evtx` sit beside each other. Many files are empty; two Sysmon
logs exceed the default 256 MiB `ARTIFACT_MAX_FILE_BYTES` — use `--max-file-bytes` if you need
them included.

## Build the answer key (labeled set)

```bash
python -B validation/evtx_to_mitre_key.py \
  --dataset-dir /path/to/EVTX-to-MITRE-Attack-checkout \
  --out validation/answer_keys/evtx-to-mitre-attack.json
```

Review files printed when expected event IDs are empty or use short tokens. Overrides live in
`validation/answer_keys/evtx-to-mitre-attack.overrides.json`.

**Prefix patterns:** filename tokens like `47x` match any decimal Event ID whose string form
starts with `47` (for example 4700, 4724, 4799). See `validation/label_grammar.py`.

## Run tool-level validation

The runner loads `artifact-forensic-mcp/server.py` through `tests/mcp_source_stub.py` (same
import path as other server tests). It does **not** require the MCP SDK package. Raw tool JSON
must go **outside** the repo (`--work-dir` is refused if it lies under the repository root).

Before loading tool configuration, the runner sets `ARTIFACT_WORK_DIR` to
`<work-dir>/tool-tmp` so Hayabusa and EvtxECmd temporary output stays under your chosen work
directory (exclude that folder from antivirus real-time scanning when possible). Analyzing
attack samples can cause antivirus to quarantine Hayabusa-derived files such as
`timeline.jsonl`; the harness records those as **tool errors**, not detection misses.

When the initial Hayabusa run is truncated, the runner reruns at higher minimum rule levels to
derive exact per-level alert counts. If any supplemental rerun fails, the combined Hayabusa
result carries an explicit `error` (for example
`supplemental Hayabusa run failed at medium: …`). Scorers treat that as a Hayabusa tool error
(excluded from detection denominators and baseline totals). Labeled scoring does **not** credit
detection from retained low-run rows when that error is set.

```bash
python -B validation/run_tool_level.py \
  --dataset evtx-to-mitre-attack \
  --dataset-dir /path/to/EVTX-to-MITRE-Attack-checkout \
  --key validation/answer_keys/evtx-to-mitre-attack.json \
  --work-dir /path/outside/repo/validation-work \
  --results-dir /path/outside/repo/validation-results/evtx-to-mitre-attack

python -B validation/run_tool_level.py \
  --dataset evtx-baseline \
  --dataset-dir /path/to/evtx-baseline/extracted \
  --work-dir /path/outside/repo/validation-work \
  --results-dir /path/outside/repo/validation-results/evtx-baseline
```

Optional: `--limit N`, `--max-file-bytes BYTES` (recorded in `run_manifest.json`).

### Outputs

| Location | Content |
|----------|---------|
| `--work-dir` | Per-file raw EvtxECmd + Hayabusa JSON (do not commit) |
| `--work-dir/tool-tmp` | Tool temporary files (Hayabusa timeline, etc.) |
| `--results-dir/per_file.json` | Metrics only: status, event-id set, Hayabusa counts, rule titles |
| `--results-dir/summary.json` | Wilson-scored aggregates |
| `--results-dir/run_manifest.json` | Git commit, tool pins, dataset pin, environment |

Each `per_file.json` entry also stores `evtx_header`: a bounded header-only record count used
as the benign-baseline event denominator (EvtxECmd `record_count` can be low when derived JSON
hits the byte limit). Hayabusa `alert_counts_by_level` on truncated (`partial`) runs are still
exact when supplemental level reruns succeed; `top_rule_titles_medium_plus` is built only from
returned timeline rows (capped at `max_records`, default 1000), so baseline summaries include
`rule_titles_partial_files` and `top_rule_titles_complete` when any analyzed file had partial
Hayabusa rows. Re-scoring older `per_file.json` without `evtx_header` falls back to EvtxECmd
counts (`event_denominator_source`: `evtx_ecmd_fallback`).

**Scoring exclusions (labeled set):** per-file records with `status: skipped` (oversized) or
`status: error` (for example SHA-256 mismatch against the answer key) are omitted from every
labeled metric denominator, omitted from `undetected_at_medium`, and listed in `excluded_files`
with `relpath`, `status`, and `reason`. The benign baseline summary uses the same rule: only
`status: ok` files contribute to analyzed totals; skipped and error files appear under
`files_skipped` (grouped by reason) and never as parse or detection misses.

Re-score without re-running tools:

```bash
python -B validation/score_tool_level.py \
  --per-file /path/to/per_file.json \
  --key validation/answer_keys/evtx-to-mitre-attack.json \
  --dataset evtx-to-mitre-attack \
  --out /path/to/summary.json
```

Registry metadata: `validation/datasets.json`.
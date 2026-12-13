# Phase A: tool-level accuracy validation

## Phase C: UAC tool level

Phase C is a deterministic, no-LLM check of Linux Guided Hunt leads through
MyIRTeam's ir-collect MCP implementation. Download the five scenario ZIPs from
[CAM-LDS on Zenodo](https://zenodo.org/records/18861762) (CC BY 4.0), keeping
archives and repackaged collections outside the repository. From the repo root,
the following PowerShell commands download, verify, repackage, run and score:

```powershell
$download = 'D:/validation-data/cam-lds'
$uac = 'D:/validation-data/cam-lds-uac'
New-Item -ItemType Directory -Force $download | Out-Null
$dataset = (Get-Content validation/datasets.json -Raw | ConvertFrom-Json).datasets | Where-Object id -eq 'cam-lds'
foreach ($archive in $dataset.archives) {
    $zip = Join-Path $download $archive.name
    Invoke-WebRequest -Uri ('https://zenodo.org/records/18861762/files/' + $archive.name + '?download=1') -OutFile $zip
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant() -ne $archive.sha256) { throw 'Archive hash mismatch' }
    python -B validation/cam_lds_to_uac.py --zip $zip --out $uac
    if ($LASTEXITCODE -ne 0) { throw 'Repackaging failed' }
}
# Use the installed, independently verified engine and its trusted release hash.
$env:IRCOLLECT_EXE = 'D:/tools/IR_Collect/9SEC_EvidW.exe'
$env:IRCOLLECT_EXPECTED_SHA256 = '<verified-release-SHA256>'
python -B validation/run_uac_level.py --uac-root $uac --results-dir validation/results/cam-lds-uac
python -B validation/score_uac_level.py --per-host validation/results/cam-lds-uac/per_host.json --out validation/results/cam-lds-uac/summary.json
```

Replace the example engine path and hash with your verified installation. The
repackager independently hashes each ZIP in blocks against `datasets.json` before
extraction. `--zip` is repeatable. It enforces 2 GiB/member, 16 GiB/archive expanded
bytes and 100,000 members, skips unsafe names and links, and refuses non-empty
scenario directories unless `--force` (overwrites matching files, retains others).
Only `/etc` and `/var/log` are mapped into each host's `[root]`; attacker and Wazuh
hosts are skipped, with `attackmate.json` retained at scenario level as ground truth.
The generated `uac.log` identifies repackaging; it is not an original UAC acquisition.

The runner sets `IRCOLLECT_EVIDENCE_ROOTS`, uses the server's normal copy-before-analysis
behavior, and records engine provenance and pinned dataset archive hashes in
`run_manifest.json`. `per_host.json` contains coverage and match id/severity/title,
never evidence lines. Titles remain untrusted data. Failed analyses use a fixed
error marker so attacker-controlled error text is not retained.

The maintainer-written answer key comes from the attacker's command log. A covered
step is found when any listed rule fires on its host. Recall and Wilson 95% bounds
exclude missing/failed hosts; their steps remain listed as `host_error`. Uncovered
steps are grouped by gap reason, never counted as misses. Unix leads on bystanders
and unlisted Unix leads on targets are review candidates, not confirmed false positives.
Non-Unix matches are counted separately. No LLM reasoning or end-to-end investigation
quality is measured. Linux Guided Hunt rules up to v0.28.0 were tuned with these collections
in view, and the v0.28.0 command rules were written for steps missed here, so this is a
pipeline/coverage check, **not a hold-out detection rate**.

This directory holds a **reproducible, deterministic (no LLM)** harness that measures how well
MyIRTeam's **artifact-forensic** EVTX tools surface known activity in public labeled EVTX
corpora and how noisy they are on benign logs. Phase A calls the same `*_impl` entry points
in `artifact-forensic-mcp/server.py` that agents use through MCP, with a normal `Config` —
not the raw vendor executables alone.

**Levels:** Phase A is **tool level** (EvtxECmd + Hayabusa via MyIRTeam). End-to-end workflow
validation (resolver, workflows, agent reasoning) is phase B, at the end of this file.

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
- Safe extraction (Python 3.11.4+ or 3.12+, for `filter="data"`). The hash is read in
  blocks, and member count and total size are capped before anything is written:

```python
import hashlib, tarfile
from pathlib import Path

MAX_MEMBERS = 5000
MAX_TOTAL_BYTES = 8 * 1024**3

def extract(archive: Path, dest: Path, expected_sha256: str) -> None:
    digest = hashlib.sha256()
    with archive.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    if digest.hexdigest() != expected_sha256:
        raise SystemExit("sha256 mismatch")
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as tf:
        members = tf.getmembers()
        if len(members) > MAX_MEMBERS or sum(m.size for m in members) > MAX_TOTAL_BYTES:
            raise SystemExit("archive exceeds member or size limits")
        tf.extractall(dest, members=members, filter="data")
```

Unpack both archives under one parent (for example `D:\dfir-datasets\evtx-baseline\extracted\`)
so `win10-client` and `win2022-evtx` sit beside each other. Many files are empty; the win10-client
Sysmon log (762 MiB) exceeds the default 256 MiB `ARTIFACT_MAX_FILE_BYTES` — use
`--max-file-bytes` if you need it included.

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

`run_manifest.json` records the Git commit at the **start** of the run (`git.commit` /
`git.dirty`). Untracked files under `validation/results/` alone do not mark the tree dirty.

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

A Hayabusa result with `status: DEGRADED` (non-zero exit code, JSONL rows that could not be
parsed, or a source file that changed during the run) is also a tool error, never a clean run
with zero detections. A result that is `DEGRADED` only because its rows were cut off at
`max_records` (a paging warning) is not an error: it is handled as truncated. The runner stores Hayabusa `warnings` per file so the reason is visible.
The runner discovers `.evtx` files with `validation/dataset_files.py`: case-insensitive extension,
no symlink/junction directories or files, and paths must stay inside the resolved dataset root.
Oversized files are skipped **before** any header read or SHA-256; skipped entries record
`sha256: null` and `size_bytes`. Keyed SHA-256 mismatches return immediately without EvtxECmd
or Hayabusa. Local paths in stored `error`, `warnings`, and related strings are redacted to
`<dataset>`, `<work>`, `<repo>`, and `<home>`.

### What the labeled metrics mean

`detected_low`, `detected_medium` and `detected_high` are **file-level** rates: the file got at
least one Hayabusa alert at that level or higher, anywhere in the file. They are not matched to
the labeled technique, so they are not recall. `detected_on_expected_id_medium` is the
event-matched metric: a medium-or-higher alert on an event ID from the filename label. Files
whose retained Hayabusa rows were truncated without such a hit cannot be decided; they are left
out of that metric's `n` and listed in `detected_on_expected_id_indeterminate_files`.
`expected_ids_seen` leaves out files whose EvtxECmd output was truncated or hit the byte limit.
Per-file rows missing from the answer key are not scored (listed in
`key_coverage.per_file_missing_from_key`). `detected_on_expected_id_medium` uses medium-run Hayabusa
rows when present; indeterminate files apply only when those medium rows were truncated without a
hit. `detected_on_expected_id_medium_lower_bound` treats indeterminate files as misses.
EvtxECmd hard failures include selected warnings (exit code, timeout, unparseable output, source
changed, CSV reading stopped at the time budget); byte-limit and max-records truncation are not
tool errors.
A metric with `n == 0` has `rate` and `wilson95` set to `null`. Each labeled summary repeats
these definitions under `metric_definitions` and lists answer-key mismatches under
`key_coverage`. The scorer refuses to score the labeled set without a non-empty answer key
(it defaults to `validation/answer_keys/evtx-to-mitre-attack.json`).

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
| `--work-dir` | Per-file raw EvtxECmd + Hayabusa JSON (`NNNNN__<hash>.json` plus `index.json`; do not commit) |
| `--work-dir/tool-tmp` | Tool temporary files (Hayabusa timeline, etc.) |
| `--results-dir/per_file.json` | Metrics only: status, event-id set, Hayabusa counts, rule titles |
| `--results-dir/summary.json` | Wilson-scored aggregates |
| `--results-dir/run_manifest.json` | Git commit, tool pins, dataset pin, environment |

Each `per_file.json` entry also stores `evtx_header`: a bounded header-only record count used
as the benign-baseline event denominator (EvtxECmd `record_count` can be low when derived CSV
hits the byte limit). Contiguous chunks written past the header chunk count after a dirty log
are included in `record_count`; stale non-contiguous tail chunks stay in
`records_beyond_header`. The header reader sets `error` when the file holds fewer chunks than
the header lists or when no chunk headers are valid (scoring falls back to EvtxECmd counts).
Hayabusa `alert_counts_by_level` on truncated (`partial`) runs are still exact when supplemental
level reruns succeed; `top_rule_titles_medium_plus` prefers `medium_rule_title_counts` when the
runner stored medium-run rows, otherwise returned timeline rows (capped at `max_records`, default
1000), so baseline summaries include
`rule_titles_partial_files` and `top_rule_titles_complete` when any analyzed file had partial
Hayabusa rows. Re-scoring older `per_file.json` without `evtx_header` falls back to EvtxECmd
counts (`event_denominator_source`: `evtx_ecmd_fallback`).

The header count covers the chunks the file header lists, plus chunks past that count that
continue the log's record numbers (written after the header was last flushed). Other chunks
past the count can hold stale records from before the log wrapped; Hayabusa still scans them,
but they are left out of the denominator and reported as `records_beyond_header_excluded`, so
the alert rate can be slightly high. A few large logs dominate the denominator, and many baseline files are empty, so
the summary also reports `files_with_records`, a `per_source` breakdown, and the five
`largest_files`.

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
# Phase B: end-to-end validation (Stolen Szechuan Sauce)

Phase B runs the whole product: a fresh Claude session follows `deep-analysis` on triage
packages and its report is scored against
[`answer_keys/szechuan-case001.json`](answer_keys/szechuan-case001.json). Results and the
reading guide are in [`results/szechuan-case001/`](results/szechuan-case001/README.md).

1. Download `DC01-E01.zip` and `DESKTOP-E01.zip` from the
   [case page](https://dfirmadness.com/the-stolen-szechuan-sauce/) with a browser (the site
   refuses scripted downloads) and check the MD5 values it publishes. The images hold live
   malware: keep them in a folder your antivirus excludes, outside this repository.
2. Unpack the E01 segments and extract a triage package per host with
   [`e2e/extract_triage.py`](e2e/extract_triage.py) (`DC01.zip`, `DESKTOP.zip`). It needs
   `dissect.target`, which does not support Python 3.14 yet; use a separate Python
   3.11-3.13 virtual environment and run it with `python -I`. The script skips symbolic
   links, so a re-extraction lacks the six `Users/Default User` duplicates (a link to
   `Users/Default`) that the recorded packages carry. Write a `<zip>.sha256` sidecar per
   package (`sha256sum DC01.zip > DC01.zip.sha256`): the workflow verifies that sidecar.
   The recorded runs had only a `SHA256SUMS` file, which the sessions checked themselves
   while noting the sidecar as not observed.
3. Make a clean worktree of `main` (`git worktree add --detach <dir> main`) and delete its
   `validation/` folder, so the session cannot read the answer key or earlier results
   (the run script also disables file tools), and an MCP config with only `myirteam-core`, `ir-collect` and
   `artifact-forensic`, evidence roots set to the triage folder, and each server started
   directly with the MCP SDK v2 interpreter: `<python> -B core-mcp/server.py`,
   `ir-collect-mcp/server.py` and `artifact-forensic-mcp/server.py`. The recorded runs did
   this because `portable_mcp.py` then used `os.execv`, which on Windows loses the client's
   stdio pipe; the launcher now waits for the server instead, so either way works. The
   recorded runs also set `CLAUDE_CODE_GIT_BASH_PATH`, because the project's hooks were
   shell commands that failed in PowerShell; they now run without a shell.
4. Edit a copy of [`e2e/szechuan-prompt.txt`](e2e/szechuan-prompt.txt) if the packages
   are elsewhere (it names their paths), run [`e2e/run_e2e.sh`](e2e/run_e2e.sh) `1 3`,
   save each `result` as a report, and score
   it with `python validation/score_e2e.py --key ... --report ... --review ... --out ...`.
   Token matches only nominate items; record the reviewer's decision per item in a
   review file.

# ir-collect MCP server

A standalone, **AI-agent-agnostic** MCP server that wraps IR_Collect's *offline* analysis
engine (covering Windows IR_Collect cases and Linux/macOS UAC collections; not macOS
unified logs, disk images, or memory analysis) and exposes it as read-only MCP tools any
client can use (Claude Code, Codex, Cursor, MyIRTeam/AGY, ...). Full design: [`DESIGN.md`](DESIGN.md).

No AGY files or role system are required. Generic workflow and machine-readable
capability discovery are available in [`../AI_AGENT_GUIDE.md`](../AI_AGENT_GUIDE.md)
and [`../agent-manifest.json`](../agent-manifest.json).

**Read-only analysis tools:** `get_ircollect_info`, `analyze_artifact_folder`,
`analyze_triage_zip`, `ingest_analysis_report`, `correlate_hosts`, `expand_investigation_graph`.
**Gated live-collection tool (opt-in, off by default):** `collect_triage_package`.

Every tool returns the shared MyIRTeam Evidence Envelope
(`response_format="evidence_v1"`) by default. The historical response shape
(`response_format="legacy"`) is off by default and refused with
`LEGACY_RESPONSE_FORMAT_DISABLED` unless the operator sets
`MYIRTEAM_LEGACY_RESPONSE_FORMAT=on` until its removal. The envelope carries a snapshot ID, transport status, errors, limitations, and the
original IR_Collect provenance without turning Guided Hunt leads into verdicts.
Every engine-backed operation re-hashes `9SEC_EvidW.exe` immediately before use and
runs it only when the hash matches a pin. The default path uses the built-in pin; a
replacement `IRCOLLECT_EXE` needs `IRCOLLECT_EXPECTED_SHA256`, and without it the
operation is refused with `IRCOLLECT_PIN_MISSING`. A mismatch is refused with
`IRCOLLECT_PIN_MISMATCH`. `get_ircollect_info` only reports and never refuses.
The binding check is inside `run_ircollect`, the only function that launches the
engine: it hashes the executable through a handle it keeps open until the process
exits. On Windows that handle denies writers and deleters, so the binary cannot be
replaced between the check and the run. On other platforms the hash is taken
immediately before launch and a small race window remains.

## Requirements

- Python 3.11+ and the `mcp` package (`python -m pip install --require-hashes --only-binary=:all: -r requirements.lock.txt` from the project root).
- A separately installed `External Tools/IR_Collect/9SEC_EvidW.exe` (Windows / .NET Framework 4.5+), or an explicitly configured replacement with a SHA-256 pin. The executable is not included in the public source repository.

## Configuration (environment variables)

| Variable | Purpose | Example |
|---|---|---|
| `IRCOLLECT_EXE` | Optional replacement path; relative paths use project root | `External Tools/IR_Collect/9SEC_EvidW.exe` |
| `IRCOLLECT_EVIDENCE_ROOTS` | Allowlisted roots; relative paths use project root (`os.pathsep`-separated) | `evidence;cases` |
| `IRCOLLECT_WORK_DIR` | Scratch dir for copies + out.json | `%TEMP%\ir-collect-mcp` |
| `IRCOLLECT_EXPECTED_SHA256` | SHA-256 pin for the exe; required with a custom `IRCOLLECT_EXE` (the default path has a built-in pin) | `5c00...` |
| `IRCOLLECT_ANALYZE_TIMEOUT` | Subprocess timeout for analysis (seconds) | `300` |
| `IRCOLLECT_ALLOW_COLLECTION` | Opt-in gate for the live-collection tool (off unless truthy) | `1` |
| `IRCOLLECT_ALLOW_IN_PLACE` | Allows `work_on_copy=False`, which analyzes the source folder in place and may write derived CSVs into it (off unless truthy) | `1` |
| `IRCOLLECT_COLLECT_DIR` | Output dir for collected ZIPs; relative paths use project root | `collections` |
| `IRCOLLECT_COLLECT_TIMEOUT` | Subprocess timeout for collection (seconds) | `1800` |
| `IRCOLLECT_REQUIRE_ELICITATION` | Operator approval via MCP elicitation before live collection (on unless `0`/`false`) | `1` |
| `IRCOLLECT_MAX_ZIP_BYTES` | Maximum source ZIP or TAR size accepted by offline analysis | `8589934592` |
| `IRCOLLECT_MAX_ZIP_MEMBER_BYTES` | Maximum declared and streamed size of one ZIP or TAR member | `4294967296` |
| `IRCOLLECT_MAX_ZIP_TOTAL_BYTES` | Maximum total declared and streamed extraction size | `17179869184` |

Analysis tools **refuse every path** until `IRCOLLECT_EVIDENCE_ROOTS` is set — a safe default.

### Live collection (`collect_triage_package`) — gated, high-impact

Running `9SEC_EvidW.exe -c` is a **live-response** action: it reads live artifacts and
writes a triage ZIP **on the host** (not zero-footprint), takes minutes, and needs
elevation for full coverage ($MFT / registry hives / SRUM). It is **triple-gated** and
**never part of any default flow**:

1. **Deployment gate** — disabled unless `IRCOLLECT_ALLOW_COLLECTION=1` (absent in the
   shipped MyIRTeam config, so it is OFF there by default).
2. **Invocation gate** — the caller must pass `acknowledge_live_response=true`.
3. **Operator gate** — the server asks a human through MCP elicitation to approve and
   name the operator. Decline, cancel, a missing operator, or a client without
   elicitation support all refuse the call (fail closed). The approval is returned in
   `operator_approval` and recorded in the evidence ledger. Headless lab automation can
   opt out only with `IRCOLLECT_REQUIRE_ELICITATION=0`.

All gates must hold or the tool returns a clear error and does nothing. The result is
`DEGRADED` when IR_Collect exits with code 2 (failed steps) or 4 (coverage gaps), or times
out after writing the ZIP; `collection_coverage.json` in the ZIP lists each step. The tool carries
MCP annotations `readOnlyHint=false, destructiveHint=true`. To test the real path,
run it consciously from an elevated shell via `tests/e2e_collect_manual.py` (see its header).
Prefer analyzing an already-collected folder with `analyze_artifact_folder` instead.

## Register (any MCP client)

```json
{
  "mcpServers": {
    "ir-collect": {
      "command": "python",
      "args": ["-B", "-E", "portable_mcp.py", "ir-collect"],
      "env": {
        "PYTHONUTF8": "1",
        "PYTHONUNBUFFERED": "1",
        "IRCOLLECT_EVIDENCE_ROOTS": "evidence"
      }
    }
  }
}
```

Analysis tools **refuse every path** until `IRCOLLECT_EVIDENCE_ROOTS` is set — a safe default.

## Consumers

The server is **AI-agnostic** — the tool docstrings are the whole contract, so any MCP
client works with no project-specific setup:

- **Claude Code / Claude Desktop** — use the relative block above when the client starts from the project root, or import the output of `portable_setup.py`.
  Then: `get_ircollect_info()` → `analyze_artifact_folder("evidence\\host1")`.
- **Codex / Cursor** — register the same server in the client's MCP settings; all declared
  tools appear automatically (six read-only analysis tools plus one gated collection tool).
- **MyIRTeam / AGY** — already wired: `ir-collect` is registered in `.agents/mcp_config.json`
  alongside `local-forensic`; after separately obtaining an authorized build, `9SEC_EvidW.exe` is placed at `External Tools/IR_Collect/` and
  listed in `external_tools_manifest.json` (with SHA-256), and the `/deep-analysis <folder>`
  entry drives the `deep-artifact-analysis` skill. Set `IRCOLLECT_EVIDENCE_ROOTS` in that
  config to your evidence location before use.

All six analysis tools are read-only vs a live host and return provenance (`tool_version`,
`evidence_digest`). `analyze_triage_zip` takes a `.zip`, or a `.tar`, `.tar.gz`, or
`.tgz` such as a UAC collection from Linux or macOS. For a ZIP it preflights path
safety, symlinks, encryption, member count, size, and compression ratio, then streams
only validated members to its private work directory. A TAR is read once as a stream
under the same limits, with headers parsed by the server rather than Python's `tarfile`: a
pax or GNU long-name record is at most 64 KiB, each member's data is read only up to its
checked declared size, and every decompressed byte counts against a total cap, so an
oversized header or a gzip bomb is refused before it is buffered. A negative or malformed
size, a global pax header that would rename or resize members, a header failing its checksum, a truncated archive, a missing end-of-archive block, or more
than 8 extension headers before one member refuses the archive. Links, devices, FIFOs, and sparse files in a TAR are skipped and
counted (`skipped_members_by_kind`), never created; the stream is read to its end, so a
gzip CRC or length mismatch refuses the archive, and non-zero data after the
end-of-archive marker is reported in `trailing_data_warning`. Extraction work grows with
the compressed size, which `IRCOLLECT_MAX_ZIP_BYTES` bounds (gzip header fields are read
by Python's `gzip` and count toward that size only). Absolute and `..` member paths refuse the archive
in both formats. A member name Windows cannot store (`:` and other reserved characters,
bidi or zero-width characters, device names such as `aux`, a `~` before a digit, a
trailing dot or space) is encoded the way the engine's own archive intake encodes it
(`%XXXX` for the character, a `%005F` prefix for a device name). Each original folder gets
its own target folder, and a name colliding with another (by case, a repeated member, or a
file and a folder of one name) gets a `~dup-` suffix, so nothing overwrites or merges.
Renames are reported in `archive_extraction.renamed_members` with the original name as a
quoted, escaped string, which is evidence data, not a path.
When long paths were moved to `__longpath__`, the content of a single folder around the
collection is moved to the top, because the engine reads persistence and process links only
from there; `archive_extraction.removed_wrapper_folder` names that folder, and paths in the
result omit it. `uac_archive_entries.csv` in the extracted copy maps the moved files back.
The tool records the source archive SHA-256 before and
after (`source_zip_sha256_before` and `_after`, named for compatibility). Guided Hunt matches retain engine facts but are explicitly marked
`UNCONFIRMED` and as requiring correlation; they remain **leads, not verdicts**.

The engine builds facts only from IR_Collect output, UAC collections, and Windows
files under their original paths (KAPE, Velociraptor, CyLR, a manual copy). Any
other package gets an empty or sparse result. `analyze_artifact_folder` and `analyze_triage_zip` therefore return
`input_layout`, classified from file names only before the engine runs (for a ZIP,
from member names before extraction; for a TAR, from the member names read during
extraction) and returned with errors too:

- `ir_collect`: `system_info.txt` or `collection_coverage.json` covers the files.
- `uac`: `uac.log` covers the files.
- `mixed`: markers are present, but the subtrees listed in `unmarked_subtrees` carry
  none, for example a KAPE folder beside an IR_Collect case.
- `windows_tree`: no marker, but Windows files under their original paths, such as
  `Windows/System32/winevt/Logs/*.evtx`. The engine reads selected event logs, Prefetch,
  `$MFT`, and SRUM of one installation, and its load warnings name what it left out.
- `unrecognized`: neither.
- `undetermined`: the scan was truncated or failed, the archive could not be read, or a
  name too deep or long to classify was left out (`omitted_name_count`) and no marker was
  found.

A marker covers the files in its own folder and below; loose files in a folder above
the marked ones (a case README) are not counted as unmarked. The `deep-analysis`
workflow routes `unrecognized`, `undetermined`, and `mixed` input, any result without
facts, and an engine or extraction failure to `artifact-forensic` for its raw
artifacts, one input at a time. For `windows_tree` it keeps the engine result and
always continues there: Hayabusa on the event logs, then what the engine does not read.

For a UAC collection, the summary also carries `uac`:

- `collection_claims`: UAC version, operating system, architecture, host name, profile,
  and collection start and end, as the collection's own `uac.log` states them. The host
  wrote that file, so these are claims, not verified facts.
- `parse_coverage`: how many files became engine facts (`normalized_source_count`), are of
  a type an engine parser reads (`parser_eligible_count`), or were only indexed by name,
  size, and hash (`raw_only_count`), plus the file count and size.
- `not_parsed_by_engine`: content the pinned engine indexes without parsing (systemd
  journal entries outside its identifier and priority allowlist, compressed journal field
  values, binary lastlog, macOS unified logs, FSEvents, TCC, KnowledgeC, browser history). Findings cannot come from these, so their absence is a
  coverage limitation, not evidence of absence.

For a Windows case, an engine that reads OS information adds `windows_host`. Engine
v0.32.0 and later, including the current pin, do this; with an older engine it is null. The block
is optional: an ingested report may carry one or not.

- `source`: `tree_registry` (read from the SOFTWARE and SYSTEM hives of an analyzed
  folder or archive) or `live_registry` (written into `system_info.txt` by the
  IR_Collect collector at collection time). Any other value drops the block with a
  shape warning.
- `claims_basis`: starts with "Unverified claims and notes" and says where they came
  from. It comes before `claims`, so a response cut to its size budget keeps it. For
  `ingest_analysis_report` it says the values are the report's own claims, whatever
  `source` the report names.
- `claims`:
  - computer name, product name, display version, edition, installation type;
  - build and UBR, install time, architecture;
  - time zone and active time bias in minutes;
  - last shutdown (trees only).
  Text is cut to 128 characters. Control, format (bidi, zero-width), line and
  paragraph separator, private-use, and unassigned characters are replaced with
  U+FFFD. The build must be 1 to 6 digits and the two times must be `YYYY-MM-DDTHH:MM:SSZ`.
  Values of another type, shape, or range are dropped with a shape warning.
- `notes`: up to 16 notes, under the same label: rejected values, and that Windows 11
  still says "Windows 10" in `product_name` (on a Windows client, build 22000 or later
  is Windows 11).

An ingested `uac` block is labelled in the same way: its `collection_claims_basis` says
the claims come from the report, not from a `uac.log` read in this session.

## Code layout

| Location | Contents |
|---|---|
| `server.py` | MCP tool layer, `load_config`/`CONFIG`, the built-in SHA-256 pin, every function that runs IR_Collect (`run_ircollect` and its callers), and the live-collection gates and operator approval (`collect_triage_package_*`, elicitation, `is_admin`) |
| `ir_collect/limits.py` | Schema versions, size/count/time limits |
| `ir_collect/config.py` | `Config`, default IR_Collect location, path resolution |
| `ir_collect/common.py` | Time, hashing, decoding, JSON reading, evidence IDs, PE version |
| `ir_collect/workspace.py` | Evidence-root checks and safe copy/ZIP extraction into work folders |
| `ir_collect/integrity.py` | IR_Collect integrity and tool info |
| `ir_collect/shaping.py` | Bounded shaping of summary/correlation/graph output and report ingest |
| `ir_collect/layout.py` | Name-based `input_layout` classification of folders and ZIP member names (IR_Collect, UAC, Windows tree, mixed, unrecognized) |

`server.py` re-exports these names. Only `CONFIG` and `run_ircollect` are meant to be replaced at runtime; patch other names in their `ir_collect.*` module. The collection gates intentionally stay in `server.py` next to the gated tool so the safety path reads in one place.

## Tests

```powershell
python ir-collect-mcp/tests/test_ircollect_helpers.py     # helper unit tests (no exe)
python ir-collect-mcp/tests/test_ircollect_shaping.py     # report shaping and ingest tests (no exe)
python ir-collect-mcp/tests/e2e_sample_case.py            # installed tool E2E; SKIP when absent
```

When the separately installed executable is available, the end-to-end test drives the pinned `9SEC_EvidW.exe` over an anonymous
synthetic folder and ZIP. When the optional richer fixture exists at
`ir-collect-mcp/tests/fixtures/sample-case/`, it additionally asserts Guided Hunt,
cross-host correlation, and graph drift guards. Override it with `IRCOLLECT_SAMPLE_CASE`;
override the executable with `IRCOLLECT_EXE` only when intentionally testing a
separately pinned build.

## Notes

- Read-only vs a live host; never collects. Guided Hunt matches are **leads, not verdicts**.
- 9SEC_EvidW.exe is a WinForms *winexe* — its stdout is unreliable headless, so the server
  always reads the out.json file, never stdout.
- `-analyze` writes derived CSVs into the folder, so `analyze_artifact_folder` copies the
  folder first (`work_on_copy=True`) with symlink/junction rejection and never mutates
  the original evidence.
- A nonzero `fact_count` with empty source/entity count maps is reported as
  `coverage_reporting=UNAVAILABLE`, not as evidence that the artifacts were absent.

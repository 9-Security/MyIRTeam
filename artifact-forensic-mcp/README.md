# artifact-forensic MCP

English | [繁體中文](README.zh-TW.md)

> This English version is authoritative. Update both versions together
> (`tests/test_translations.py` checks that they agree).

`artifact-forensic` is an agent-neutral, read-only server for offline Windows
artifact analysis (Windows parsers only; not for Linux/macOS UAC collections).
It wraps Hayabusa, capa, YARA-X, and five EZ Tools parsers; it accepts
only allowlisted evidence and rule paths, never executes samples, offers no live
analysis, and never updates rules or parser maps.

## Tools

- `get_artifact_forensic_info`: checks executable versions, SHA-256 hashes, the rule packaging, and the safety limits.
- `inventory_evidence_path`: inventories an allowlisted file / folder within a file-count and hashed-byte budget, and tags each file with name-based candidate artifact types. Per-type `PRESENT` / `NOT_OBSERVED` / `NOT_DETERMINED` coverage counts every discovered file, and the bounded list puts artifact candidates first, then executables.
- `inventory_archive_members`: inventories the members of an allowlisted ZIP without extracting content: size, CRC, compression ratio, candidate artifact type, and the counts of `PRESENT` / `NOT_OBSERVED`, parseable, and blocked members.
- `verify_sha256_manifest`: verifies a `.sha256` sidecar or a sha256sum manifest; every target must stay inside the evidence roots.
- `inspect_binary_file`: without executing the file, returns the format, MD5 / SHA-1 / SHA-256, entropy, PE header / sections / overlay, and bounded ASCII / UTF-16 strings.
- `parse_windows_artifact_with_eztools`: by `artifact_type`, uses EvtxECmd (EVTX), PECmd (Prefetch), AmcacheParser, RECmd (Registry), or MFTECmd (MFT / USN) and returns bounded CSV facts. Registry hives and `Amcache.hve` are parsed from a private copy (under a fixed neutral name) together with any vetted same-directory `.LOG1/.LOG2` files (case-insensitive match; plain regular, non-empty, non-link, non-hard-link files within the file-size cap, verified by SHA-256; empty logs are ignored without warning). When vetted logs are copied, RECmd and AmcacheParser run without `--nl` (`registry_transaction_logs_requested` is true) and fall back to the hive copy alone with `--nl` (`DEGRADED`) only if the first run prints the exact bad-signature line in its anchored preamble or writes no CSV; never after a timeout, output limit, or blocked output. `registry_transaction_logs_applied` confirms replay from the anchored parser preamble, requiring both the complete copied-log name summary and a positive per-log entry count, `registry_hive_dirty` says whether the hive header's two sequence numbers differ, `provenance.analyzed_copy_sha256` hashes the private hive copy, and `input.transaction_logs` / `provenance.transaction_logs` record each log's path, size, and SHA-256. A dirty hive without confirmed replay is `DEGRADED` with a warning, because rows may miss the most recent writes.
- `parse_archive_member_with_eztools`: streams exactly one named ZIP member to an internal temporary copy and, after Zip-Slip / symlink / encryption / duplicate-name / size / compression-ratio checks, hands it to the same EZ Tools. For Registry and `Amcache.hve`, the hive's `.LOG1/.LOG2` from the same directory, with the same hive name, can be added explicitly via `companion_member_paths`; non-empty vetted companions are passed without `--nl` (empty companions are ignored) and fall back to the hive copy alone with `--nl` (`DEGRADED`) only if the first run prints the bad-signature line in its anchored preamble or writes no CSV; never after timeout, output limit, or blocked output. `registry_transaction_logs_applied` reports whether replay was confirmed from parser output, `input.transaction_logs` / `provenance.transaction_logs` list only the logs passed to the parser, `provenance.analyzed_copy_sha256` hashes the private hive copy, and a dirty hive without confirmed replay is `DEGRADED` with a warning. Cleanup of every copy is attempted before returning (with a warning if cleanup cannot finish), and the source ZIP's SHA-256 is compared before and after.
- `inspect_archive_member_binary`: runs the bounded binary / PE / strings checks on a temporary copy of one safe ZIP member.
- `analyze_evtx_archive_member_with_hayabusa`: produces bounded Hayabusa leads from a temporary copy of one safe EVTX member (same Hayabusa `-A` / `--enable-all-rules` behavior as `analyze_evtx_with_hayabusa`).
- `analyze_archive_member_with_capa`, `scan_archive_member_with_yara`: run capa or allowlisted YARA static corroboration on a temporary copy of one safe file member.
- `analyze_evtx_with_hayabusa`: outputs a bounded JSONL timeline / rule matches; loads all rules regardless of the channels Hayabusa detects in the file (`-A`), while noisy, deprecated, and unsupported rules stay disabled; the results are investigation leads, not malware verdicts. `rule_title_counts` counts every matching row per rule title and level, so a burst of low-level failed logons shows even when only a few rows are returned. It lists the 50 busiest titles plus high and critical titles within a size cap; `rule_title_count_complete` and `severe_rule_titles_complete` are false when titles are left out.
- Every parser and inventory tool narrows with `contains_any` / `fields` (ZIP inventory: `name_contains_any` / `candidate_type`; folder inventory: `name_contains_any`) and pages with `record_offset` / `member_offset` / `file_offset`. A response is also trimmed to about 40,000 characters of rows (`max_response_list_chars`), and long strings in a row are shortened, so the client can read it in place; `next_record_offset` / `next_member_offset` / `next_file_offset` then point at the first row left out.
- `analyze_file_with_capa`: identifies a single file's static capabilities, omitting the huge match tree but keeping ATT&CK / MBC / namespace and provenance.
- `scan_file_with_yara`: scans a single file with allowlisted YARA rules; `backend="auto"` prefers a verified YARA-X and otherwise uses the pinned classic YARA.

All tools default to `response_format="evidence_v1"`. `response_format="legacy"`
is off by default and serves only as temporary compatibility for old clients
when the operator sets `MYIRTEAM_LEGACY_RESPONSE_FORMAT=on`.

For standalone EZ Tools and ZIP-member tools, `private_cleanup_complete` appears in returned data after private directories exist. It covers the hive-copy, parser-output, and ZIP-extraction directories used by the call. `false` means a private copy may remain; a warning names the copy without exposing its path. The field is absent on validation errors returned before any private directory exists. Copies are deleted only when cleanup succeeds.

## Required configuration

```text
ARTIFACT_EVIDENCE_ROOTS=evidence
YARA_RULE_ROOTS=yara-rules
```

Every locally installed analyzer is loaded from a stable path under the project
root with a built-in SHA-256 pin; the public source repository contains none of
these third-party executables. The configuration that `portable_setup.py`
generates carries the pins as an extra deployment check. For installation see
[`../External Tools/README.md`](../External%20Tools/README.md). Set the matching
`*_EXE` and `*_EXPECTED_SHA256` overrides together, and only when deliberately
replacing a pinned tool.

`artifact_type` values for `parse_windows_artifact_with_eztools`:

- `evtx`: a single `.evtx`; outputs normalized event rows.
- `prefetch`: a single `.pf`; outputs fields such as run count, last run times, and referenced files.
- `amcache`: a single `Amcache.hve`.
- `registry`: a single hive; only fixed, verified RECmd profiles can be chosen.
- `ntfs`: a `$MFT`, `$J`, `$Boot`, `$SDS`, or `$I30` artifact supported by MFTECmd.

`ARTIFACT_EVIDENCE_ROOTS` and `YARA_RULE_ROOTS` accept several roots separated by
the operating system's path separator. Without the matching allowlist, analysis
is always refused. `ARTIFACT_WORK_DIR`, `HAYABUSA_TIMEOUT`,
`STATIC_ANALYSIS_TIMEOUT`, `ARTIFACT_MAX_FILE_BYTES`, `ARTIFACT_MAX_ARCHIVE_BYTES`,
and `ARTIFACT_MAX_ARCHIVE_MEMBER_BYTES` control the work directory, timeouts, and
file limits; cleanup of each run's member copies and derived output is attempted before
returning.

`ARTIFACT_WORK_DIR` holds temporary per-run copies and derived outputs, so keep
enough free scratch space for a Registry hive or `Amcache.hve` plus up to two
transaction logs (and, for ZIP members, the extracted member and selected
companions before creating the private hive copy) as well as derived CSV output.
On POSIX, per-run private directories and copied files are created owner-only
(`0o700` and `0o600`); on Windows, ACLs are inherited from `ARTIFACT_WORK_DIR`,
so configure `ARTIFACT_WORK_DIR` so that it is not readable by other users.
Opened Windows handles must resolve within the evidence roots (and logs beside the
hive). POSIX verifies descriptor device/inode against `lstat`; replacement of
ancestor directories during a run is not fully prevented.

**Antivirus on the analysis host.** EZ Tools and Hayabusa write what an attacker logged,
such as PowerShell scripts, to a file in the work directory. The antivirus can take that
file away. The result then has `output_blocked` with each file and its state (`locked` or
`removed`), and affected files are not reported as completely read. Treat the artifact as a priority lead: it
probably holds malicious text. The source evidence is not affected. To read it, set
`ARTIFACT_WORK_DIR` to an empty folder that is used for nothing else, and exclude only that
folder from real-time scanning, on a dedicated analysis host. The server never changes
antivirus settings.

An expected output never observed on disk has state `missing`: its cause is unknown,
antivirus is only one possibility, and the operator should check its history. A zero
exit code alone does not establish antivirus interference. The result is incomplete,
never evidence of absence; readable CSV outputs are retained when another disappears.

The pinned `yr.exe` is currently YARA-X 1.19.0. To update it later, download the
Windows x64 ZIP from [VirusTotal/yara-x releases](https://github.com/VirusTotal/yara-x/releases),
update the version / hash in `External Tools/external_tools_manifest.json` (the
single source) and the `BUNDLED_*` fallback constants in `server.py`, then run
`python portable_setup.py --write-reference` to regenerate the MCP
configuration. Classic YARA can be chosen as a fallback with `YARA_EXE` and
`YARA_EXPECTED_SHA256`; a backend without a pinned hash is never selected.

Hayabusa, capa, YARA, and YARA-X are licensed by their own projects; this
directory only provides a constrained MCP integration layer.

## Code layout

| Location | Contents |
|---|---|
| `server.py` | The MCP tool layer, `load_config` / `CONFIG`, the built-in SHA-256 pins (`BUNDLED_*`), RECmd profiles, and every function that runs an external analyzer (`run_hayabusa`, `run_static_tool`, and their callers) |
| `artifact_forensic/limits.py` | Size, count, and timeout limits and shared regexes |
| `artifact_forensic/config.py` | `Config`, default tool locations, path resolution from the project root |
| `artifact_forensic/common.py` | Time, output decoding, bounded text, and JSONL / CSV reading |
| `artifact_forensic/paths.py` | Evidence root allowlist, ZIP members, and argument validation |
| `artifact_forensic/binary.py` | Hashes, entropy, format detection, PE structure, strings |
| `artifact_forensic/hash_manifest.py` | SHA-256 sidecar / manifest verification |
| `artifact_forensic/integrity.py` | Analyzer integrity, version probing, YARA backend selection |
| `artifact_forensic/inventory.py` | Evidence folder and ZIP inventory |
| `artifact_forensic/archive.py` | Bounded ZIP member extraction and isolated-copy analysis |
| `artifact_forensic/hive_text.py` | Bounded private-path redaction for diagnostic metadata |
| `artifact_forensic/eztools.py` | EZ Tools descriptors, CLI arguments, CSV source-path rewrites, warnings, response building, and private-path sanitization |
| `artifact_forensic/hive_copy.py` | Private hive copies, POSIX permissions, final-path checks, transaction-log vetting, verified cleanup, replay confirmation, and dirty-hive warnings |
| `artifact_forensic/shaping.py` | capa / YARA-X output shaping |

`server.py` re-exports the submodule names for compatibility; when tests or
operations need to replace runtime state (for example `CONFIG` or
`run_static_tool`), those names deliberately stay in `server.py`. Put new
functions that run external programs or read `CONFIG` in `server.py`.

## Verification

```powershell
python -B tests\test_artifact_helpers.py
python -B tests\e2e_static_tools.py
```

The second test scans harmless fixed strings and ZIP members in `tests/fixtures`
with the locally installed, pinned `yr.exe`, and builds an anonymous, minimal
NTFS FILE record ZIP on the fly to verify that `MFT_Dump.bin` reaches MFTECmd
through a safe member copy; when the tools are not installed it reports `SKIP`,
and it never reads user evidence or executes samples.

Windows final-path verification fails closed on volumes without a drive letter or providers where `GetFinalPathNameByHandleW` fails. The work directory must not be readable by other users; Windows ACLs are inherited. A hive whose private-copy hash differs from the pre-copy source hash is rejected. Cleanup status includes nested hive and CSV directories.

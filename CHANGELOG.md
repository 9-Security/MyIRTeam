# Changelog

Notable changes to MyIRTeam. The version is the core contract version
(`project.core_version` in `agent-manifest.json`); it follows
[Semantic Versioning](https://semver.org/): a security or bug fix is a patch
change, a new tool, workflow, or field is a minor change, and a removed or
incompatible tool, workflow, or schema field is a major change. See
[Choosing the version number](CONTRIBUTING.md#choosing-the-version-number).

Changes to the standalone ledger package are listed in
[`packages/mcp-evidence-ledger/CHANGELOG.md`](packages/mcp-evidence-ledger/CHANGELOG.md).

## Unreleased

### Changed

- The hash-locked dependencies are updated: the MCP SDK (`mcp` and `mcp-types`) 2.4.1,
  sse-starlette 5.0.1, starlette 1.11.2, uvicorn 0.58.0, opentelemetry-api 1.46.2, and the
  development tools mypy 2.5.0 and ruff 0.17.8. Dependabot now updates `mcp` and `mcp-types`
  together.

### Fixed

- On Linux, the folder entries of ZIPs named with backslashes, as in IR_Collect collection ZIPs
  up to v0.33.0 (`JumpLists\`), were read as empty files, so `analyze_triage_zip` put the files
  of such a folder under a `~dup-` copy of it. ZIP extraction and layout detection in ir-collect,
  and the member inventory and member selection in artifact-forensic, now read member names and
  folder entries the same way on every OS, with the engine's rule, and still refuse traversal,
  absolute, drive, and UNC names. A name taken from a Unicode Path extra field keeps its
  backslashes. A member whose name ends with a backslash and has content is a file (before, on
  Windows, its content was skipped); artifact-forensic lists it as unsafe and cannot select it.

## 1.14.0 — 2026-12-31

The pinned engine is now Evidence-Workbench v0.33.0. Shortcuts and Jump Lists from a live
collection now become facts like those from a folder or ZIP, offline registries add USB storage,
ReadyBoost, and SetupAPI install records, and an elevated collection's output can be opened only
by administrators. Tools, workflows, and schemas are unchanged.

### Security

- An elevated live collection's output folder, ZIP, and `.sha256` are now readable only by
  SYSTEM and Administrators from the moment they are created, and the collector no longer
  follows links when it copies browser databases, Jump Lists, Prefetch, SRUM fallbacks, or
  hashes recently changed files (GHSA-c276-mp3g-c3hp; MyIRTeam 1.13.0 and earlier bundle the
  affected engine). After an elevated collection, copy the ZIP out from an elevated prompt.

### Changed

- The pinned IR_Collect engine is now Evidence-Workbench v0.33.0 (`9SEC_EvidW.exe` SHA-256
  `eb8e55cc…9b4180`). It adds:
  - `RecentFiles` facts from live-collected shortcuts and tree-parsed Jump List facts from
    live-collected Jump Lists, so `GH-USB-001` also applies to `collect_triage_package` output;
  - `UsbDevice`, `EMDMgmt` (ReadyBoost), and SetupAPI `DeviceInstallStarted` facts from offline
    `SYSTEM`/`SOFTWARE` hives and `setupapi.dev.log`, and `GH-USB-001` summaries that add the
    ReadyBoost time, the matching device, and its first install time;
  - old-format Amcache (Windows 8 / Server 2012 / Windows 10 before 1709) and shortcut shell
    item paths (`IdListPath`);
  - a fix for Windows 10/11 Jump Lists, which lost every entry after the first one with a
    property store (on one test host 160 entries gave 40);
  - private permissions on its temporary folders, with a warning when TEMP itself can be
    replaced by another account.

  Existing engine caches rebuild their facts once. See the engine's release notes for its known
  limits.

### Upgrade notes

- Replace `External Tools/IR_Collect/9SEC_EvidW.exe` (and `usb-collect/9SEC_EvidW.exe` on a
  USB kit) with the v0.33.0 release, for example with
  `python bootstrap_tools.py --install ir_collect --accept-licenses --force`, then rerun
  `python portable_setup.py` to regenerate the MCP configs and reload the MCP client.

## 1.13.0 — 2026-12-26

The pinned engine is now Evidence-Workbench v0.32.0. Folders and ZIPs from KAPE, Velociraptor,
CyLR, or a manual copy give much more Windows evidence, without administrator rights, and two new
Guided Hunt leads cover removable media and anti-forensic tools. Summaries can carry a
`windows_host` block. Tools and workflows are unchanged; the new summary field is optional.

### Added

- `analyze_artifact_folder`, `analyze_triage_zip`, and `ingest_analysis_report` summaries
  carry the engine's `windows_host` block when the engine provides it (engine v0.32.0 and
  later):
  - Windows OS version, build, computer name, time zone, install and last shutdown time,
    read from the registry of an analyzed tree or recorded by the collector.
  - The values are labelled as unverified claims, with types, formats, and ranges
    checked and text bounded.
  - With an older engine the field is null. For `ingest_analysis_report` the label says
    the values are the report's own claims.

### Changed

- The pinned IR_Collect engine is now Evidence-Workbench v0.32.0 (`9SEC_EvidW.exe` SHA-256
  `196b0f70…5a2b80`). For an analyzed Windows folder or archive it adds:
  - a built-in read-only registry reader: Run keys, Winlogon, services, UserAssist, ShellBags,
    SAM local accounts (never password data), Amcache, and ShimCache, without elevation and
    with transaction logs replayed in memory;
  - shortcut (`.lnk`), Jump List, scheduled task, and USN journal facts, and recovery of a dirty
    SRUM database on a private copy;
  - the Guided Hunt leads `GH-USB-001` (files opened from removable, optical, or non-system
    volumes) and `GH-ANTIFOR-001` (wiping, cleaning, or timestamp tools and destructive
    commands);
  - temporary folders deleted relative to pinned handles.

  On the NIST CFReDS Data Leakage case, a non-elevated analysis went from 82,462 to 201,611
  facts. Existing engine caches rebuild their facts once. See the engine's release notes for its
  known limits.
- An ingested report's `uac` block is no longer labelled as read by the engine from
  `uac.log`; its `collection_claims_basis` now says the claims come from the report.
- Summary claims (`uac`, `windows_host`) are cut to their length before hidden
  characters are replaced. Line and paragraph separators, private-use, and unassigned
  characters are now replaced too.

### Fixed

- `list_open_handles` reported `FAILED` when Handle found nothing. The result is now `SUCCESS`
  with the limitation `NO_MATCHING_HANDLES`, because Handle gives the same answer for a process
  that does not exist or that it cannot open.
- `list_open_handles` with a name stopped after 180 seconds. Without administrator rights, Handle
  waits about one second for each pipe that a process is reading from, so a host with many shells
  and MCP servers could reach that limit. The limit is now 600 seconds, and the tool description
  says that a PID is fast.
- `list_open_handles` with a path missed a file that a process had opened through a short 8.3
  name, such as `C:\Users\LONGNA~1\...`. This is the normal form of `%TEMP%` for a user name of
  more than eight characters. Both forms are now found, by comparing text only: the server does
  not open the paths.
- The description of `list_open_handles` said that the target can be a process name. Handle
  compares the target with the names of open objects, such as file paths.

### Upgrade notes

- Replace `External Tools/IR_Collect/9SEC_EvidW.exe` (and `usb-collect/9SEC_EvidW.exe` on a
  USB kit) with the v0.32.0 release, for example with
  `python bootstrap_tools.py --install ir_collect --accept-licenses --force`, then rerun
  `python portable_setup.py` to regenerate the MCP configs and reload the MCP client.

## 1.12.1 — 2026-12-20

A security fix: engine v0.31.1 no longer stalls on a crafted Jump List file. **Upgrade is
recommended**, above all for live collections. Tools, workflows, and formats are unchanged.

### Security

- The pinned IR_Collect engine is now Evidence-Workbench v0.31.1 (`9SEC_EvidW.exe` SHA-256
  `b1c17ddd…da0bcf`). A crafted or damaged Jump List file in a user profile could stall a live
  collection with engine v0.25.2 to v0.31.0: the scan needed time that grew with the square of the
  file size. The problem delays or blocks a collection; it does not expose data or run code.

### Changed

- The hash-locked dependencies are updated: uvicorn 0.57.0, sse-starlette 4.0.1, and idna 3.22.
  The servers use stdio, so the incompatible changes of sse-starlette 4 do not affect them.

### Fixed

- `VALIDATION.md` said that the fixes for the limits found in phase B were not released yet.
- The 1.12.0 entry below now credits the outside contributors of two of its fixes.

### Upgrade notes

- Replace `External Tools/IR_Collect/9SEC_EvidW.exe` (and `usb-collect/9SEC_EvidW.exe` on a
  USB kit) with the v0.31.1 release, for example with
  `python bootstrap_tools.py --install ir_collect --accept-licenses --force`, then rerun
  `python portable_setup.py` to regenerate the MCP configs and reload the MCP client.

## 1.12.0 — 2026-12-19

Registry analysis no longer touches the evidence folder and says when recent changes are
missing, and engine v0.31.0 finds more on Windows hosts. **Upgrade is recommended:** earlier
versions could return old Registry rows as complete, or report an incomplete live collection as
a success. Tools, workflows, and input formats are unchanged; some results that were `SUCCESS`
are now `DEGRADED`.

### Security

- `parse_windows_artifact_with_eztools` and `parse_archive_member_with_eztools` now parse
  Registry hives and `Amcache.hve` from private copies (under fixed neutral names
  `hive.dat` / `Amcache.hve`, with owner-only `0o700`/`0o600` modes on POSIX and verified
  cleanup retries) instead of pointing RECmd or AmcacheParser at the evidence folder. Opened
  hive and log handles are verified against configured evidence roots (and the hive directory
  for logs) via Windows `GetFinalPathNameByHandleW` or POSIX `fstat`/`lstat` identity checks.
  Same-directory `<hive>.LOG1` and `<hive>.LOG2` files are matched case-insensitively without
  following links, vetted (regular file, no symlink, junction, or other reparse point, not a
  hard link, non-empty, within the file-size cap, and unambiguous by case), copied under exact
  neutral `.LOG1`/`.LOG2` names, and SHA-256 verified before copying, after copying, and after
  analysis. Parser source-path columns (such as RECmd's `HivePath`) are rewritten back to the
  original evidence path (or `<zip>::<member>`) before `contains_any` filtering and paging, and
  private work-directory paths are scrubbed and bounded across errors, warnings, notes, and
  details. A malformed transaction log beside a hive can no longer hide the hive's rows or trick
  the parser into following a link: if a run with logs produces no CSV or prints the exact
  bad-signature line in its anchored preamble (and did not time out, hit the output limit, or encounter blocked output), the server removes the first
  run's CSV directory, deletes the copied logs, retries once on the hive copy alone with `--nl`,
  and returns `DEGRADED` with the fallback rows and a warning. Replay confirmation matches exact
  preamble output with the complete copied-log summary and a positive per-log count and is reported in
  `registry_transaction_logs_applied` (both top-level and in `provenance`), the parsed private
  copy hash is recorded in `provenance.analyzed_copy_sha256`, and each vetted log given to the
  parser is recorded with its original path, size, and SHA-256 in `input.transaction_logs` and
  `provenance.transaction_logs` (including on ZIP responses with `<zip>::<member>` paths).

- Cleanup reporting: `private_cleanup_complete` appears in returned data for
  standalone EZ Tools and ZIP-member tools after private directories exist. It
  covers hive copies, parser output, and ZIP extraction. `false` means a private
  copy may remain; a warning names it without its path. Validation errors before
  any private directory exists omit the field. Deletion is conditional on cleanup
  succeeding; post-analysis hash errors retain nested cleanup failures.

- Windows final-path checks fail closed on volumes without drive letters or providers where
  `GetFinalPathNameByHandleW` fails. Work directories must not be readable by other users;
  Windows ACLs are inherited. Copy-time hive hash changes now return an error. Cleanup
  checks the root after child disappearance and includes nested directories in ZIP notes.
  CSV source paths support extended drive/UNC spellings. Diagnostics are bounded before
  redaction, with details limited to 4000 characters.

### Changed

- The pinned IR_Collect engine is now Evidence-Workbench v0.31.0 (`9SEC_EvidW.exe` SHA-256
  `5330ab8b…0e7bdd`). It adds four Guided Hunt rules for Windows: an unsigned module that a signed
  program loaded from a user-writable folder (`GH-MODULE-SIDELOAD-001`), a connection to a private
  address on an uncommon port (`GH-NET-PRIVPORT-001`), a hidden Run target (`GH-AUTORUN-002`), and
  a program with the name of a security product but not the signature of its vendor
  (`GH-SECPRODUCT-001`). Their accuracy has not been measured on unseen data.
- New IR_Collect collections contain the modules that each process loaded, and their network
  connections become facts. Important events that a collected CSV lacks are added from the EVTX
  file.
- The tested Autoruns pin is now 14.31, the version that Microsoft serves, so a new installation
  accepts it.

### Fixed

- An elevated live collection could not copy the locked `Amcache.hve` on current Windows, and
  ended with exit code 2. The engine now reads it directly from the volume.
- The engine returned one placeholder row instead of the ShimCache of Windows 7, Vista, and
  Server 2008/2008 R2.
- `list_open_handles` run without administrator rights returned only a few handles with status
  `SUCCESS` and no hint that the rest was missing. These results now carry the limitation
  `NOT_ELEVATED`.
- `parse_windows_artifact_with_eztools` and `parse_archive_member_with_eztools` read a dirty
  Registry hive or `Amcache.hve` without confirmed transaction-log replay and returned the
  older rows with status `SUCCESS`. The result is now `DEGRADED` with a warning whenever
  `registry_hive_dirty` is true and `registry_transaction_logs_applied` is not true, noting
  whether logs were missing, skipped, or not confirmed applied and that rows may miss the
  most recent writes. Found and first fixed by Refrain4, digitalisx, rlo-lo, Ryu-jae-kwong, and
  ParkJeongKyun ([#80](https://github.com/9-Security/MyIRTeam/pull/80)).
- `parse_windows_artifact_with_eztools` now catches `OSError` when hashing the source artifact
  before parsing and returns a structured error instead of letting the exception escape.
- `collect_triage_package` returned `SUCCESS` for any run that left a ZIP, even when
  IR_Collect reported failed steps (exit code 2) or coverage gaps (exit code 4), or timed out.
  The result is now `DEGRADED` with a note on why the ZIP may be incomplete. Contributed by
  Refrain4, digitalisx, rlo-lo, Ryu-jae-kwong, and ParkJeongKyun
  ([#85](https://github.com/9-Security/MyIRTeam/pull/85)).

### Upgrade notes

- Replace `External Tools/IR_Collect/9SEC_EvidW.exe` (and `usb-collect/9SEC_EvidW.exe` on a
  USB kit) with the v0.31.0 release, for example with
  `python bootstrap_tools.py --install ir_collect --accept-licenses --force`, then rerun
  `python portable_setup.py` to regenerate the MCP configs and reload the MCP client.
- If `AUTORUNSC_EXPECTED_SHA256` was set only to accept Autoruns 14.31, it is no longer needed.

## 1.11.0 — 2026-12-14

Live triage of a Windows host works again, and packages of KAPE, Velociraptor, and CyLR can be
analyzed directly. **Upgrade is recommended:** earlier versions showed empty lists for a live
host as if nothing was found.

### Added

- `input_layout.kind` has a new value, `windows_tree`, for Windows files under their original
  paths, as KAPE, Velociraptor, CyLR, or a manual copy leave them. Such a package was
  `unrecognized` before and got no engine facts. `deep-analysis` now keeps its engine result
  (facts, Guided Hunt, correlation) and always continues in `artifact-forensic`: Hayabusa on
  the event logs, then what the engine does not read, such as registry hives, Amcache,
  scheduled tasks, and other installations.
  Tested with a real public KAPE package; Velociraptor and CyLR only by their path formats.
- `local-forensic/read_live_snapshot` reads the rows that a large live result left out.

### Changed

- The pinned IR_Collect engine is now Evidence-Workbench v0.30.0 (`9SEC_EvidW.exe` SHA-256
  `c430cd0f…bb209ed`). It reads the packages above. It reads one Windows installation per
  input and names other hosts, drives, shadow copies, and unread event logs in load warnings.

### Fixed

- **Live triage of a Windows host missed most of its evidence in every earlier version.** With
  Windows PowerShell 5.1, `list_services`, `list_scheduled_tasks`, `list_running_processes`, and
  `build_process_tree_snapshot` returned 0 rows with status `SUCCESS` when no filter was given,
  and 0 rows for more than one filter. `collect_event_log_events` and `collect_ir_event_bundle`
  always failed. Run an earlier live investigation again; its empty
  lists are not evidence of absence. Offline evidence was not affected.
- Large live results did not reach the AI, because MCP clients refuse them: an event bundle could
  have 3 MB. A response over 40,000 characters now returns its first rows, and
  `read_live_snapshot` reads the rest of the same collection, with an optional text filter.
  Events are sorted newest first and have `event_id_counts`.
- The event tools accept the full name of a supported log, not only its short name.
- An event log that the account may not read, such as `Security` without elevation, was reported
  as "no matching events". It is now a failed query that asks for elevation.
- Without elevation, Windows leaves out part of the scheduled tasks, the DNS cache, and other rows
  without an error. These results now carry the limitation `NOT_ELEVATED`.
- Live lists report `total_count` and `truncated`. One failed WMI or context query no longer
  hides the results of the others; it is listed in `errors` and degrades the envelope.
- An IR_Collect exit code other than 0 and engine load warnings now degrade the envelope. They
  were easy to miss in the data.
- `analyze_artifact_folder` skipped folders that it could not read. It now stops and names them.
- A KAPE or Velociraptor tree next to IR_Collect or UAC files was not reported; `input_layout`
  is now `mixed`.
- `deep-analysis` ran Hayabusa on an event log of a `windows_tree` only after EZ Tools could
  parse it. The two are independent now.
- Engine v0.29.0 and earlier read event log and other times without a zone in the zone of the
  analysis machine, so the timeline and cross-host correlation were shifted for hosts in other
  zones. They use the zone of the examined host now, and a load warning says when it is unknown.
- Guided Hunt rules for Windows no longer rate normal activity, such as Remote Desktop logons
  and administrative shares, as High. Services that write to a named pipe are a High lead now.
- Linux `auth.log` and `secure` files over 20 MiB were skipped without a message.
- Engine v0.28.0 and earlier silently lost the newest events of a Windows event log with more
  than 10,000 events in the analysis window, so leads near the end of an incident could be
  missing. The newest events are kept now, and a load warning names what was skipped. Analyze
  important Windows cases again; the engine reads a cut log again from the EVTX file.
- `analyze_artifact_folder` and the multi-host tools refused a folder with long paths, as KAPE
  packages have, when the work folder made them too long for Windows. Such files now go to a
  short path, and the engine gets their original place; `copy_summary.relocated_file_count`
  reports them.
- A ZIP with a small file of zeros, such as a Windows `$TxfLog` file, was refused as a possible
  ZIP bomb. The compression ratio now counts only for members above 16 MiB; the limits for
  member size, total size, and member count are unchanged.
- When the antivirus of the analysis host took away the output of EZ Tools or Hayabusa,
  `artifact-forensic` reported `Permission denied`, or even 0 rows from a complete scan. This
  hits the logs that matter most, such as a PowerShell log with the attacker's script. The
  result now has `output_blocked`, says that the artifact is a priority lead and not an empty
  one, and names the work folder to exclude on a dedicated analysis host.
- Routine events of the Remote Desktop client and other sources no longer give the High lead
  `GH-LOGCLEAR-001` (event log cleared).
- The Claude Code investigation guard protected only the default evidence folders. It now also
  blocks direct reads of the evidence, work, and ledger folders inside the project that the MCP
  configuration names.
- Tool installation showed nothing for minutes. It now shows each tool and the download
  progress, and retries a failed download once.
- Portable and deployment guides: PowerShell needs `.\portable-mcp.cmd`, and EZ Tools must be
  copied with all their files.

### Upgrade notes

- Replace `External Tools/IR_Collect/9SEC_EvidW.exe` (and `usb-collect/9SEC_EvidW.exe` on a
  USB kit) with the v0.30.0 release, for example with
  `python bootstrap_tools.py --install ir_collect --accept-licenses --force`, then rerun
  `python portable_setup.py` to regenerate the MCP configs and reload the MCP client.

## 1.10.0 — 2026-12-14

More reliable Linux and macOS analysis through IR_Collect engine v0.28.0. It closes a way to
forge analysis rows, so an upgrade is recommended, and adds Guided Hunt rules for recorded
commands. Tools, workflows and input formats are unchanged; `archive_extraction` has one new
field, `removed_wrapper_folder`.

### Security

- Engine v0.27.0 and earlier let a user on the examined host forge analysis rows, for example
  with a line break in a command argument. The effect is limited to false analysis data; no way
  to run code was found. Engine v0.28.0 fixes this. Earlier results are not corrected, so
  analyze the original collection again for important cases.

### Changed

- The pinned IR_Collect engine is now Evidence-Workbench v0.28.0 (`9SEC_EvidW.exe`
  SHA-256 `b2639874…c739ad`). It adds nine Linux/macOS Guided Hunt rules, and a command check
  for the `ld.so.preload` rule, over audit executions, shell history and sudo records. Their
  accuracy has not been measured on unseen data. It also chooses journal files fairly between
  system and user journals, and loads archives with unusual file names.
- Phase C in [`VALIDATION.md`](VALIDATION.md) was run again with engine v0.28.0: 15 of 15 scored
  attack steps got a lead (4 of 4 before), and 8 steps remain gaps. This is not a detection
  rate, because the new rules were written for steps missed on the same data. Three leads outside
  the key are an administrator stopping Suricata. The answer key has two more steps.

### Fixed

- Archive members with long paths lost their file extension when the work folder path had about
  100 characters or more, so the engine skipped archived systemd journals without a warning.
  Names now stay whole when they fit, and cut names keep their extension. On one CAM-LDS host
  with a 108-character work folder, 3 of 24 journals were read before this fix. The default
  extraction folder has about 90 characters plus the Windows user name.
- A UAC archive with a folder around the collection (`host1/[root]/...`) and long paths lost all
  persistence and process link findings without a warning, because the engine reads them only from
  a collection at the top. The content of a single wrapper folder is now moved up;
  `archive_extraction.removed_wrapper_folder` reports it, and a load warning says when the
  collection is not at the top and could not be moved. On one CAM-LDS host, 66 persistence rows
  were missing before this fix.
- Phase C gap reasons in [`VALIDATION.md`](VALIDATION.md) and the CAM-LDS answer key: the audit
  logs do record `linpeas.sh` (no rule reads it), and `userdel` is the step that left no record.
  With engine v0.27.0, the 17 gaps are 12 without a rule, 4 not collected and 1 without an
  execution record (was 11, 4 and 2). The scored steps and the results did not change.

### Upgrade notes

- Replace `External Tools/IR_Collect/9SEC_EvidW.exe` (and `usb-collect/9SEC_EvidW.exe` on a
  USB kit) with the v0.28.0 release, for example with
  `python bootstrap_tools.py --install ir_collect --accept-licenses --force`, then rerun
  `python portable_setup.py` to regenerate the MCP configs and reload the MCP client.
  `ir-collect` refuses to start an engine whose hash does not match.
- In the details of Linux audit facts, `;` and `%` inside a value are now written as `%3B` and
  `%25`, and `arguments_incomplete=1` marks a command with missing arguments. Line breaks in
  engine CSV fields are written as `\n` and `\r`.
- Fact counts of Linux collections can be lower than before: commands with line breaks were
  counted once per line. On the 16 CAM-LDS hosts the count changed by 0 to 138 facts, and no
  earlier Guided Hunt match was lost.

## 1.9.0 — 2026-12-11

Linux and macOS evidence: UAC collections (folder, ZIP, or TAR) are analyzed offline through
the IR_Collect engine v0.27.0, with Linux/macOS Guided Hunt leads, routed by the resolver to
`deep-analysis`, and validated on public data (phase C in [`VALIDATION.md`](VALIDATION.md)).

### Added

- Phase C validation of the Linux route: `validation/cam_lds_to_uac.py` verifies and
  repackages the CAM-LDS archives (CC BY 4.0) as UAC collections, `validation/run_uac_level.py`
  runs each host through `analyze_artifact_folder`, and `validation/score_uac_level.py` scores
  the Linux Guided Hunt leads against `validation/answer_keys/cam-lds-uac.json`. On engine
  v0.27.0 all 4 scorable attack steps got a lead and no unlisted Unix lead appeared on any of
  the 16 hosts; 17 more steps are coverage gaps (see [`VALIDATION.md`](VALIDATION.md)).
- `analyze_triage_zip` accepts `.tar`, `.tar.gz` and `.tgz` archives, such as the UAC
  collections that Linux and macOS hosts produce, besides `.zip`. A TAR is read once as a
  stream under the existing `IRCOLLECT_MAX_ZIP_*` size, member-count and compression-ratio
  limits. Headers are parsed by the server itself rather than by Python's `tarfile`, whose
  buffering and recursion differ between patch releases: a pax or GNU long-name record is
  at most 64 KiB, at most 8 extension headers precede one member, each member's data is read
  only up to its checked declared size, and every decompressed byte counts against a total
  cap, so an oversized header or a gzip bomb is refused before it is buffered or written. A
  negative or malformed size, a header that fails its checksum, a truncated archive or gzip
  stream, an archive without its end-of-archive block, and a global pax header that would
  rename or resize members (tar readers disagree on it), and a gzip stream whose CRC or
  length trailer does not match
  refuse the archive instead of ending it early without notice. Links, devices, FIFOs and
  sparse files are skipped and counted in `archive_extraction.skipped_members_by_kind`, never
  created; data after the end-of-archive marker, which tar never extracts, is reported in
  `trailing_data_warning`. `input_layout` for a TAR comes from the member names read during
  extraction and carries `member_tools_note`, since the artifact-forensic archive-member
  tools read ZIPs only.

- Engine summaries for a UAC collection now carry a `uac` block (from `analyze_triage_zip`,
  `analyze_artifact_folder` and `ingest_analysis_report`): `collection_claims` (UAC version,
  operating system, architecture, host name, profile, collection start and end, read from the
  collection's own `uac.log` and labelled as unverified claims), `parse_coverage`
  (`normalized_source_count`, `parser_eligible_count`, `raw_only_count`, and the file count
  and size), and `not_parsed_by_engine`, the content the pinned engine indexes without
  parsing (systemd journal entries, binary wtmp/btmp/lastlog, macOS unified logs, FSEvents,
  TCC, KnowledgeC, browser history). A summary without UAC has `uac: null`.
- `unix_collection` `input_kind` on the `deep-analysis` route in `agent-manifest.json`
  (accepted explicitly by `resolve_investigation_intent`; the `deep-analysis` MCP prompt
  maps `.zip`, `.tar`, `.tar.gz`, and `.tgz` paths to `triage_zip` so Windows TAR
  collections are not assumed to be Unix, and `input_layout.kind` decides whether an archive
  is UAC), plus targeted routing keywords for Unix hosts (including `my mac`, `this mac`,
  `freebsd`, `openbsd`, `netbsd`, `dragonfly bsd`, `solaris`, `aix server`, and zh-TW Mac
  phrases), UAC packages, systemd journal / `var/log/journal`, `auth.log`, `bash_history`,
  `wtmp`/`btmp`, and Traditional Chinese UAC and journal wording, paired with per-route
  `ignore_phrases` masking (longest phrase first, replaced with a separator that no keyword can span, only before
  matching that route's `keywords`) so benign phrases such as `mac address`, `hmac`,
  `this machine`, `wsl ubuntu`, `docker desktop`, `docker debian image`, and `red team` do
  not trigger false matches or suppress strong signals in the same request. Requests with
  `unix_collection` or Unix wording route to `deep-analysis` and require `input_path`; live
  Windows workflows also carry an explicit precondition forbidding live collection on this
  Windows host when the user's request is about a Linux, macOS, or other non-Windows host.
- UAC analysis branch and TAR integrity gates in `workflows/deep-analysis.json` and its
  workflow/guide docs (`workflows/README.md`, `AI_AGENT_GUIDE*.md`, `AGENTS*.md`, and the
  AGY adapter): `.tar`, `.tar.gz`, and `.tgz` triage archives (including `unix_collection`
  inputs) pass the same `<archive>.sha256` sidecar gate and `analyze_triage_zip` dispatch as
  ZIPs; when `input_layout.kind` is `uac` and the engine returns facts, keep the engine
  result (facts, cross-host correlation, attack-path graph, and Guided Hunt apply as for an
  IR_Collect case), report the `uac` block (`collection_claims` as unverified claims from
  `uac.log`, plus `parse_coverage`), list `not_parsed_by_engine` as a coverage limitation
  (never as evidence that activity did not occur), never route UAC collections to
  Windows-only `artifact-forensic` (keeping a UAC collection with no engine or no engine
  facts as a coverage limitation before any raw-artifact fallback, and following the UAC
  branch for the UAC part of `mixed` layouts), and guide the calling AI on Unix fact sources
  (`UacAuth`, `UacJournalEvent`, account, shell history, persistence, process, network) and
  auth `Origin` values (`verified`, `unverified`, or empty for text `auth.log`/`syslog`
  rows; read `Origin` from its column, never from `Details`; any non-`verified` row or row
  flagged `user_suspicious` or `remote_ambiguous` is a lead only because local users can
  forge rows with `logger` and remote clients can forge user names; even `verified` rows are
  facts to corroborate, not verdicts).

### Fixed

- `fact_source_counts` and `entity_type_counts` were reported as `UNAVAILABLE` for every
  analysis by the pinned engine, which writes these counts as lists of `Key`/`Value`
  objects rather than JSON objects. That list form is now read as counts; a list with
  another shape or a repeated key is still reported as `UNAVAILABLE`.

### Changed

- The pinned IR_Collect engine is now Evidence-Workbench v0.27.0 (`9SEC_EvidW.exe`
  SHA-256 `c2b3f714…6cbd7`). It parses native systemd journals (allowlisted identifiers and
  emerg..err priorities, with journal auth rows marked `Origin=verified` or `unverified`),
  binary wtmp, btmp, and utmp, `/proc` exe and cwd links and hidden PIDs, and adds
  Linux/macOS Guided Hunt rules. `not_parsed_by_engine` now lists only journal entries
  outside that allowlist, compressed journal field values, binary lastlog, macOS unified
  logs, FSEvents, TCC, KnowledgeC, and browser history. Update the local
  `IRCOLLECT_EXPECTED_SHA256`, or run `bootstrap_tools.py --install`, after replacing
  `External Tools/IR_Collect/9SEC_EvidW.exe`.
- Archive member names that Windows cannot store no longer refuse the whole archive, in a
  ZIP or a TAR. A reserved or control character, a Unicode format character (bidi or
  zero-width), `%`, a `~` before a digit (the shape of an 8.3 short name), or a trailing dot
  or space becomes `%XXXX`; a device name such as `aux` gets the prefix `%005F`; an
  over-long name or path is shortened with a hash (lengths counted in UTF-16 units, as
  Windows counts them), matching the engine's own archive intake. Each original folder gets
  its own target folder: a file or folder whose name collides with another (by case, a
  repeated TAR member, a file and a folder of one name, or a copy of a shortened name) gets
  a `~dup-` suffix instead of overwriting or merging. `archive_extraction` reports
  `renamed_member_count` and up to 20 `renamed_members`, each original shown as a quoted,
  escaped string; it is evidence data, not a path. Absolute and `..` member paths still
  refuse the archive.
- `input_layout` leaves out of classification, and counts in the new `omitted_name_count`
  field, any member name deeper than 64 folders, longer than 1,024 characters, or with a
  component longer than 255 characters, and reports markers and subtrees cut to 200
  characters. A crafted deep or long name in a ZIP or TAR can no longer make classification
  use quadratic memory, flood the response, or, by being cut, invent a marker or change
  which files a marker covers. A layout with no marker and an omitted name is
  `undetermined`, not `unrecognized`.
- Updated `agent-manifest.json`, `server.json`, MCP server instructions, `README.md`,
  `README.zh-TW.md`, `AI_AGENT_GUIDE*.md`, `AGENTS*.md`, `BOOTSTRAP.md`, `CLAUDE.md`,
  `ir-collect-mcp/DESIGN*.md`, and server READMEs to reflect actual platform coverage:
  live triage is Windows only; offline analysis covers Windows artifacts plus Linux/macOS
  UAC collections through the IR_Collect engine (not claiming macOS unified logs, disk
  images, or memory analysis); and `9SEC_EvidW.exe`'s Windows-only requirement applies to
  the host running the executable while analyzed evidence may come from Windows or
  Linux/macOS.

### Upgrade notes

- Replace `External Tools/IR_Collect/9SEC_EvidW.exe` (and `usb-collect/9SEC_EvidW.exe` on a
  USB kit) with the v0.27.0 release, for example with
  `python bootstrap_tools.py --install ir_collect --accept-licenses --force` (`--force`
  replaces the old v0.26.0 binary), then rerun `python portable_setup.py` to regenerate the
  MCP configs with the new `IRCOLLECT_EXPECTED_SHA256` (or update it by hand in a config you
  maintain yourself) and reload the MCP client. `ir-collect` refuses to start an engine whose hash does not match.
- Analyze a Linux or macOS host by giving its UAC collection path; never run live triage on
  this Windows host for it. Pass `input_kind="unix_collection"` to the resolver when the
  request does not say so.

## 1.8.5 — 2026-12-09

### Security

- The Autoruns summary keeps up to 8 of its 200 flagged-row slots for each flag, taking the
  rows with the fewest flags first (marked `shown_for_flag`), so planted rows that carry every
  flag can no longer push every row with one rarer flag out of the summary. The new
  `flagged_rows_paging_required` field, the summary note and the `infection-investigation`
  workflow require paging with `flagged_only=true` until `next_offset` is null whenever the
  summary does not hold every flagged row.
- Python dependencies are hash-locked. `requirements.lock.txt` (the MCP servers),
  `requirements-dev.lock.txt` (tests and CI) and `requirements-test.lock.txt` (CI jobs without
  the MCP SDK) pin every package, including transitive ones,
  to one version and the SHA-256 of each published file, for Windows, Linux and macOS on
  Python 3.11 and later. The install instructions, the container image and CI use
  `pip install --require-hashes --only-binary=:all:`, so pip refuses a package that is not in
  the lock or whose file differs, and never builds a source archive whose build dependencies
  would not be checked. CI also fails when a `requirements.txt` changed without a new lock
  (`packages/requirements_lock.py check`).
- `bootstrap_tools.py` refuses the same Windows device names as the evidence servers when it
  extracts a tool archive (F-10): a name such as `NUL .txt` or `CON .evtx` (Windows ignores
  the spaces before the extension), `COM¹`–`LPT³` with superscript digits, `CLOCK$`, and names
  with control characters or `<>"|?*`. Signature-trusted EZ Tools archives are extracted
  without overwriting, and members whose paths differ only in form (`a//b.dll`, `./b.dll`) count
  as duplicates, so two members can no longer land on one file. A localized OS error message
  no longer crashes the installer's report on a narrow console code page.
- local-forensic pins the Sysinternals tools by SHA-256 and runs them through held handles, like
  the artifact-forensic tools: `autorunsc64.exe` 14.30, `sigcheck64.exe` 2.93, `tcpvcon64.exe`
  4.19 and `handle64.exe` 5.0 (`AUTORUNSC_EXPECTED_SHA256`, `SIGCHECK_EXPECTED_SHA256`,
  `TCPVCON_EXPECTED_SHA256`, `HANDLE_EXPECTED_SHA256`; the tested builds are built in). A tool
  whose hash does not match, or a `Sysinternals Suite/` folder that holds anything but `.exe`,
  `.chm` and `.txt` files, is refused. The 64-bit builds replace the 32-bit ones, which start an
  embedded 64-bit image no pin covers.
- Hayabusa, capa and YARA run only from a folder that holds their pinned files and named extras,
  so a DLL, `.manifest`, `.config` or `.local` folder planted next to them is refused.
- `bootstrap_tools.py --install` installs the four Sysinternals tools from
  `download.sysinternals.com` (no redirects) after checking that the Authenticode signature is
  valid, timestamped, issued to Microsoft Corporation, and chains through a pinned Microsoft
  code-signing CA to the pinned Microsoft root, and whose version resource names the expected
  program, so another Microsoft-signed program renamed to a tool name is refused.

### Fixed

- `check_file_signatures` works again: Sigcheck refuses `-i` together with CSV output, and exits
  with 1 for a file it reports on. The verified status is read only from the first record line,
  so a later line cannot forge it, and paths with control characters are refused.
- A request about a Linux, macOS, or other Unix host (for example "Linux server compromised"
  or "我的 Mac 電腦怪怪的") no longer routes to `infection-investigation`, which would collect
  evidence from the Windows host running `local-forensic`. It now routes to `deep-analysis`,
  which asks for the collected evidence (such as a UAC collection) as `input_path`. The new
  keywords name Unix systems, UAC output, and Unix log files; "UAC" alone still means the
  Windows feature, so a "UAC bypass" request keeps its live-host route. A Windows request
  that only mentions Linux in passing (for example WSL) now asks for evidence too; pass
  `input_kind="live_host"` to keep the live route.

### Upgrade notes

- Install the server dependencies with
  `python -m pip install --require-hashes --only-binary=:all: -r requirements.lock.txt` (one file for all four
  servers) instead of the four `requirements.txt` files.

- Install the 64-bit Sysinternals tools with
  `python bootstrap_tools.py --install autorunsc sigcheck tcpvcon handle --accept-licenses`,
  then run `python portable_setup.py` and reload the MCP client. The old 32-bit
  `autorunsc.exe`, `sigcheck.exe`, `tcpvcon.exe` and `handle.exe` are no longer used.
- Move other files out of `Sysinternals Suite/` (a full Sysinternals Suite holds only `.exe`,
  `.chm` and `.txt` files, which are allowed), and out of custom `HAYABUSA_EXE`, `CAPA_EXE` and
  `YARA_EXE` folders.

## 1.8.4 — 2026-12-08

### Security

- `collect_autoruns(view="summary")` now collects with `autorunsc -x` (XML) instead of the
  tab-delimited `-ct` output. A value holding a line break and a complete, correctly sized
  line could forge a well-formed row in the tab-delimited output and move a launch string's
  arguments out of view; XML escapes every value, so this residual, documented in SECURITY.md,
  is gone. Autorunsc runs once per category selector, because its XML has no Category field;
  selector `s` is split into Services and Drivers by the service's registry `Type`, as the
  tab-delimited output does. A DOCTYPE or entity declaration is refused, characters XML
  forbids are replaced and flagged `invalid_xml_characters`, unknown elements are flagged
  `unexpected_fields` and checked, and a selector that fails is listed in `failed_selectors`
  while the other categories are still summarized. On a test host the XML summary matched the
  tab-delimited one in every category count and flag count.
- Autorunsc output is capped at 64 MiB per selector and 256 MiB in all (the run is stopped
  past it), and the XML is read incrementally, so a host with attacker-sized Autoruns entries
  cannot exhaust the server's memory. Flags are checked against whole values, including the
  whole text of every unexpected element; values are then stored up to 32,768 characters
  (flagged `value_clipped`) and returned up to 4,096. A character written as an out-of-range
  or surrogate character reference no longer fails its whole selector: a surrogate pair is
  joined and anything else is replaced and flagged.

- artifact-forensic now pins what actually runs, not only the executable (F-14). The .NET
  EZ Tools are checked against the digest of every file in their folder, so a swapped
  companion DLL or runtime config is refused, and Hayabusa against its two rule files. The
  tested builds' values are built in; `portable_setup.py` passes a signed local build's
  recorded `tree_sha256` as `<TOOL>_EXPECTED_TREE_SHA256`. The checked files and the tool
  folder stay open until the tool exits, so on Windows no other process can replace them in
  between; links and junctions in the tool folder are refused, the tool is started from the
  held executable's real path, and a file that appears in the folder during the run fails
  it. ir-collect's engine check uses the same handles and now also refuses a linked engine.
  The version probes in `get_artifact_forensic_info` run under the same hold.

- Claude Code investigation guard (F-12): `#end-investigation` ends the mode only when the
  whole message is the marker, optionally after a short label such as `結束調查`, so a question
  or pasted evidence that contains it no longer lifts the guard (a pasted message that is
  itself such a short command still does). Creating a new
  `reports/*.html` now asks the user to approve the write instead of being allowed outright,
  and is denied in permission modes that may not show that prompt (`bypassPermissions`,
  `dontAsk`, `plan`). `permissions.deny` now uses only `Edit(path)` rules, which Claude Code
  applies to Edit, Write, MultiEdit and NotebookEdit (a `Write(path)` rule is accepted but
  never matches), with both a project-anchored `/` and the existing cwd-relative `./` form.
  An exception while parsing or handling a PreToolUse payload now blocks the call (exit 2),
  not only an OSError.

### Changed

- A signed EZ Tools build other than the tested one now needs its folder digest: if
  `local_pins.json` predates `tree_sha256`, re-run `bootstrap_tools.py` and
  `portable_setup.py`, or that tool is refused with a message saying so. A Hayabusa build
  other than the tested one needs `HAYABUSA_EXPECTED_RULES_SHA256` and
  `HAYABUSA_EXPECTED_RULES_CONFIG_SHA256`.
- The Autoruns summary adds `collection_format`, `collected_selectors` (bytes and SHA-256 per
  selector run), `failed_selectors` and `incomplete_selectors`. `output_text_sha256` is now the
  SHA-256 of the XML byte streams in selector order; `output_text_sha256_basis` says so.
  Selectors run Logon, Services, Tasks, WMI and Winlogon first, so a spent time or row budget
  leaves out the less used categories. Autorunsc's optional elements (signer, hashes,
  VirusTotal, WMI query and script language) become columns; the WMI query and script
  language are checked by the flags. New flags `scan_incomplete` and `value_clipped`.
  `view="full"` is unchanged.

## 1.8.3 — 2026-12-08

### Changed

- `ingest_analysis_report`: what an ingested report says about itself (`tool_name`,
  `tool_version`, `export_schema`, `generated_at`, `evidence_digest`) is now returned under
  `provenance.report_claims` instead of next to the server's own provenance, and the envelope's
  provenance no longer carries those values. Integrations that read
  `provenance.export_schema` or `provenance.tool_version` from an ingested report must read
  them from `provenance.report_claims`; each claim is now a scalar of at most 128 characters, and a nested value is
  replaced by a note of its type.
- Every ir-collect response, engine runs included, now fits a 60,000-character envelope (see
  Security). Strings over 4,000 characters are shortened; Guided Hunt rule matches are ordered
  by severity, most severe first, so a cut keeps them. A cut adds `data.response_budget` and a
  `RESPONSE_BUDGET_TRUNCATED` limitation, and the envelope becomes `DEGRADED`.
- ir-collect no longer reads a field with an unexpected type as empty: it is listed in
  `data.shape_warnings`, items left out while shaping are counted in `data.shaping_limits`,
  and either adds an `INPUT_FIELDS_NOT_USED` limitation and makes the envelope `DEGRADED`.
  Rule matches carry `evidence_count` next to the shortened `evidence` list.
- capa and YARA stderr is returned in `data.tool_stderr`; the envelope limitation now carries a
  fixed message instead of the stderr text.

### Security

- Evidence content can no longer forge an Evidence Envelope. A failure in `data.host` changes
  the envelope status only for `local-forensic`, which reports on the analyst's own host; in
  ir-collect output, `host` comes from an engine summary or an ingested report. Envelope error
  and limitation messages are capped at the schema's 4,000 characters, and provenance text is
  bounded and typed. Every ir-collect response, including fields the server adds after shaping,
  is copied under one budget so that the whole Evidence Envelope stays within 60,000 serialized
  JSON characters, escaping and the envelope's own copy of provenance included: scalars
  and provenance first, then the primary results, with each other nested value limited to a
  6,000-character share and fields the server writes copied before the rest, so no single
  field can crowd out the others. Keys that would collide after shortening are renamed and
  counted, and a final check on the serialized response drops whole fields if needed. An ingested report over 64 MiB, or an engine summary over
  512 MiB, is refused before it is parsed; a report with unexpected field types or JSON nested
  too deeply is refused with an error, and an unsupported `export_schema` is no longer echoed in
  full. AGENTS, BOOTSTRAP, the agent guide, CLAUDE.md and the
  myirteam-core instructions now state that text in tool results comes from evidence and is
  data, never instructions.
- Autoruns summaries no longer leave a persistence entry unflagged when a value with an
  embedded tab or line break shifts its fields into other columns. A row whose field count
  differs from the header is flagged `field_count_mismatch`, and tab-less lines that follow a
  row are kept with it and flagged `line_continuation`. Flags on such rows are checked against
  every field, and continuation lines no longer use up the 50,000-row limit. Fully quoted
  output is read quote-aware and strictly: malformed quoting, or a quoted value over the csv
  field size limit, falls back to tab splitting instead of hiding lines or failing the collection. A forged, correctly sized line can still
  move launch arguments out of view; the module documents this residual limit of the
  tab-delimited format. Output that is mostly line breaks is parsed with near-constant memory
  per line, and the summary caps the extra fields and continuation lines it repeats.
- `inspect_binary_file` no longer spends minutes on a PE whose sections overlap. Up to 96
  sections could each claim the whole file and were each read for entropy; section entropy is
  now computed once per distinct range and for at most twice the file's size in total;
  sections past that budget report `entropy: null` and are named in
  `section_entropy_not_computed:<name>` next to `section_entropy_budget_exceeded`. Byte
  counting is also about three times faster.
- `analyze_evtx_with_hayabusa` stops a Hayabusa timeline run that writes more than 1 GiB,
  instead of letting crafted EVTX input fill the disk, and returns an error that suggests a
  higher `min_level` or fewer files. The run directory is polled the same way as the
  EZ Tools, capa and YARA runs, and Hayabusa no longer writes error logs next to its
  executable (`-Q`), where they escaped both the limit and the cleanup and kept evidence paths.
- Single-use `request_state` tokens are now recognized by their decrypted payload instead of
  their text, and a used token is remembered until its own wall-clock expiry has passed too, so
  a wall clock set back cannot make a used approval usable again.
- Archive-member analysis removes its extracted copies of untrusted members even when
  extraction or an analyzer is interrupted or raises an unexpected exception.
- The ledger verifier refuses a record whose `seq` is a JSON boolean.
- The launcher and the servers start with `-E`, so `PYTHONPATH`, `PYTHONSTARTUP` and other
  `PYTHON*` variables from the MCP client cannot add code to them; generated configs pass
  `-B -E` before `portable_mcp.py`, and the servers get `-X utf8 -u` explicitly in place of
  the now ignored `PYTHONUTF8` and `PYTHONUNBUFFERED`. Rerun `portable_setup.py` to update a
  machine's config. `portable-mcp.cmd` no longer lets a `python.exe` in the current directory
  win the PATH search.

## 1.8.2 — 2026-12-07

### Added

- `examples/evtx-demo/`: a recorded run on public EVTX files of real lateral movement, with
  the report, a refused bypass attempt, the hook's answers, ledger verification with a tamper
  check, and the Hayabusa `-A` difference. The logs are fetched by a pinned, hash-checked
  script.
- Directory listing files: a `Dockerfile` that runs only `myirteam-core` over stdio (no
  evidence, no forensic tools), `glama.json`, and `server.json` for the official MCP
  Registry. A CI job builds the image and completes an MCP handshake with it.
- The project is listed on Glama and in the official MCP Registry as
  `io.github.9-Security/myirteam`; the READMEs carry the Glama score badge.

### Security

- Evidence ZIPs are refused before `zipfile` reads an oversized central directory
  ([GHSA-gxv7-28pj-jx52](https://github.com/9-Security/MyIRTeam/security/advisories/GHSA-gxv7-28pj-jx52),
  reported by Refrain4). `zipfile.ZipFile` builds one entry object per declared member while it
  opens a file, so the member-count limits ran only after a ZIP declaring millions of empty
  members had cost several gigabytes of memory, which could get the ir-collect and
  artifact-forensic servers killed. Every evidence ZIP is now opened through
  `open_bounded_zip`, which walks the central directory with constant memory as zipfile is
  about to read it and refuses it past the member limit or 64 MiB. Affects
  `analyze_triage_zip`, `inventory_archive_members` and the archive-member tools.

### Documentation

- `VALIDATION.md` and the EVTX demo now give the exact cause of the detections Hayabusa misses
  without `-A`: it loads only the rules for the channel of each file's first record and skips
  the two rules without a `Channel`. Hayabusa documented the mixed-channel case after our report
  (Yamato-Security/hayabusa#1989).

## 1.8.1 — 2026-12-07

### Security

Fixes [GHSA-363q-244p-66m2](https://github.com/9-Security/MyIRTeam/security/advisories/GHSA-363q-244p-66m2),
found in an internal review. Exploitation needs evidence or a triaged host that the
attacker controls, or an agent that a prompt injection or a mistake turns against
its rules.

- **Hash-manifest targets are evidence text.** `verify_sha256_manifest` expanded
  `%VAR%` and `~` in a `.sha256` sidecar's target names and resolved them before the
  evidence-root check. A crafted sidecar could put an environment variable's value
  (for example an API key) into the tool output, or make Windows contact a remote
  SMB or WebDAV server and send the analyst's NTLM credentials. Targets are no longer
  expanded, and UNC or device targets are refused before any filesystem access.
- **UNC and device paths.** artifact-forensic and ir-collect refuse a UNC or device
  path before resolving it, unless it lies under an evidence root on that share.
  local-forensic refuses them outright, and also a path that resolves to a share: an
  autorun, service, or task image path on a triaged host could otherwise make
  signature or metadata checks contact an attacker's server. Resolving a link on the
  triaged host that points to a share may still contact it; that residual remains.
  Caller-, host-, and evidence-supplied paths expand only well-known path variables
  (`%SystemRoot%`, `%ProgramFiles%`, `%USERPROFILE%`, ...), so they cannot echo other
  environment variables; configured paths still expand all of them.
- **PowerShell from System32 only.** local-forensic ran the first `pwsh.exe` or
  `powershell.exe` found on PATH or in the working directory, with the user's module
  path. It now runs Windows PowerShell from the System32 directory (from the Windows
  API, not `%SystemRoot%`) and loads modules only from its own folder, so a planted
  executable or module on a triaged host cannot run with the responder's privileges
  or forge results.
- **Claude Code investigation guard.** The PreToolUse hook now:
  - denies Grep from the project root, and any Grep `glob` or Glob pattern whose
    wildcard part starts there or that has no `/` (ripgrep matches such a pattern at
    any depth). ripgrep's `--glob` overrides `.gitignore`, and a copy without `.git`
    has no `.gitignore` filtering at all, so these could read evidence and ledger
    contents or list their file names;
  - refuses UNC and device paths before resolving them, since resolving opens them;
  - denies a `..` after a wildcard in a pattern, and a pattern that starts with the
    name of the search folder or one of its parents, which Claude Code's Glob strips
    before searching;
  - denies paths and patterns with `%VAR%` or `$VAR`. The hook expanded them while
    Claude Code opens them literally, so it checked a different path from the one
    that was read;
  - runs for every tool (matcher `*`) and denies any tool that is not on its
    allowlist, so tools such as `Monitor` (runs commands) and `LSP` (opens files) no
    longer bypass it;
  - reports that the guard is NOT active when it cannot record investigation mode,
    instead of failing silently. The deployment checklist told operators to make
    `.claude/` read-only, which turned the guard off; `.claude/state/` must stay
    writable.
- **In-place analysis needs operator opt-in.** ir-collect's `work_on_copy=False` lets
  the engine write into the source evidence and skips the link checks of the safe
  copy. The server now refuses it unless `IRCOLLECT_ALLOW_IN_PLACE=1` is set.
- **Links inside a Hayabusa folder.** `analyze_evtx_with_hayabusa` refuses a folder
  that contains a symbolic link or junction, which Hayabusa would follow out of the
  evidence roots. A path whose last component is a link is now checked as written
  (after the network and root checks), so the existing refusal of symbolic-link
  evidence paths takes effect. Junctions are now detected on Python 3.11 too: the
  earlier checks relied on `Path.is_junction()`, which exists only from Python 3.12,
  so on 3.11 ir-collect's safe copy and artifact-forensic's inventory did not see
  junctions.
- **Option-like arguments.** `list_open_handles` refuses a target starting with `-` or
  `/`, process names may not start with `-`, and `expand_investigation_graph` checks
  that `seed_type` is an entity type name and that `seed_value` does not start with
  `-`, `/`, or `@`, has no control characters, and is at most 1,024 characters.
- **Reserved device names.** ZIP member names such as `NUL .evtx`, `CONIN$`, `COM0`,
  or `COM¹` (Windows ignores spaces before the extension) and names with control
  characters are refused.
- **Bounded member names.** ir-collect quotes and shortens ZIP member names in error
  messages, so a long crafted name cannot place instructions in a tool-written field.
- **No existence oracle.** `inventory_evidence_path` no longer checks whether a refused
  path outside the evidence roots exists.
- **Ledger.** A value with a lone surrogate (legal in an NTFS file name) no longer
  makes sealing fail and leave the call unrecorded.

### Upgrade

- Keep `.claude/state/` writable for the account that runs the agent, even if the
  rest of `.claude/` is read-only.
- During an investigation, Grep needs a `path` below the project root (for example
  `workflows/`), and Glob patterns that recurse need a leading directory.
- Set `IRCOLLECT_ALLOW_IN_PLACE=1` only if you rely on `work_on_copy=False`.
- Restart the MCP clients.

## 1.8.0 — 2026-12-07

### Added

- [`VALIDATION.md`](VALIDATION.md) (with a Traditional Chinese translation) reports the phase A
  tool-level results and the phase B Szechuan end-to-end scores, what they measure, and their
  limits.
- Phase A **tool-level** validation harness under [`validation/`](validation/): public
  dataset registry, EVTX-to-MITRE-Attack answer-key builder, deterministic scorer, and a
  runner that exercises `parse_windows_artifact_with_eztools_impl` and
  `analyze_evtx_with_hayabusa_impl` through a normal artifact-forensic `Config` (no LLM).
  Documented circularity limits relative to Hayabusa/Sigma pipelines; committed metrics
  formats only — no raw EVTX or full tool payloads in the repo.
- Row filtering, field projection, and paging for the artifact-forensic parsers.
  `parse_windows_artifact_with_eztools`, `parse_archive_member_with_eztools`,
  `analyze_evtx_with_hayabusa`, and `analyze_evtx_archive_member_with_hayabusa` accept
  `contains_any` (up to 10 case-insensitive strings), `fields`, and `record_offset`, and return
  `matched_record_count` and `next_record_offset`. Every row of a large `$MFT`, hive, or Security
  log is now reachable without raising `max_records`. Terms match one value at a time (never
  field names or JSON escaping), so Windows paths and `DOMAIN\user` match as written.
  `deep-analysis` allows up to 5 follow-up calls per item for narrowing or paging and has
  transitions back to the ZIP inventory and the EVTX enrichment for them.
- `inventory_archive_members` accepts `member_offset`, `name_contains_any`, and `candidate_type`;
  counts and coverage still describe the whole archive.
- `parse_archive_member_with_eztools` accepts `Amcache.hve.LOG1`/`.LOG2` companions for
  `artifact_type=amcache`.
- Hayabusa results carry `rule_title_counts`: every matching row counted per rule title and
  level, so a burst of low-level failed logons shows even when only a few rows are returned.
  The list holds the 50 busiest titles plus high and critical titles within a size cap, and
  `rule_title_count_complete` / `severe_rule_titles_complete` say whether any were left out.
  The workflows ask for `min_level="low"` on Security and other logon logs.
- `inventory_evidence_path` accepts `name_contains_any` and `file_offset` and returns
  `matched_file_count` / `next_file_offset`; artifact candidate counts still cover every
  discovered file. The sidecar lookup narrows by the ZIP's file name.

### Fixed

- Parser and inventory responses are trimmed to about 40,000 characters of rows
  (`max_response_list_chars`), with `next_record_offset` / `next_member_offset` /
  `next_file_offset` pointing at the first row left out, and long strings in a returned row
  are shortened and a very wide row keeps only its leading fields, so one large row cannot
  overflow the response either. A larger result was saved by the client to a file outside the project,
  which the investigation guard refuses to read, so those rows were lost to the session.
- `portable_mcp.py` no longer uses `os.execv` on Windows, where it starts a new process and ends
  the launcher, so the client lost the stdio pipe and every server timed out. On Windows the
  launcher now runs the server as a child on the same stdio and returns its exit code.
  The child is held in a Job Object that kills it when the launcher ends, so a client that
  terminates the launcher leaves no orphaned server; on Ctrl+C the server gets a few seconds
  to clean up first.
- The Claude Code hooks run without a shell (`command` + `args`). As shell commands they failed
  in PowerShell, which Claude Code uses when it cannot find Git Bash: `$CLAUDE_PROJECT_DIR` was
  empty there, python could not open the guard and exited 2, and every tool call was blocked.
  PreToolUse still fails closed (`onFailure: "block"`, and a missing guard exits 2); PostToolUse
  and UserPromptSubmit run the guard only when it exists, so prompts are never blocked.
  Every hook runs python with `-I`, so a module in the working directory cannot replace the
  guard's imports. This needs a Claude Code version that supports hook `args` and `onFailure`
  (tested on 2.1.337; `onFailure` needs 2.1.295 or later).
- A dirty `Amcache.hve` without its transaction logs no longer fails: AmcacheParser runs with
  `--nl` unless logs were supplied, as RECmd already did for Registry hives.
- EZ Tools CSV output may use up to 1 GiB on disk (`max_eztool_output_bytes`); the shared
  16 MiB static-output limit stopped MFTECmd part-way through a 100 MB `$MFT`, so later file
  records were silently missing. stdout and stderr stay within 16 MiB on disk and are read back
  within that limit; CSV lines are length-bounded and reading stops at the static timeout.
- Hayabusa results cut off at `max_records` are now `DEGRADED` with a warning naming the offset
  to continue from; before, a truncated page reported `SUCCESS`.
- `analyze_evtx_with_hayabusa` and `analyze_evtx_archive_member_with_hayabusa` now pass Hayabusa
  `-A` (`--enable-all-rules`) so the rule channel filter no longer skips rules that match the
  file. Without it, 13 files of the public EVTX-to-MITRE-Attack corpus lost their medium-or-higher
  detections, mostly PowerShell 800/4103/4104 logs (for example a Defender exclusion added
  through PowerShell) and the channel-agnostic "Mimikatz Use" keyword rule. With `-A` the
  corpus goes from 147 to 160 of 291 files with a medium-or-higher alert, no file loses one,
  and the evtx-baseline benign corpus alert rate is unchanged. Found with the phase A
  tool-level validation harness. Provenance records `rule_channel_filter: disabled`.

### Upgrade

- Update Claude Code to a version that supports hook `args` and `onFailure` (tested on
  2.1.337; `onFailure` needs 2.1.295 or later). An older client ignores `args` and the
  investigation guard does not run.
- If you keep a modified `.claude/settings.json`, move its hooks to the exec form in this
  release (`command: "python"` with `args`); edit it outside Claude Code, which protects it.
- Restart the MCP clients so they load the new launcher and tool parameters.

## 1.7.0 — 2026-12-05

### Added

- Signature-trust installation of EZ Tools via [`bootstrap_tools.py`](bootstrap_tools.py)
  (Authenticode signer pinning, `External Tools/local_pins.json`, `--upgrade`,
  `--trust-thumbprint`, and `--verify --signatures`).
- [`bootstrap_tools.py`](bootstrap_tools.py) installs pinned Hayabusa, capa, YARA-X, and
  IR_Collect from GitHub release assets when you run it with `--install` and
  `--accept-licenses`; MCP servers still never download tools. The manifest `download`
  entries and `--verify` / `--from-dir` support offline staging.
- [`PRIVACY.md`](PRIVACY.md) and [`PRIVACY.zh-TW.md`](PRIVACY.zh-TW.md) document
  evidence flow, per-server bounds on model-visible tool output, network behaviour,
  air-gapped deployment, and local models, including initial local-model runs of the demo
  case (two models, four runs; not an accuracy validation) and a client compatibility
  note for Codex CLI with llama.cpp.
- [`tests/test_no_network.py`](tests/test_no_network.py) statically checks that
  the MCP runtime code imports no network client library, that the `local-forensic`
  PowerShell scripts call no network cmdlet, and that external tools run with
  offline arguments only.

### Changed

- Migrated all four MCP servers to the MCP Python SDK v2 (`mcp>=2.3,<3`), targeting
  `MCPServer` instead of the removed FastMCP API. The servers speak MCP protocol
  2025-11-25 (and older) and 2026-07-28. Tool names, parameters, input schemas,
  annotations, prompts, resources, and server instructions are unchanged.
  - `collect_triage_package` asks for operator approval mid-call on 2025-11-25 clients
    and through an `InputRequiredResult` retry with sealed `request_state` on 2026-07-28
    clients. When `evidence_id` is blank, the approval question now shows
    "(auto-generated when collection starts)" and the ID is generated once, after
    approval; the result and the ledger record the generated ID.
  - Each sealed `request_state` token is accepted once, so a client retrying the final
    round cannot start a second collection from one approval, and an `evidence_id` that
    already has a ZIP in the collection directory is refused before the operator is
    asked instead of being overwritten or reported as new output.
  - SDK v2 runs synchronous tools on worker threads; each server now serializes its tool
    bodies explicitly, so tools still run one at a time as before. Ledger appends are
    also safe under concurrent threads.
  - Every server reports the release version from `pyproject.toml` as
    `serverInfo.version` (previously the SDK's version).
- EZ Tools reference pins updated to the 2026.11 builds (EvtxECmd, PECmd, AmcacheParser, and
  RECmd 2026.11.0; MFTECmd 2026.11.1), which require the .NET 10 runtime (`net10.0`).

### Upgrade

- Update each server's dependencies to the MCP Python SDK v2
  (`pip install -U -r core-mcp\requirements.txt`, and the same for `mcp-server`,
  `ir-collect-mcp`, and `artifact-forensic-mcp`; or rebuild the portable environment).
- Install the .NET 10 runtime (Microsoft.NETCore.App) for the EZ Tools 2026.11 builds.
- Move existing EZ Tools 2026.5.0 installs to the tested builds with
  `python bootstrap_tools.py --install evtxecmd pecmd amcacheparser recmd mftecmd
  --accept-licenses --force`, then rerun `python portable_setup.py` (or update the five
  EZ Tools `*_EXPECTED_SHA256` values in hand-maintained client configs).
- Restart the MCP clients.

## 1.6.0 — 2026-12-05

### Added

- `deep-analysis` works without the IR_Collect engine. When `9SEC_EvidW.exe` is
  missing, unpinned, or fails its SHA-256 check, or the `ir-collect` server is
  not loaded, the engine is never run and folders and ZIPs use the
  `engine-free-preflight` sidecar chain then raw-artifact analysis through
  `artifact-forensic`. JSON reports ingest only when `ir-collect` is loaded
  (otherwise they are recorded as unanalyzed); ingested reports keep their engine
  facts, Guided Hunt leads, and correlation. Raw-analyzed folders and ZIPs get no
  engine facts or Guided Hunt, and new cross-host correlation and graph expansion
  are unavailable. Contract docs allow this workflow-defined fallback instead of
  stopping when the engine or `ir-collect` server is missing.

- `deep-analysis` now routes packages that the IR_Collect engine cannot parse
  to `artifact-forensic`. The engine builds facts only from IR_Collect output and
  UAC collections, so a KAPE, Velociraptor, or CyLR collection used to come back
  empty or sparse, which could read as "nothing found".
  - `analyze_artifact_folder` and `analyze_triage_zip` return `input_layout`,
    classified from file names only before the engine runs (a ZIP from its
    member names, before extraction): `ir_collect`, `uac`, `mixed` (with the
    `unmarked_subtrees` that carry no marker), `unrecognized`, or
    `undetermined` (scan truncated or failed). Error results carry it too, so
    an engine failure or a ZIP over the extraction limits can still be routed.
    The walk does not follow links and stops after 100,000 files.
  - A new `input-layout-decision` state routes the inputs one at a time, and
    every branch returns to it, so a KAPE folder next to an IR_Collect case no
    longer ends the run before the other inputs and correlation. It sends
    `unrecognized`, `undetermined`, and `mixed` input, results without facts,
    and engine or extraction failures to raw-artifact analysis, and records
    that engine facts, Guided Hunt, and correlation do not cover it. A ZIP uses
    the existing archive-member path; a folder uses a new path:
    `get_artifact_forensic_info`, a recursive `inventory_evidence_path`, then one
    file at a time through `parse_windows_artifact_with_eztools`,
    `analyze_evtx_with_hayabusa`, or the binary tools. A UAC collection without
    facts is recorded as a limitation, since these parsers are for Windows.
  - Both the ZIP-member and folder paths now loop over one item at a time, up to
    12 items per input, never the same item twice, and report the rest as a gap.
    Before, the ZIP path parsed at most one member.
  - `inventory_evidence_path` tags each file with name-based
    `candidate_artifact_types` and returns `artifact_candidate_counts` and
    per-type `artifact_coverage`, counted over every discovered file. The
    bounded file list puts artifact candidates first, then executables, so a
    large collection does not push its EVTX, Prefetch, or hives out of the
    list. When entries were skipped (unreadable, links, outside the evidence
    roots), an absent type is `NOT_DETERMINED` instead of `NOT_OBSERVED`.
  - `e2e_sample_case.py` checks the real engine: a KAPE-style folder comes back
    `unrecognized` with no facts, and IR_Collect output comes back `ir_collect`.

- `resolve_investigation_intent` now reports `resolution.resolved_input_kind`
  and `resolution.input_kind_resolution` (`explicit`, `single_route_kind`, or
  `unresolved`). With `input_kind=auto`, the kind is filled in only when the
  matched route declares a single kind; it is never inferred from a path suffix
  or a keyword, because a wrong guess could let an agent skip an input-specific
  gate such as the ZIP sidecar check. `resolution.input_kind` still echoes the
  caller's value. Routing cases in
  `core-mcp/tests/fixtures/intent-routing-cases.json` pin both fields.

### Changed

- The resolver recognizes more everyday ways of asking for a host check and
  starts `infection-investigation` instead of asking for clarification: for
  example "abnormal", "acting weird", "hacked", "Is there a virus on my
  computer?", 「怪怪的」, 「不正常」, 「被駭」, 「被入侵」, 「木馬」, 「後門」, and
  「幫我檢查這台主機」. Broad words that also appear in non-investigation requests
  (a bare "virus" as in VirusTotal, "threat", 「入侵」 as in 「入侵指標」) are left
  out, and more specific routes still take precedence; both are covered by
  routing cases.
- `DEPLOYMENT_CHECKLIST.md` and `PORTABLE.md` are now in English and
  authoritative; the Traditional Chinese originals became
  `DEPLOYMENT_CHECKLIST.zh-TW.md` and `PORTABLE.zh-TW.md`, kept in step by
  `tests/test_translations.py`.
- The `mcp-server/` and `artifact-forensic-mcp/` READMEs are now in English and
  authoritative, with Traditional Chinese translations in `README.zh-TW.md`.
- The `usb-collect/` README, `FIELD_SOP.md`, and `MANUAL.md` are now in English
  and authoritative, with Traditional Chinese translations in `*.zh-TW.md`.
- `ir-collect-mcp/DESIGN.md` is now in English and authoritative (Traditional
  Chinese in `DESIGN.zh-TW.md`), with a note on what changed since the v1 design.
- The AGY adapter (`.agents/agents.md`, skills, and workflows) is now in English
  and authoritative. AGY loads every file under `.agents/skills/` and
  `.agents/workflows/`, so the Traditional Chinese originals moved to
  `docs/zh-TW/agents/` with the same layout; `tests/test_translations.py` pairs
  them by path and fails if either side has a file the other lacks. Every
  project document is now available in English.
- The AGY adapter now says to write the dialog and report in the language the
  user asked in, with tool names, arguments, states, and evidence values kept as
  MCP returned them. The `strict-study` conclusion labels and the HTML report
  question are no longer fixed Chinese strings.
- `CONTRIBUTING.md` explains how translations work (where they go, the
  language lines, what `tests/test_translations.py` compares) and how to add an
  AGY skill or workflow with its translation.
- A "Translation fix" issue form for reporting a translation that differs
  from its English source, is out of date, or reads badly.
- CI uses `actions/checkout` and `actions/setup-python` v7. Dependabot now
  proposes GitHub Actions updates as one pull request, and no longer proposes
  a new major version of the MCP Python SDK: the servers stay on the v1 line
  (enforced by `tests/static_validate.py`) until a planned migration.
- Changes not yet released go under `## Unreleased` in this file.

- The bundled IR_Collect engine moves from 0.24.2 to 0.26.0 (SHA-256
  `28c498f7a76a06063518bf7c07a7125e13692cc42c33b802e1a472db97f6ea00`, taken
  from the verified v0.26.0 release ZIP). This updates the `BUNDLED_IRCOLLECT_SHA256`
  pin, `mcp-config.example.json`, `.agents/mcp_config.json`, the external-tools
  manifest, `usb-collect/CHECKSUMS.txt`, and the deployment checklists.
- The engine executable keeps the release file name `9SEC_EvidW.exe`, which
  IR_Collect has used since 0.25.1, instead of being renamed to
  `IR_Collect.exe`. The default engine path is now
  `External Tools/IR_Collect/9SEC_EvidW.exe`, and the USB kit runs
  `usb-collect/9SEC_EvidW.exe`. Put the v0.26.0 release binary there unchanged;
  an old `IR_Collect.exe` is no longer used, and an `IRCOLLECT_EXE` override
  must point at the new file.
- The USB field docs (`usb-collect/` manual, SOP, and README in both languages)
  now describe the two ForensicStrict confirmations that `COLLECT.bat` shows
  since IR_Collect 0.25.0: type `YES`, then `FORENSIC-STRICT`. Any other answer
  cancels with exit code 3. The docs also explain exit code 4: the collection
  finished, but with coverage gaps.

### Fixed

- An unknown `response_format` (for example a typo such as `evidence-v1`) is now
  refused before the tool runs, with an Evidence Envelope carrying
  `UNSUPPORTED_RESPONSE_FORMAT` and the allowed values. Before, the tool ran in
  full (for example Autoruns on the live host) and only then returned a plain
  error, discarding what it had collected. A blank value now means the default,
  like an empty one.
- `mcp-server/README.md` said the tools return the legacy format by default; they
  default to `response_format="evidence_v1"`, and legacy output is off unless
  `MYIRTEAM_LEGACY_RESPONSE_FORMAT=on`.

### Security

- `ir-collect` now refuses to run `IR_Collect.exe` when no SHA-256 pin is
  configured. Before, a custom `IRCOLLECT_EXE` without
  `IRCOLLECT_EXPECTED_SHA256` passed the integrity check unverified and ran.
  Every engine-backed tool (`analyze_artifact_folder`, `analyze_triage_zip`,
  `correlate_hosts`, `expand_investigation_graph`, and the gated
  `collect_triage_package`) now fails closed with `integrity.code:
  IRCOLLECT_PIN_MISSING` and an error naming `IRCOLLECT_EXPECTED_SHA256`. The
  refusal does not include the file's hash and tells the operator to take the
  pin from the manifest or vendor release; this is guidance, not a control,
  since `get_ircollect_info` still reports the hash. The default executable path keeps its
  built-in pin, so deployments using it are unaffected. The other integrity
  failures also carry a code (`IRCOLLECT_EXE_MISSING`, `IRCOLLECT_HASH_FAILED`,
  `IRCOLLECT_PIN_MISMATCH`). `get_ircollect_info` stays informational: it still
  reports the executable's SHA-256 and notes that engine operations refuse until
  a pin is set, and it normalises the pin the same way as the execution check,
  so the two always agree on whether it is set and matches.
- `run_ircollect`, the only function that launches `IR_Collect.exe`, now verifies
  the pin itself and raises `EngineIntegrityError` instead of running, so a caller
  cannot skip the check. It hashes the executable through a handle held until the
  process exits; on Windows the handle denies writers and deleters, closing the
  window in which the binary could be swapped between the check and the launch
  (previously minutes long, since evidence copy and ZIP extraction ran in
  between). The early per-tool check remains, so refusal still happens before any
  work. On non-Windows hosts a small race window remains.
- `get_ircollect_info` reports an unreadable executable in `error` instead of
  raising.
- The `deep-analysis` workflow now fails closed on integrity. Before, a sidecar
  that did not match its triage ZIP, or could not be verified, still led to
  analysis of the ZIP, and the workflow continued after `get_ircollect_info`
  without checking that the engine pin was set and matched. Now:
  - a new `engine-gate-decision` state continues to engine-backed analysis only
    when `IR_Collect.exe` exists, a pin is set, and `integrity.match` is true;
    otherwise only existing JSON reports may still be ingested;
  - before a ZIP is analyzed, `artifact-forensic/get_artifact_forensic_info`
    records the analyzer versions, integrity, roots, and limits, and
    `inventory_evidence_path` (non-recursive, no hashing) looks for the
    adjacent `<zip>.sha256` (name compared case-insensitively) instead of
    leaving the agent to find it, for every supplied ZIP before any is analyzed;
  - a truncated or incomplete parent inventory, a sidecar mismatch, or an
    incomplete verification stops the workflow.

  The AGY adapter, `AI_AGENT_GUIDE.md`, and their translations describe the same
  steps, and `tests/test_workflow_gates.py` pins the routing. A ZIP's parent
  directory must now also be under `ARTIFACT_EVIDENCE_ROOTS`.

- The `ir-collect` server now starts IR_Collect with stdin closed. Since
  IR_Collect 0.25.0, `-c` under a ForensicStrict profile asks for confirmation
  on the console. With an inherited stdin, that prompt would read the MCP
  JSON-RPC pipe. Now `collect_triage_package` gets exit code 3 and no ZIP, and
  its error message points to `COLLECT.bat` for ForensicStrict.

## 1.5.0 — 2026-12-04

Everything since the initial import (1.2.0). Versions 1.3.0 and 1.4.0 were
development versions on the same branch and were never released.

### Added

- **Investigation report template.** `templates/report-template.md`, served by
  `myirteam-core/get_report_template` and the `myirteam://report-template`
  resource: eleven sections covering assessment states, counter-evidence,
  MITRE ATT&CK, defanged IoCs, coverage and limitations, the SOC L1 to L2
  escalation decision, and chain of custody. Every workflow's dialog report
  uses it.
- **IoC export.** `myirteam-core/export_iocs` turns the report's assessed
  indicators into a STIX 2.1 bundle (Indicators, an optional Report, TLP 2.0
  marking) or CSV for a SIEM or threat intelligence platform. Only `CONFIRMED`
  and `LIKELY` indicators are exported by default, each must cite evidence IDs,
  defanged input is refanged, the default marking is `TLP:AMBER+STRICT`, each
  export creates new STIX objects (deduplicate re-imports by pattern), and CSV
  cells are protected against spreadsheet formulas. The content is returned in the chat,
  not written to a file.
- **Synthetic demo case** (`examples/demo-case`): a two-host intrusion as
  IR_Collect reports, a five-minute quickstart, an example report, and
  exercises. Runs on any operating system without `IR_Collect.exe`.
- **Report-only deep analysis.** When `IR_Collect.exe` is unavailable,
  `deep-analysis` can continue with `ir-collect/ingest_analysis_report` on
  existing reports and records the engine as a limitation.
- **Evidence ledger.** Evidence servers record every tool call in an
  append-only, hash-chained JSONL ledger; envelopes carry
  `provenance.ledger_ref` with `prev_record_hash`, so a report can anchor the
  ledger outside the host. The ledger core is the standalone, dependency-free
  `mcp-evidence-ledger` package, vendored under `packages/` and pinned by
  `packages/vendor-lock.json`.
- **Enforced boundaries.** MCP tool annotations checked against the manifest;
  a third gate (MCP elicitation with operator approval) for
  `collect_triage_package`; Claude Code hooks that switch a chat into
  investigation mode and deny shells, writes, subagents, and direct evidence
  reads.
- MCP prompts and resources for workflows and contracts, structured tool
  content, and an Autoruns summary view with snapshot paging
  (`read_autoruns_snapshot`).
- Developer tooling: `pyproject.toml`, ruff, mypy, a single pytest entry point
  for the standalone test scripts, a coverage floor, CI on Windows and Ubuntu
  (including a job without the MCP SDK), and Dependabot.
- Documentation: English README with Traditional Chinese and Japanese
  versions, an English `AI_AGENT_GUIDE.md` (now authoritative; the Traditional
  Chinese original became `AI_AGENT_GUIDE.zh-TW.md`, kept in step by a test),
  the same for `AGENTS.md` (`AGENTS.zh-TW.md`), core principles, a lab deployment checklist, and community files
  (contributing guide, code of conduct, issue and pull request templates,
  this changelog).

### Changed

- External tool SHA-256 pins live only in
  `External Tools/external_tools_manifest.json`; `portable_setup.py`
  regenerates the committed MCP configs from them.
- The `legacy` response format is refused unless the operator sets
  `MYIRTEAM_LEGACY_RESPONSE_FORMAT=on`; use `evidence_v1`.
- The ir-collect, local-forensic, and artifact-forensic servers are split into
  modules; tool names and arguments are unchanged.

### Fixed

- artifact-forensic crashes and silent gaps on malformed input.
- Process tree evidence loss and unhandled copy errors in local-forensic.
- The Autoruns category filter; truncated snapshot rows are now reported.
- Hash manifests written on Windows: `..\` traversal is now rejected on POSIX
  too.
- artifact-forensic inventories keep the provenance digest of a file over the
  hash budget, and report folders that cannot be listed (the result is
  `DEGRADED` or an error instead of a silent `SUCCESS`).

### Security

- Claude Code is denied edits to the guard hooks, their settings, their state,
  and the ledger at all times, not only during an investigation.

## 1.2.0 — 2026-07-27

Initial public import: the runtime-neutral MyIRTeam DFIR workspace with the
core, local-forensic, ir-collect, and artifact-forensic MCP servers,
machine-readable workflows, and the Evidence Envelope v1 contract.

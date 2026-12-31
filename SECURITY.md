# Security policy

## Reporting a vulnerability

Please use GitHub private vulnerability reporting or a private security advisory for
security issues in MyIRTeam. Do not attach endpoint evidence, event logs, memory images,
credentials, hostnames, user identifiers, or forensic reports to a public issue.

Public issues are appropriate for documentation and reproducible bugs that use only the
anonymous fixtures included in this repository.

## Evidence safety

For what bounded tool output may reach a language model, client-side file-access
caveats, air-gapped deployment, and local models, see [`PRIVACY.md`](PRIVACY.md).

The repository intentionally excludes `evidence/`, collected archives, reports,
machine-specific MCP configuration, and third-party executables. Contributors must use
synthetic or explicitly anonymized fixtures and stable assertions. Never commit real
incident evidence, even when the repository is private.

The MCP evidence allowlists, SHA-256 checks, read-only analysis contract, and gated live
collection controls are security boundaries. Changes to those controls require focused
tests and explicit review.

`collect_triage_package` evaluates deployment gates on every call, asks the operator
through MCP elicitation when required, and works on both legacy mid-call elicitation and
2026-07-28 `InputRequiredResult` retries. On 2026-07-28 the server returns the question
with a `request_state` token, and the client retries the call with that token and the
operator's answer in `input_responses`.

- The token is sealed with AES-256-GCM under a per-process key, bound to the ir-collect
  server, the tool name, and a digest of its arguments, and expires after 10 minutes.
  Forged, tampered, expired, or foreign tokens are rejected before collection starts. On
  stdio there is no authenticated caller, so the token is not bound to one; one server
  process serves one client.
- Each token is accepted once (`myirteam_common/mcp_server.py`). A client that retries
  the final round, for example after a timeout during a long collection, gets an error
  instead of a second collection; one operator approval starts at most one collection.
  A used token is recognized by its decrypted payload, not by its text, and is remembered
  until its lifetime has passed on the monotonic clock and its own `exp` has passed on the
  wall clock, so a clock set back does not make it usable again. A token is spent as soon
  as it is unsealed, before the SDK checks its binding, so a mismatched retry fails closed.
- The answer itself (`input_responses`) is not sealed. As in v1, the approval gate trusts
  the MCP client to relay the operator's answer.
- An `evidence_id` that already has a ZIP or `.sha256` sidecar in the collection
  directory is refused before the operator is asked, so a collection never overwrites
  earlier evidence.
- The pinned engine (Evidence-Workbench v0.33.0 and later) gives the collection output a
  protected DACL from the moment it is created (SYSTEM and Administrators when elevated),
  refuses an output path that goes through a link, junction, mount point or `subst` drive,
  and copies source files without following links
  ([GHSA-c276-mp3g-c3hp](https://github.com/9-Security/Evidence-Workbench/security/advisories/GHSA-c276-mp3g-c3hp)).
  Point `IRCOLLECT_COLLECT_DIR` at a folder on a local NTFS drive: output on FAT/exFAT or a
  network share cannot be protected, and `collection_coverage.json` in the ZIP says so.
- Ledger coverage: every call that reaches the tool body is sealed, including refusals.
  A call that ends before the body is not: the first round that only asks the question,
  and an answer the SDK rejects as not matching the approval form.

## Untrusted evidence input

Evidence files come from hosts that may be compromised, so parsers treat them as hostile.

- **Resource bounds.** Evidence ZIPs are opened through `open_bounded_zip`, which walks
  the central directory with constant memory before `zipfile` parses it and refuses it
  past the member limit or 64 MiB
  ([GHSA-gxv7-28pj-jx52](https://github.com/9-Security/MyIRTeam/security/advisories/GHSA-gxv7-28pj-jx52)).
  PE section entropy is computed once per distinct range and for at most twice the file
  size. A Hayabusa timeline run is stopped past 1 GiB of output and writes no error logs
  outside its run directory. EZ Tools, capa and YARA runs are bounded the same way.
- **Autoruns output.** Values from the host can contain tabs and line breaks, which the
  tab-delimited `autorunsc -ct` output cannot represent: a value holding a line break and a
  complete, correctly sized line could forge a row. The summary view
  (`collect_autoruns(view="summary")`, used by the workflows) therefore collects with
  `autorunsc -x`, whose XML escapes every value, one run per category selector. A DOCTYPE or
  entity declaration is refused; characters XML forbids are replaced and their rows flagged
  `invalid_xml_characters`; unknown elements are kept, flagged `unexpected_fields` and
  checked; and a selector whose output cannot be parsed is reported in `failed_selectors`
  while the others are still summarized. Output is capped at 64 MiB per selector and 256 MiB
  in all, read incrementally so the whole tree is never built; values are checked whole and
  then stored up to 32,768 characters (flagged `value_clipped`) and returned up to 4,096.
  Selectors run Logon, Services, Tasks, WMI and Winlogon first, in one 300-second budget; a
  selector the time or output budget left out is in `failed_selectors`, and one a row-limit
  truncation left unparsed is in `incomplete_selectors`.
  **Residual limit:** `view="full"` still returns the raw tab-delimited text for a human or
  agent to read; its rows are not parsed into flags, and a value holding a line break and a
  correctly sized line can forge a row there. The workflows use it only as a fallback for
  selectors whose XML failed, and report those categories' baseline as incomplete.
  The summary shows at most 200 flagged rows. Rows with more flags come first, but each flag
  keeps up to 8 slots for the rows with the fewest flags (`shown_for_flag`), so planted rows
  that carry every flag cannot push out every row with one rarer flag. A host can still hold
  enough planted rows per flag to fill the summary, so when `flagged_rows_paging_required` is
  true the workflow pages every flagged row with `flagged_only=true` before the baseline is
  complete.
- **Locked Python dependencies.** `requirements.lock.txt`, `requirements-dev.lock.txt` and
  `requirements-test.lock.txt` pin every package, including transitive ones, to one version and the SHA-256 of each
  published file; the documented installs, the container image and CI use
  `pip install --require-hashes --only-binary=:all:`, so a replaced or added package file is
  refused and no source archive is built with unchecked build dependencies. The lock
  trusts the files PyPI served when it was generated: review version changes in a lock
  update like any other dependency change.
- **Interpreter isolation.** The launcher and the servers run with `-E`, so `PYTHONPATH`,
  `PYTHONSTARTUP` and other `PYTHON*` variables from the MCP client cannot add code to
  them. Configs generated by `portable_setup.py` pass `-B -E` before `portable_mcp.py`;
  rerun it after upgrading.

## EZ Tools trust model

EZ Tools installers trust Authenticode signatures from a pinned ZimTech LLC subject,
issuer, and certificate thumbprint, because upstream serves only the newest build.
`Get-AuthenticodeSignature` may contact online revocation or chain-building services;
MyIRTeam does not rely on revocation status for install decisions. If a signing
certificate is compromised or mis-issued, remove it from `signer_thumbprints` and add
it to `revoked_thumbprints` in `external_tools_manifest.json`. Users may add a reviewed
thumbprint with `--trust-thumbprint`; the installer stores those in
`local_pins.json` under `user_trusted_thumbprints` (the recorded `signer_thumbprint` is
informational only).

A **tested build** is the whole tool folder whose digest matches the manifest
`tested_tree_sha256` value maintainers recorded after review. Before each run the
artifact-forensic MCP server checks the executable's SHA-256 pin and, for the .NET EZ Tools,
the digest of every file in the tool's folder (`<TOOL>_EXPECTED_TREE_SHA256`; the tested
build's value is built in, and `portable_setup.py` passes a signed local build's recorded
`tree_sha256`). For Hayabusa it also checks `encoded_rules.yml` and
`rules_config_files.txt` (`HAYABUSA_EXPECTED_RULES_SHA256`,
`HAYABUSA_EXPECTED_RULES_CONFIG_SHA256`; built in for the tested build). A tool without
the pins it needs is not run. The checked files and the tool's folder are opened through
handles that stay open until the tool exits; on Windows those handles deny writers and
deleters, a symbolic link, junction or other reparse point in the tool folder is refused,
and the tool is started from the real path of the held executable, so a link on the way
cannot be retargeted. A file that appears in the tool folder while the tool runs is
reported and the run's output is not used. Hayabusa, capa and YARA each run only from a
folder that holds nothing but their pinned files and a few named extras (Hayabusa's `rules/`
tree and old `logs/*.log` files, the `PLACE_TOOL_HERE.txt` placeholder, YARA's other
executables): a DLL, `.manifest`, `.config` or `.local` redirection folder next to them is
refused before the tool starts. The local-forensic Sysinternals tools (`autorunsc64.exe`,
`sigcheck64.exe`, `tcpvcon64.exe`, `handle64.exe`) are pinned by SHA-256 the same way
(`<TOOL>_EXPECTED_SHA256`, the tested build built in), run from held handles, and are refused
if `Sysinternals Suite/` holds anything but `.exe`, `.chm` and `.txt` files. MyIRTeam runs the
64-bit builds: the 32-bit ones extract and start an embedded 64-bit image that no pin covers.
`bootstrap_tools.py` installs a Sysinternals build only if its Authenticode signature is
valid, timestamped, issued to Microsoft Corporation and chains through a pinned Microsoft
code-signing CA to the pinned Microsoft root; a build other than the tested one also needs a
file version at least the tested one, and is recorded in `local_pins.json` for
`portable_setup.py`; its signature must also name the expected program
(`original_filename`, `product_name`), so another Microsoft-signed program renamed to a tool
name is refused. **Residual:** the folder rule prevents a planted file only before the run.
A held folder handle does not stop new files, so a DLL dropped while the tool runs can be
loaded; the second listing after the run only detects it (the output is discarded) and
misses a file that is removed again before the tool exits. Files the rule allows (another
signed `.exe`) are not hashed, and the rule compares long names, not 8.3 short names (setting
a short name needs administrator rights). Writing to the tool folder requires access to the
analyst machine: on a drive whose root grants Authenticated Users write access (the default
for a non-system drive such as `D:\`), restrict the MyIRTeam folder to Administrators, SYSTEM
and the analyst account, as `DEPLOYMENT_CHECKLIST.md` describes.
Run
`python bootstrap_tools.py --verify` to compare the installed tree with the local pin or
manifest `tested_tree_sha256` at any time.

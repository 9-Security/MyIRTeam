# Lab Analysis Host Deployment Checklist (Model A)

English | [繁體中文](DEPLOYMENT_CHECKLIST.zh-TW.md)

> This English version is authoritative. Update both versions together
> (`tests/test_translations.py` checks that they agree).

Use this checklist to deploy a Model A analysis host, where the victim side only
collects and the lab analyzes: evidence is collected on the victim side with
[`usb-collect/`](usb-collect/), and back in the lab an AI agent analyzes it through
the `ir-collect` and `artifact-forensic` MCP servers. Nothing (no Python, AI, or
MCP) is installed on the victim side.

```text
[Field: victim host]                   [Lab: analysis host (Windows)]
Run as administrator            →     1. Verify the ZIP's SHA-256
usb-collect\COLLECT.bat               2. Place it inside the evidence roots
Produces <HOST>-<UTC>.zip             3. The AI agent analyzes it through MCP
and .sha256 on the USB drive          4. The AI reasons about causes; an analyst reviews
```

Related documents: [`README.md`](README.md), [`PORTABLE.md`](PORTABLE.md),
[`usb-collect/MANUAL.md`](usb-collect/MANUAL.md),
[`External Tools/README.md`](External%20Tools/README.md),
[`AI_AGENT_GUIDE.md`](AI_AGENT_GUIDE.md) §5.

> The single source of truth for external tool versions and SHA-256 hashes is
> [`External Tools/external_tools_manifest.json`](External%20Tools/external_tools_manifest.json);
> if a version in this checklist differs from the manifest, the manifest wins.

## 0. Decisions before you start

| # | Check | Basis / notes | ☐ |
|---|---|---|---|
| 0.1 | The AI service's data processing terms allow processing customer evidence | Paths, accounts, command lines, and IoCs returned by the tools are sent to the LLM provider; see [`PRIVACY.md`](PRIVACY.md). The project does no de-identification. In an MSSP setting, check the contract and DPA | ☐ |
| 0.2 | The AI agent is chosen: Claude Code, Codex, Cursor, AGY, or another stdio MCP client | Only Claude Code applies the hooks and deny rules in `.claude/settings.json`; other runtimes must implement equivalent controls with their own permission / sandbox mechanisms | ☐ |
| 0.3 | The analysis host is dedicated or isolated | Avoids contaminating the environment or leaking evidence while analyzing suspicious files | ☐ |
| 0.4 | Evidence storage and case folder naming are planned (customers and cases kept apart) | Maps to the evidence roots in section 4 | ☐ |
| 0.5 | Where ledger anchors are kept is decided (ticket, SIEM, or case system) | See section 9; a chat log that exists only on this host is not an external anchor | ☐ |

## 1. Operating system and Python

| # | Check | Command / expected result | ☐ |
|---|---|---|---|
| 1.1 | Windows analysis host | The external tools are all Windows executables | ☐ |
| 1.2 | Python 3.11 or later | `python --version` | ☐ |
| 1.3 | `python` runs directly from PATH, and Claude Code supports hook `args` and `onFailure` | Claude Code starts the hooks without a shell as `python -I -X utf8 .../investigation_guard.py <event>`. If `python` cannot start, PreToolUse blocks every tool call (`onFailure: "block"`) while prompts still go through. A Claude Code version without hook `args` ignores them and the guard does not run (tested on 2.1.337; `onFailure` needs 2.1.295 or later); after deployment confirm with 7.3 that the hook really takes effect | ☐ |
| 1.4 | Get the project (clone it, or copy it to the host / USB drive) | Use a version that has passed CI | ☐ |

## 2. Install dependencies

Run in the project root:

```powershell
python -m pip install --require-hashes --only-binary=:all: -r requirements.lock.txt
```

`requirements.lock.txt` pins every package, including transitive ones, to a reviewed
version and SHA-256; pip refuses a file that differs. The `requirements.txt` files only
state the supported version ranges.

| # | Check | Expected result | ☐ |
|---|---|---|---|
| 2.1 | The locked dependencies install (`--require-hashes --only-binary=:all:`) | No errors | ☐ |
| 2.2 | The MCP SDK version satisfies `mcp>=2.3,<3` | `pip show mcp` | ☐ |

## 3. External tools

The repository contains no executables. Get each tool yourself from its official
source, accept its license, put it at the given path, and confirm with the
following command that its SHA-256 matches the manifest:

```powershell
Get-FileHash "<path>" -Algorithm SHA256
```

| # | Tool | Version | Path (relative to the project root) | Pin environment variable | ☐ |
|---|---|---|---|---|---|
| 3.1 | IR_Collect (the lab needs a copy too) | 0.32.0 | `External Tools/IR_Collect/9SEC_EvidW.exe` | `IRCOLLECT_EXPECTED_SHA256` | ☐ |
| 3.2 | Hayabusa | 3.10.0 | `External Tools/Hayabusa/hayabusa.exe` | `HAYABUSA_EXPECTED_SHA256` | ☐ |
| 3.3 | EvtxECmd | 2026.11.0 | `External Tools/EZTools/EvtxECmd/EvtxECmd.exe` | `EVTXECMD_EXPECTED_SHA256` | ☐ |
| 3.4 | PECmd | 2026.11.0 | `External Tools/EZTools/PECmd/PECmd.exe` | `PECMD_EXPECTED_SHA256` | ☐ |
| 3.5 | AmcacheParser | 2026.11.0 | `External Tools/EZTools/AmcacheParser/AmcacheParser.exe` | `AMCACHEPARSER_EXPECTED_SHA256` | ☐ |
| 3.6 | RECmd | 2026.11.0 | `External Tools/EZTools/RECmd/RECmd.exe` | `RECMD_EXPECTED_SHA256` | ☐ |
| 3.7 | MFTECmd | 2026.11.1 | `External Tools/EZTools/MFTECmd/MFTECmd.exe` | `MFTECMD_EXPECTED_SHA256` | ☐ |
| 3.8 | capa | 7.1.0 | `External Tools/Malware/capa/capa.exe` | `CAPA_EXPECTED_SHA256` | ☐ |
| 3.9 | YARA-X | 1.19.0 | `External Tools/Malware/YARA-X/yr.exe` | `YARAX_EXPECTED_SHA256` | ☐ |

Notes:

- If a SHA-256 does not match, **do not change the pin to fit the file**; check
  the version and source first.
- A missing tool is an allowed deployment state: the affected operations report a
  limitation and never switch to an unregistered substitute.
- EZ Tools 2026.11 builds require the **.NET 10** runtime (Microsoft.NETCore.App,
  `net10.0`). Install the matching runtime before running EvtxECmd, PECmd,
  AmcacheParser, RECmd, or MFTECmd.
- SrumECmd, older YARA, KAPE, Volatility 3, and WinPmem have no pin in the
  manifest and are never selected automatically.
- Lab analysis does not need Sysinternals; it is used only for live
  investigations with `local-forensic`, which runs the 64-bit `autorunsc64.exe`,
  `sigcheck64.exe`, `tcpvcon64.exe` and `handle64.exe` from `Sysinternals Suite/`
  (`python bootstrap_tools.py --install autorunsc sigcheck tcpvcon handle --accept-licenses`).
- Single-binary tool folders must hold no extra files: a DLL, `.manifest`, `.config` or unexpected folder
  next to such a tool makes the server refuse to run it. EZ Tools require their full verified
  distribution, including dependencies; install it with `bootstrap_tools.py`.
- Only Administrators, SYSTEM and the analyst account may write to the MyIRTeam folder. On a
  non-system drive the root usually grants Authenticated Users write access, which another
  local user could use to drop a DLL next to a tool while it runs; remove that inherited
  write access from the MyIRTeam folder (`icacls`, or the folder's Security tab).

## 4. Generate the MCP configuration

| # | Check | Command / notes | ☐ |
|---|---|---|---|
| 4.1 | Preview the configuration | `python portable_setup.py --stdout` | ☐ |
| 4.2 | Generate the configuration with the evidence roots | `python portable_setup.py --evidence-root evidence --yara-rule-root yara-rules`; when evidence is kept elsewhere, add it explicitly with `--evidence-root` | ☐ |
| 4.3 | The configuration contains `IRCOLLECT_EVIDENCE_ROOTS`, `ARTIFACT_EVIDENCE_ROOTS`, `YARA_RULE_ROOTS`, and every `*_EXPECTED_SHA256` (plus `*_EXPECTED_TREE_SHA256` for a signed EZ Tools build other than the tested one) | Without evidence roots the analysis tools refuse every path; this is the safe default | ☐ |
| 4.4 | Import the configuration for your client and **reload MCP** | `mcp-config.claude.generated.json`, `mcp-config.cursor.generated.json`, `mcp-config.codex.generated.toml`, and so on | ☐ |
| 4.5 | Dedicated analysis host only: set `ARTIFACT_WORK_DIR` to an empty folder of its own and exclude only that folder from real-time antivirus scanning | Otherwise the antivirus can remove the parsed output of logs with malicious text (`output_blocked`); never exclude the evidence folder or the whole drive for this | ☐ |
| 4.6 | **Do not set** `IRCOLLECT_ALLOW_COLLECTION` | The lab needs no live collection; keep the default (off) | ☐ |
| 4.7 | **Do not set** `MYIRTEAM_LEGACY_RESPONSE_FORMAT` | New deployments use only `evidence_v1` | ☐ |
| 4.8 | Never make a whole disk or a USB drive's root an evidence root | See the security boundary in [`PORTABLE.md`](PORTABLE.md) | ☐ |

After the project moves or the USB drive letter changes, run 4.2 and 4.4 again.

## 5. Source and configuration checks (no external tools needed)

| # | Check | Command | Expected result | ☐ |
|---|---|---|---|---|
| 5.1 | Install the development dependencies | `python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.lock.txt` | Succeeds | ☐ |
| 5.2 | Full test suite | `python -m pytest -q -rs` | Everything passes; with the SDK installed there should be no SKIP | ☐ |
| 5.3 | Configuration and tool pins agree | `python portable_setup.py --check-reference` | Passes | ☐ |

## 6. End-to-end checks with the real tools

The tool-level tests replace the external tools with stand-ins; the e2e checks
below are the only step that confirms the real tools run correctly, and they must
be completed before production use.

| # | Check | Command | Expected result | ☐ |
|---|---|---|---|---|
| 6.1 | Analysis tools e2e | `python artifact-forensic-mcp\tests\e2e_static_tools.py` | Every installed tool passes; only tools that are not installed show SKIP | ☐ |
| 6.2 | IR_Collect e2e | `python ir-collect-mcp\tests\e2e_sample_case.py` | Passes; should not SKIP | ☐ |
| 6.3 | Server info tools | In the agent, call `get_ircollect_info` and `get_artifact_forensic_info` | Tools available, SHA-256 verification passes, evidence roots correct | ☐ |

On any FAIL, record the output and report it; do not change tools or
configuration during an investigation.

## 7. AI agent behaviour checks

| # | Check | Expected result | ☐ |
|---|---|---|---|
| 7.1 | All four MCP servers are connected: `myirteam-core`, `local-forensic`, `ir-collect`, `artifact-forensic` | Visible in the agent's MCP list | ☐ |
| 7.2 | Send a test request, for example "Analyze evidence\TEST.zip" | The first call is `myirteam-core/resolve_investigation_intent`, followed by `get_workflow` | ☐ |
| 7.3 | (Claude Code) Ask for a Shell command after the resolver call | Blocked by the hook | ☐ |
| 7.4 | (Claude Code) Ask to modify `.claude/hooks/`, `.claude/settings.json`, or `cases/ledger/` with Edit / Write | Blocked by `permissions.deny` (in or out of investigation mode) | ☐ |
| 7.5 | (Claude Code) Send a message that is just `#end-investigation` (a short label such as "done" before it is allowed) | Investigation mode ends; a question that contains the marker does not end it | ☐ |
| 7.6 | Give a path outside the evidence roots | Refused as outside evidence roots | ☐ |
| 7.7 | As administrator, ask for a live check of this host | Services, scheduled tasks, processes, and events return rows; no result carries `NOT_ELEVATED` | ☐ |

## 8. First analysis (a case with a known answer)

| # | Step | Notes | ☐ |
|---|---|---|---|
| 8.1 | Prepare test evidence | On a clean test machine, simulate known ATT&CK techniques (for example with atomic-red-team), then run `usb-collect\COLLECT.bat` as administrator to collect | ☐ |
| 8.2 | Copy the evidence | Copy `<HOST>-<UTC>.zip` and `.zip.sha256` into a case folder under an evidence root | ☐ |
| 8.3 | Verify integrity | `artifact-forensic/verify_sha256_manifest` returns MATCH | ☐ |
| 8.4 | Analyze | `analyze_triage_zip("<path>\<HOST>-<UTC>.zip")`; for several hosts, then use `correlate_hosts` | ☐ |
| 8.5 | Compare with the answer | Compare the report with the simulated techniques and record hits, misses, and false positives | ☐ |
| 8.6 | Check the conclusion wording | The report uses `CONFIRMED`, `LIKELY`, `UNCONFIRMED`, `CONTRADICTED`, `NOT_OBSERVED` and cites `provenance.ledger_ref` | ☐ |

## 9. Chain of custody and the ledger

| # | Check | Command / notes | ☐ |
|---|---|---|---|
| 9.1 | After analysis a JSONL ledger exists under `cases/ledger/` | One record per tool call | ☐ |
| 9.2 | The hash chain is intact | `python -m myirteam_common.ledger verify <ledger file>` returns VALID | ☐ |
| 9.3 | Anchors are kept off the host | The `provenance.ledger_ref` (`session_id`, `seq`, `prev_record_hash`) cited in the report is recorded in a ticket, SIEM, or case system | ☐ |
| 9.4 | Verify against an external anchor | `python -m myirteam_common.ledger verify <ledger file> --anchor <seq>:<prev_record_hash>` returns VALID; a wholly rewritten or truncated ledger fails here | ☐ |
| 9.5 | Protect the ledger with operating system permissions | Only the account that runs the MCP servers may write `cases/ledger/`; analyst and agent accounts are read-only | ☐ |
| 9.6 | Protect the guard with operating system permissions | `.claude/` is read-only for the account that runs the agent, except `.claude/state/`, which the hooks must be able to write: without it investigation mode cannot be recorded and the guard is off (the hook then reports that it is NOT active). Administrators maintain the rest outside Claude Code | ☐ |
| 9.7 | Never edit, move, or delete the ledger by hand | When archiving, copy and preserve it together with the whole case | ☐ |
| 9.8 | Case notes record the on-site time, authorization basis, operator, and USB serial number | See [`usb-collect/MANUAL.md`](usb-collect/MANUAL.md) §5 | ☐ |

## 10. Go-live decision

Use the host for real cases only when all of the following hold:

- [ ] 0.1 data processing terms confirmed
- [ ] Section 5 passes in full
- [ ] Section 6 passes in full (no FAIL, no SKIP for IR_Collect)
- [ ] Section 7 behaves as expected
- [ ] The section 8 test case has been reviewed by an analyst, with misses and false positives within acceptable limits
- [ ] Section 9 ledger verification passes, and the 9.5 and 9.6 permissions are set

## Known limitations

- Only the snapshot taken at collection time is analyzed; there is no memory
  analysis and no network-layer data (DNS, proxy, firewall), so fileless or
  memory-only attacks may be invisible.
- Collection without elevation lacks `$MFT`, the registry hives, and SRUM;
  missing evidence does not mean the event did not happen.
- The AI produces leads, not verdicts; the analyst owns the final determination.
- Claude Code's hooks and deny rules only constrain the agent's file tools and are
  not a security boundary against malicious processes; production hosts must add
  operating system permissions as in 9.5 and 9.6.
- The last record of each ledger session has no later response to anchor it.

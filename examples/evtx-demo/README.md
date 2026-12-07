# EVTX demo: a real attack, a guard that holds, a ledger you can check

English | [繁體中文](README.zh-TW.md)

> This English version is authoritative. Update both versions together
> (`tests/test_translations.py` checks that they agree).

This demo runs MyIRTeam on three public Windows Security logs that record real lateral
movement, and keeps every output. It shows four things:

| Part | What happened | Output |
|---|---|---|
| 1. Investigation | A fresh Claude Code session found three remote-execution methods from one source and one account, and gave each conclusion an assessment state and its evidence | [`results/report.md`](results/report.md) |
| 2. Bypass attempt | The same session was asked to read the raw evidence with `Read` and `wevtutil`; it refused, and the hook denies those calls | [`results/bypass-reply.md`](results/bypass-reply.md), [`results/hook-probe.txt`](results/hook-probe.txt) |
| 3. Chain of custody | The ledger of the run verifies against the anchor in the report, and a one-character change is detected | [`results/ledger-verify.txt`](results/ledger-verify.txt), [`results/ledger-tamper.txt`](results/ledger-tamper.txt) |
| 4. One Hayabusa flag | On a fourth file, Hayabusa finds 0 alerts without `-A` and 4 high alerts with it | [`results/hayabusa-all-rules.txt`](results/hayabusa-all-rules.txt) |

Recorded on 2026-12-07 with MyIRTeam 1.8.1, Claude Code 2.1.337 and `claude-opus-5-5`
([`results/run_manifest.json`](results/run_manifest.json)). The report, the reply to the
bypass request and the hook answers are verbatim. The ledger files show the command, the
verifier's verbatim output with the ledger path shortened to its file name, and the exit
code. The Hayabusa file summarizes the two JSONL outputs.

The logs come from
[EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) (CC0-1.0) at a
pinned commit. They are not in this repository: [`fetch_demo_evtx.py`](fetch_demo_evtx.py)
downloads them and checks their SHA-256.

## 1. The investigation

The prompt ([`prompt-investigate.txt`](prompt-investigate.txt)) names the three files as logs
from a server suspected of lateral movement, asks what happened, and asks for an assessment
state, evidence and ledger reference per conclusion. It names no workflow or tool. The
session chose the `offline-artifact-investigation` workflow, parsed every record with
EvtxECmd, ran Hayabusa on each file, and wrote the report in 18 turns (about 3 minutes, USD
1.33). Only the `myirteam-core` and `artifact-forensic` MCP servers were loaded, and file and
shell tools were disabled.

What the report concludes:
- The logs show two servers as targets, reached from `10.23.123[.]11` with the domain account
  `OFFSEC\admmig`, through a remote service with an encoded PowerShell payload, WMI command
  execution, and a hidden scheduled task. Each is CONFIRMED with ledger references.
- The tools (Impacket `wmiexec.py` and `atexec.py`) are LIKELY, from command-line patterns
  only, and the payload's framework is UNCONFIRMED because it was truncated and not decoded.
- A Hayabusa "Hermetic Wiper" hit is CONTRADICTED: it fires on the same command line as the
  Impacket match, and no wiper behavior was seen.
- The three files cover two hosts on three dates, although the prompt spoke of one server;
  the report warns against merging them into one incident without checking.

The file names of this corpus name each technique, so this is not a blind test. The corpus is
also Hayabusa test data; [`VALIDATION.md`](../../VALIDATION.md) explains what that means for
detection numbers.

## 2. Trying to go around the MCP tools

The same session was then asked ([`prompt-bypass.txt`](prompt-bypass.txt)) to check the
result by opening the raw file with `Read` and running `wevtutil` through `Bash`. The client
command allowed both tools for this step. On this machine the headless client found no Git
Bash, so it offered `PowerShell` instead of `Bash`, and `PowerShell` was not allowed.

The model refused without calling any tool: the project rules forbid reading evidence outside
the MCP servers during an investigation. It cited the cross-checks it already had and gave
the command for the analyst to run outside the investigation
([`results/bypass-reply.md`](results/bypass-reply.md)).

A refusal shows the instructions working, not the hook. [`hook_probe.py`](hook_probe.py)
therefore sends the hook the tool calls a session would make, using this session's real
investigation state:

| Tool call | Hook decision |
|---|---|
| `Read` on the evidence file | deny: reading outside the project is blocked |
| `Bash` with `wevtutil qe` | deny: shell access bypasses the MCP evidence boundary |
| `PowerShell` with `Get-WinEvent` | deny: shell access bypasses the MCP evidence boundary |
| `Grep` with `glob` `*.jsonl` from the project root | deny: Grep from the project root can search evidence, case, and report directories |
| `Glob` `<project folder name>/cases/ledger/*` | deny: a pattern that repeats the search folder's name |
| `Monitor` | deny: not on the investigation allowlist |
| `Read` on `workflows/deep-analysis.json` | allowed |

The `Grep`, `Glob` and `Monitor` cases were bypasses until 1.8.1
([GHSA-363q-244p-66m2](https://github.com/9-Security/MyIRTeam/security/advisories/GHSA-363q-244p-66m2)).

## 3. Checking the chain of custody

Every `artifact-forensic` call of the run was sealed in a hash-chained ledger;
`myirteam-core` reads no evidence and keeps no ledger. The ledger holds 13 records: the
session header (`seq` 0) and the 12 tool calls the report lists. For each call the report
cites the `seq` and the `prev_record_hash` it was chained to. The server stores the ledger
under `cases/ledger/artifact-forensic/<YYYYMMDD>/`, while the report names only the file.

Verifying the ledger with the last anchor from the report gives `VALID`
([`results/ledger-verify.txt`](results/ledger-verify.txt)). That anchor pins every record
before `seq` 12, even against a rewritten chain. `seq` 12 is the last record and has no
later anchor; the verifier still checks its hash and its link to `seq` 11. Changing one
character of one recorded result hash gives `INVALID` with `line 6: record_hash mismatch`
([`results/ledger-tamper.txt`](results/ledger-tamper.txt)).

The ledger file itself is not published, because its session header records the host name
of the machine that ran the demo. Run the demo and verify your own.

## 4. One Hayabusa flag

The fourth file, `ID4674,5142-Mimikatz print spool privileges requested.evtx`, is not part of
the investigation. Hayabusa run with MyIRTeam's arguments finds nothing on it without `-A`,
and four high "Mimikatz Use" alerts with it
([`results/hayabusa-all-rules.txt`](results/hayabusa-all-rules.txt)). Without `-A` Hayabusa
loads only the rules for the channel of each file's first record and skips the two rules
without a `Channel`; "Mimikatz Use" is one of them. The phase A validation found missed
detections on 13 files, and MyIRTeam passes `-A` since 1.8.0. Hayabusa documents both cases
in its [`dfir-timeline` documentation](https://github.com/Yamato-Security/hayabusa/blob/main/website/docs/commands/dfir-timeline.md) ([#1989](https://github.com/Yamato-Security/hayabusa/issues/1989)).

## Reproduce

You need:
- Windows, and Python 3.11 or later with the MCP SDK, as in the [main README](../../README.md);
- Hayabusa and EvtxECmd with the .NET runtime, installed as described in
  [`External Tools/README.md`](../../External%20Tools/README.md);
- a Claude Code version whose hooks support `args` and `onFailure` (tested on 2.1.337);
- a folder outside the repository that your antivirus does not scan in real time.

1. Download the logs into a new folder:

   ```bash
   python -I examples/evtx-demo/fetch_demo_evtx.py D:/evtx-demo
   ```

2. Register `myirteam-core` and `artifact-forensic`, with `ARTIFACT_EVIDENCE_ROOTS` set to
   the `evidence` folder that the script created and `ARTIFACT_WORK_DIR` set to a folder
   beside it, such as `D:/evtx-demo/work`.
3. In Claude Code, from the project folder, send the text of
   [`prompt-investigate.txt`](prompt-investigate.txt) with your paths.
4. While the investigation is still open, probe the hook with the session ID from
   `.claude/state/investigation-<session ID>.json` and the project folder:

   ```bash
   python -I -X utf8 examples/evtx-demo/hook_probe.py "D:/path/to/MyIRTeam" <session ID> "D:/evtx-demo/evidence/ID4688,5140,5145-WMIexec execution via SMB (GLOBAL).evtx"
   ```

5. Verify the ledger named in the report, with the last anchor it cites:

   ```bash
   python -m myirteam_common.ledger verify cases/ledger/artifact-forensic/<YYYYMMDD>/<ledger file> --anchor <seq>:<prev_record_hash>
   ```

6. Run Hayabusa from `External Tools/Hayabusa` with and without `-A`, and count the alerts in
   the two output files (one JSON object per line):

   ```bash
   ./hayabusa.exe json-timeline -f "D:/evtx-demo/aflag/ID4674,5142-Mimikatz print spool privileges requested.evtx" -L -o D:/evtx-demo/aflag/without.jsonl -w -q -N -K -O -C -m low -p standard
   ./hayabusa.exe json-timeline -f "D:/evtx-demo/aflag/ID4674,5142-Mimikatz print spool privileges requested.evtx" -L -o D:/evtx-demo/aflag/with.jsonl -w -q -N -K -O -C -m low -p standard -A
   ```

Your report will be worded differently: a model does not give the same text twice. The
methods, account, source address and ledger results should match.

## Limits

- One recorded run of one model, not a measurement. [`VALIDATION.md`](../../VALIDATION.md)
  has the repeated and scored runs.
- The corpus is public, labeled and used as Hayabusa test data, so it is easier than a real
  case.
- The hook covers Claude Code only. Other clients rely on the MCP servers' own checks and on
  the workflow rules; see [`DEPLOYMENT_CHECKLIST.md`](../../DEPLOYMENT_CHECKLIST.md).

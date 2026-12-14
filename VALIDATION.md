# Validation

English | [繁體中文](VALIDATION.zh-TW.md)

> This English version is authoritative. Update both versions together
> (`tests/test_translations.py` checks that they agree).

This document reports how MyIRTeam was checked against public DFIR data, what the numbers
mean, and what they do not show. Every result here can be reproduced: the harness, answer
keys, scorers, per-file results and run manifests are in [`validation/`](validation/README.md).
Raw evidence is never in this repository.

## Summary

| Check | Data | Result | What it measures |
|---|---|---|---|
| Phase A, labeled | EVTX-to-MITRE-Attack, 291 attack EVTX files | 146 of 290 files (50%) got a medium-or-higher alert on a labeled event ID; 282 of 289 (98%) had every labeled event ID parsed | Tool layer: EvtxECmd and Hayabusa through MyIRTeam |
| Phase A, benign | evtx-baseline v0.8.5, 682 EVTX files, 1,026,289 events | 5.15 medium-or-higher and 0.049 high-or-higher alerts per 1,000 events | False-positive load on clean Windows logs |
| Phase B, end to end | Stolen Szechuan Sauce, 2 hosts, 19 scored facts | Mean 7.3 of 19, worst 6 of 19, over 3 runs; no fact contradicted by the key | A fresh Claude session running the `deep-analysis` workflow |
| Phase C, Linux UAC | CAM-LDS, 5 scenarios, 16 hosts repackaged as UAC collections | 15 of 15 attack steps the engine's Linux rules are built for got a lead, not a detection rate because most of these rules were written from this data; 3 leads outside the listed steps, all an administrator stopping Suricata; 8 more steps are coverage gaps | Tool layer: the IR_Collect engine's Linux Guided Hunt through ir-collect |

Read these as pipeline and recall checks, not as an accuracy rate:
- the attack corpus is also Hayabusa test data (see Limits below);
- phase B is one public case;
- the Linux rules scored in phase C were tuned, and many of them written, while that data was in view.

## Phase A: tool level

Phase A runs no model. [`validation/run_tool_level.py`](validation/run_tool_level.py) calls the
same server functions an agent reaches through MCP, on every EVTX file of two corpora, and
[`validation/score_tool_level.py`](validation/score_tool_level.py) scores the results.

### Labeled attack logs

[EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) by Michel de
Crevoisier (CC0-1.0, commit `474856008f037ccd42753f02a631b42690195829`) files each sample under
its ATT&CK tactic and technique and names the event IDs it contains, which gives the answer key
([`validation/answer_keys/evtx-to-mitre-attack.json`](validation/answer_keys/evtx-to-mitre-attack.json)).

Run at commit `f0df7276fd034dd5ae0e99552629fa9c8a495a7c` (clean tree) with Hayabusa 3.10.0 and
EvtxECmd 2026.11.0; Wilson 95% intervals in brackets:

| Metric | Result |
|---|---|
| Parsed | 291 / 291 (100%) [99%, 100%] |
| Every labeled event ID present in the parsed output | 282 / 289 (98%) [95%, 99%] |
| Medium-or-higher alert on a labeled event ID | 146 / 290 (50%) [45%, 56%] |
| File got any medium-or-higher alert | 160 / 291 (55%) [49%, 61%] |
| File got any high-or-higher alert | 113 / 291 (39%) [33%, 45%] |
| File got any low-or-higher alert | 189 / 291 (65%) [59%, 70%] |

The corpus has 293 files: the 2 `Antivirus/` samples are reported separately, 1 attack file
names no event IDs (hence 290), and 1 file's EvtxECmd output was cut off (hence 289).

The event-matched row is the closest to recall: the alert sits on an event the label names,
though it is not checked against the technique (Hayabusa output through MyIRTeam carries no
ATT&CK tags). The per-tactic breakdown, the 131 files without a medium-or-higher alert, and the
metric definitions are in
[`validation/results/evtx-to-mitre-attack/summary.json`](validation/results/evtx-to-mitre-attack/summary.json).

This check found a product bug. Without `-A`, Hayabusa loads only the rules for the channel of
each file's first record and skips the two rules without a `Channel`, so 13 files that mix
channels or match one of those rules dropped medium-or-higher detections. Hayabusa now warns
about mixed-channel files in its [`dfir-timeline` documentation](https://github.com/Yamato-Security/hayabusa/blob/main/website/docs/commands/dfir-timeline.md) after our report
([#1989](https://github.com/Yamato-Security/hayabusa/issues/1989)). MyIRTeam now passes `-A` to load every rule. Before the fix:
- 147 files had a medium-or-higher alert;
- 134 had one on a labeled event ID.

The earlier run is kept in
[`before-hayabusa-all-rules/`](validation/results/evtx-to-mitre-attack/before-hayabusa-all-rules/README.md).

### Benign baseline

[evtx-baseline](https://github.com/NextronSystems/evtx-baseline) by Nextron Systems (Apache-2.0,
release v0.8.5, `win10-client` and `win2022-evtx`) holds logs from clean Windows systems. The
run used the same commit and tools as above, with `--max-file-bytes` raised from the 256 MiB
default to 1 GiB. That includes the win10-client Sysmon log (762 MiB), which holds 73% of the
events and 92% of the medium-or-higher alerts; a run with the default skips it and gives
different numbers.

| Source | Files | Events | Medium+ alerts | High+ alerts |
|---|---|---|---|---|
| win10-client | 352 | 784,156 | 5,016 | 43 |
| win2022-evtx | 330 | 242,133 | 271 | 7 |
| Total | 682 | 1,026,289 | 5,287 | 50 |

The `-A` fix did not change these totals or rates. Alerts by rule title cover only the rows the
harness kept: 1,431 of the 5,287, because the win10-client Sysmon log reached the 1,000-row cap.
In that sample a few rules that fire on normal administration lead, "Raw Access Read" first
(853). Every alert is a lead for the analyst, not a verdict. Details are in
[`validation/results/evtx-baseline/summary.json`](validation/results/evtx-baseline/summary.json).

## Phase B: end to end

[The Stolen Szechuan Sauce](https://dfirmadness.com/the-stolen-szechuan-sauce/) by DFIR Madness
(free for teaching and learning with credit; no formal license) is a two-host intrusion: a domain controller and a desktop. Triage packages were extracted from
the disk images. Three fresh Claude sessions then each ran the `deep-analysis` workflow and
wrote a report. The answer key
([`validation/answer_keys/szechuan-case001.json`](validation/answer_keys/szechuan-case001.json))
holds 19 facts a triage package can show, restated from the
[publisher's answers](https://dfirmadness.com/answers-to-szechuan-case-001/), which the publisher
calls functional, not final.

| Run | Facts confirmed (of 19) | Time | Cost (USD) |
|---|---|---|---|
| 1 | 8 | 6 min | 2.99 |
| 2 | 8 | 6 min | 2.63 |
| 3 | 6 | 5 min | 1.92 |

No report asserted a fact the key contradicts; gaps were reported as `NOT AVAILABLE`,
`NOT_OBSERVED` or `UNCONFIRMED` with the reason.

Every run found:
- the breach and the RDP entry from 194.61.24.102;
- the Administrator account;
- RDP lateral movement;
- the users on both hosts.

None found:
- the brute force;
- the malware's System32 path and move;
- persistence;
- the `secret.zip` and `loot.zip` archives, access to `Szechuan Sauce.txt`, and the Beth file swap;
- the timestomp.

These runs used commit `ec3d83bdd10872147a20c95e975e977c54a32fef` (`claude-opus-5-5`, Claude
Code 2.1.337). The reports traced the misses to limits of the tool layer, not to missing
evidence. Those limits are fixed in later commits, not yet released (see the Unreleased section
of [`CHANGELOG.md`](CHANGELOG.md)):
- parsers now filter and page;
- large results fit the client;
- Hayabusa counts low-level rules;
- ZIP and folder inventories page;
- Amcache without its logs parses.

A rerun on the current code has not been scored yet. Until then, these numbers describe the
earlier version. The full reading guide, reports and per-item decisions are in
[`validation/results/szechuan-case001/`](validation/results/szechuan-case001/README.md).

## Phase C: Linux UAC collections

Phase C runs no model. It checks the Linux route added in 1.9.0: a UAC collection analyzed by
the IR_Collect engine v0.28.0 through `ir-collect`'s `analyze_artifact_folder`, the call an agent
makes in the `deep-analysis` workflow.

[CAM-LDS](https://zenodo.org/records/18861762) by the AIT Austrian Institute of Technology
(CC BY 4.0) records five attack scenarios against a small Linux network. For each host it
publishes the logs under `/var/log` and the configuration under `/etc`, and for each scenario
the attacker's own command log with timestamps.
[`validation/cam_lds_to_uac.py`](validation/cam_lds_to_uac.py) verifies each archive's SHA-256
and repackages every host as a UAC collection. The SIEM host and the attacker host are left out,
which gives 16 hosts.

The answer key ([`validation/answer_keys/cam-lds-uac.json`](validation/answer_keys/cam-lds-uac.json))
maps each attack step to the host that should show it and to an ATT&CK technique. A step is
scored only when the engine has a rule built for that behaviour and the evidence the rule needs
is in the collection. Every other step is a coverage gap with its reason.

Run at commit `0f5c86c` with engine v0.28.0 (`9SEC_EvidW.exe` SHA-256 `b2639874…c739ad`):

| Metric | Result |
|---|---|
| Hosts analyzed | 16 / 16, all recognized as UAC |
| Scored attack steps with a lead | 15 / 15 |
| Unix leads on hosts or steps the key does not list | 3 (Medium) |
| Steps not scored: no rule for the behaviour | 5 |
| Steps not scored: evidence not in the published data | 2 |
| Steps not scored: no execution record | 1 |

**15 of 15 is not a detection rate.** The command rules of v0.28.0 were written for attack steps
that v0.27.0 missed on this same data, so they had to find them here. The run shows that the
rules work through the whole pipeline. How they do on other data has not been measured.

The scored steps with a lead:
- video servers: account creation (`GH-UNIX-ACCT-003`), `linpeas.sh` on two hosts
  (`GH-UNIX-RECON-001`), reads of `/etc/shadow` on two hosts (`GH-UNIX-CRED-001`), a sudo pager
  escape (`GH-UNIX-PRIVESC-001`), a root SSH key (`GH-UNIX-SSHKEY-002`), a write to
  `/etc/ld.so.preload` (`GH-UNIX-PRELOAD-001`) and a systemd unit that starts an implant
  (`GH-UNIX-PERSIST-004`);
- repository server: SSH password guessing followed by a login (`GH-UNIX-SSHBRUTE-001`) and a
  read of `/etc/shadow` (`GH-UNIX-CRED-001`);
- file share: a cron job that downloads and runs a script, as configuration
  (`GH-UNIX-PERSIST-001`) and as audited executions (`GH-UNIX-SHELL-001`), the ransomware binary
  started through the dynamic loader (`GH-UNIX-EXEC-001`) and deleted backups
  (`GH-UNIX-IMPACT-001`).

The three leads outside the key are `GH-UNIX-IMPACT-002` on the firewall host of three
scenarios. An administrator account stopped the Suricata service there, and the attacker's log
has no such step. The command did run, but it was not part of the attack, so count these as
false alarms.

The gaps show what the Linux route does not cover yet:
- No rule: a web exploit, implants placed in system paths, ransomware encryption, stopping a
  service that is not a logging or security service.
- Not in the published data: two scenarios edit a script under `/usr/share`, which CAM-LDS does
  not ship. A UAC collection with a profile that covers it would hold it. In one of them the
  audit log does record the `sed` command, but no rule reads it.
- No execution record: the attacker's log lists `userdel -f john`, but neither the audit log nor
  `auth.log` on that host records it.

Changes since the first run: with engine v0.27.0 at commit `7022179`, 4 of 4 scored steps had a
lead, 17 steps were not scored, and no lead was outside the key. Nine of those 17 steps are
scored now. Two steps were added to the key on 2026-12-13: the first key missed the read of
`/etc/shadow` on the repository server, and the start of the ransomware binary is now separate
from the encryption, which still has no rule.

Per-host results and the run manifest are in
[`validation/results/cam-lds-uac/`](validation/results/cam-lds-uac/summary.json).

## Limits

- **Circularity.** EVTX-to-MITRE-Attack is copied into Yamato-Security's
  hayabusa-sample-evtx, which Hayabusa's own tests use. SigmaHQ whitelists known false
  positives found on evtx-baseline. Phase A therefore shows the pipeline works and how much
  the rules surface. It is not an independent detection rate.
- **One public case.** Szechuan and its answers are published with many write-ups, so the
  model may have seen them. The runs cite only what the tools returned, but an independent
  number needs a hold-out set that is not public.
- **Model review.** Phase B decisions were made by the orchestrating Claude session and
  checked by a second model (AGY `gemini-4-neon-xhigh`), not by a human examiner. Each
  decision is in `review-N.json`.
- **Not IR_Collect packages.** The Szechuan packages were extracted with dissect.target, so
  the IR_Collect engine classified them as `unrecognized`. The runs used `artifact-forensic`,
  the supported route for third-party collections at that time. Since 1.11.0 the engine
  reads Windows files under their original paths too; the phase B numbers above describe the
  older version.
- **Live triage is not measured.** All phases use offline evidence. They did not show that live
  lists came back empty in every version before 1.11.0 (see [`CHANGELOG.md`](CHANGELOG.md)).
  The tests run the real collection scripts now, but the accuracy of a live investigation has no score.
- **Phase C is not a hold-out.** The Linux rules up to engine v0.28.0 were tuned while CAM-LDS
  was in view, and the command rules of v0.28.0 were written for steps missed here. Its answer
  key was written by the maintainers from the attacker's command log. Read it as proof that the route works and as a map of its gaps.
- **Repackaged data.** CAM-LDS is not a UAC collection. Phase C rebuilds the UAC layout from
  the files it ships from `/etc` and `/var/log`, so it cannot test artifacts it does not ship.
- **Scope.** Times, network captures and memory are not scored.

## Reproduce

[`validation/README.md`](validation/README.md) gives the dataset pins, download hashes,
safe extraction, the commands for phases A and C and the steps for phase B.

Before you start:
- The Szechuan images hold live malware, and the attack logs hold strings that antivirus
  signatures match. Keep the datasets and the `--work-dir` folder outside the repository, in
  folders your antivirus excludes from real-time scanning.
- Otherwise the antivirus may quarantine Hayabusa's output under `--work-dir`. The harness then
  counts the file as a tool error, not a miss.

Each result folder has a `run_manifest.json` (phases A and C write it; phase B's was recorded by hand)
with:
- the commit, and for phases A and C whether the tree was clean;
- for phase A, tool versions and hashes and any non-default setting; for phase C, the engine version and hash;
- for phases A and C, the dataset pin or archive hashes; for phase B, the image and package hashes;
- for phase B, the model, client version and prompt.

## Next

- Rerun phase B on the current code and publish the new scores beside the ones above.
- A self-generated Atomic Red Team set kept private until scored, for a number that is not
  circular.
- More public cases with published answers.
- Linux and macOS data collected with UAC itself, with published answers, to score the
  artifacts CAM-LDS does not ship.

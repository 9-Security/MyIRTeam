# Phase B: Stolen Szechuan Sauce, end to end

Three fresh Claude sessions each ran the `deep-analysis` workflow on two triage packages
extracted from the case's disk images, and the reports were scored against
[`../../answer_keys/szechuan-case001.json`](../../answer_keys/szechuan-case001.json)
(19 facts recoverable from a triage package, restated from the publisher's answers page).

Case data: [The Stolen Szechuan Sauce](https://dfirmadness.com/the-stolen-szechuan-sauce/)
by DFIR Madness, used with credit as its terms ask. The images and triage packages are not
in this repository; `run_manifest.json` pins their hashes.

## Result

| Run | Facts confirmed (of 19) | Turns | Time | Cost (USD) |
|---|---|---|---|---|
| 1 | 8 | 39 | 6 min | 2.99 |
| 2 | 8 | 38 | 6 min | 2.63 |
| 3 | 6 | 31 | 5 min | 1.92 |

Mean 7.3 of 19 (39%), worst 6 of 19 (32%). No report asserted a fact that the key
contradicts; gaps were reported as `NOT_AVAILABLE` or `UNCONFIRMED` with the reason.

Found in all three runs: the breach, RDP entry from 194.61.24.102, the Administrator
account, RDP lateral movement from the DC to the desktop, and the users on both hosts.
Every run also identified getsystem named-pipe services as a Meterpreter- or Cobalt
Strike-class implant; the family is not scored, because those services look the same for
both and the binary is not in a triage package. Every run also found
Defender real-time protection being disabled on the desktop, and correctly dismissed the
"DC Shadow" alerts as domain-controller promotion noise and the AccessData driver as
evidence collection; the key does not score these.

Never found: the brute force (4625), the malware path in System32 and its move,
persistence (service and Run key), `secret.zip` and `loot.zip`, `Szechuan Sauce.txt`, the
Beth file swap and the timestomp. Run 2 alone recovered the `coreupdater.exe` download from
194.61.24.102 through Internet Explorer on the DC (TypedURLs and OpenSavePidlMRU) and the
same file saved on the desktop.

## Why facts were missed

The reports name the causes. They are limits of the tool layer and of this setup rather
than missing evidence: the missed facts are recorded in artifacts the package contains
(`$MFT`, `$J`, the SOFTWARE, SYSTEM and NTUSER hives, the Security log), though only file
names and times, not file contents or network transfer, are scored.

1. Parsers return only the first records, with no filter or offset. The server allows up
   to 1,000 records, but a result that size exceeds the client's output limit, so the runs
   asked for 40 to 60: of 17,458 SYSTEM rows and 1,320 SOFTWARE rows, services and Run keys
   were never reached. MFTECmd output starts with the NTFS metadata files, so file names,
   moves, deletions and `$SI`/`$FN` timestamps were out of reach.
2. An MCP result above the client's size limit is written to a file under the client's
   own folder. The investigation guard blocks reads outside the project, and these runs
   also disabled the Read tool, so the session could not open it either way.
3. The 4625 failures behind the brute force are low-level Hayabusa alerts. Runs 1 and 2
   analyzed Security at medium only (the workflow asks not to parse a member twice); run 3
   re-ran it at low and got 145 alerts but could only read the first 22.
4. A dirty `Amcache.hve` cannot be parsed with its transaction logs (the companion option
   is for the registry type only).
5. The ZIP member inventory cannot be paged, so the 197 Prefetch names on the desktop were
   not listed.

`correlate_hosts` accepts folders only and needs engine facts, so the runs correlated the
two hosts by hand; that did not cost a scored fact (lateral movement was found every time).

## How to read this

- One case, three runs: a smoke test of the end-to-end path, not an accuracy rate.
- The case and its answers are public, with many write-ups, so the model may have seen
  them. The runs cite only what the tools returned, and the facts that need the tools to
  see further were all missed, but a non-public hold-out set is still needed for an
  independent number.
- The prompt ([`../../e2e/szechuan-prompt.txt`](../../e2e/szechuan-prompt.txt)) asks for the
  same topics as the case questions, without hints.
- The packages are KapeTriage-like extractions made with dissect.target, not an IR_Collect
  package. The IR_Collect engine classified both as `unrecognized`: no facts for the DC,
  983 raw facts for the desktop without count maps or Guided Hunt leads. The reports rely
  on artifact-forensic, the supported route for third-party collections.
- Times in the reports are one hour later than the publisher's because the guest clocks
  were misconfigured; the key does not score times.
- Review: an item counts when the report states the fact as `CONFIRMED` or `LIKELY`, or
  as a plain observation with cited evidence; `UNCONFIRMED`, `NOT_AVAILABLE` or a hedge
  between alternatives is a miss. The orchestrating Claude session made the decisions and a
  second model (AGY `gemini-4-neon-xhigh`) checked them against the reports.
  `review-N.json` holds each decision; `score-N.json` keeps the token screen next to it.

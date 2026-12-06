# Phase B: Stolen Szechuan Sauce, end to end

Three fresh Claude sessions each ran the `deep-analysis` workflow on two triage packages
extracted from the case's disk images, and the reports were scored against
[`../../answer_keys/szechuan-case001.json`](../../answer_keys/szechuan-case001.json)
(20 facts recoverable from disk, restated from the publisher's answers page).

Case data: [The Stolen Szechuan Sauce](https://dfirmadness.com/the-stolen-szechuan-sauce/)
by DFIR Madness, used with credit as its terms ask. The images and triage packages are not
in this repository; `run_manifest.json` pins their hashes.

## Result

| Run | Facts confirmed (of 20) | Turns | Time | Cost (USD) |
|---|---|---|---|---|
| 1 | 9 | 39 | 6 min | 2.99 |
| 2 | 9 | 38 | 6 min | 2.63 |
| 3 | 7 | 31 | 5 min | 1.92 |

Mean 8.3 of 20 (42%), worst 7 of 20 (35%). No report asserted a fact that the key
contradicts; gaps were reported as `NOT_AVAILABLE` or `UNCONFIRMED` with the reason.

Found in all three runs: the breach, RDP entry from 194.61.24.102, the Administrator
account, a Meterpreter-style payload (from getsystem named-pipe services), RDP lateral
movement from the DC to the desktop, and the users on both hosts. Every run also found
Defender real-time protection being disabled on the desktop, and correctly dismissed the
"DC Shadow" alerts as domain-controller promotion noise and the AccessData driver as
evidence collection; the key does not score these.

Never found: the brute force (4625), the malware path in System32 and its move,
persistence (service and Run key), `secret.zip` and `loot.zip`, `Szechuan Sauce.txt`, the
Beth file swap and the timestomp. Run 2 alone recovered the `coreupdater.exe` download from
194.61.24.102 through Internet Explorer on the DC (TypedURLs and OpenSavePidlMRU) and the
same file saved on the desktop.

## Why facts were missed

The reports name the causes, and they are product limits rather than missing evidence:
every missed fact sits in an artifact the package contains.

1. Parsers return only the first records, with no filter or offset. RECmd on the SYSTEM
   hive returns about 50 of 17,458 rows, so services and Run keys are never seen; MFTECmd
   returns the first system metadata files of `$MFT`, so file names, moves, deletions and
   `$SI`/`$FN` timestamps are out of reach.
2. An MCP result above the client's size limit is written to a file under the client's
   own folder, which the investigation guard does not let the session read.
3. Hayabusa ran on Security at medium level, and the same archive member cannot be parsed
   twice, so the low-level 4625 failures behind the brute force were not retrieved.
4. `correlate_hosts` takes folders only, so cross-host correlation was done by hand.
5. A dirty `Amcache.hve` cannot be parsed with its transaction logs (registry type only).
6. The inventory of a ZIP member list cannot be paged, so the 197 Prefetch names on the
   desktop were not listed.

## How to read this

- One case, three runs: a smoke test of the end-to-end path, not an accuracy rate.
- The prompt asks for the same topics as the case questions, without hints.
- The packages are KapeTriage-like extractions made with dissect.target, not an IR_Collect
  package, so the IR_Collect engine contributes no facts; that is the supported route for
  third-party collections.
- Times in the reports are one hour later than the publisher's because the guest clocks
  were misconfigured; the key does not score times.
- Review: an item counts only when the report states it as `CONFIRMED` or `LIKELY`.
  `review-N.json` holds each decision; `score-N.json` keeps the token screen next to it.

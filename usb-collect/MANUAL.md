# Forensic USB Collection Kit — User Manual

English | [繁體中文](MANUAL.zh-TW.md)

> This English version is authoritative. Update both versions together
> (`tests/test_translations.py` checks that they agree).

**Version**: 1.0 (2026-07-20)
**Scenario (Model A)**: take a forensic USB drive to the **compromised endpoint for collection only**, package the evidence as a ZIP back onto the drive; **all analysis happens back in the forensic lab** with the `ir-collect` MCP server and AI. **No** Python / MCP / AI runs on the victim host, keeping the footprint minimal.

---

## 1. Why this model

| Principle | How the kit implements it |
|---|---|
| Minimal footprint | The victim side runs **one** collector, `9SEC_EvidW.exe`, and no AI / MCP |
| Do not contaminate the suspect disk | The output ZIP is **written back to the USB drive**, not to the endpoint's C: |
| Admissibility / chain of custody | The ZIP comes with a `.sha256` sidecar + `evidence_digest` (per-file hashes) + tool versions; `collection_log.txt` records the operator / time / host |
| Analysis separated from collection | Collection side = this USB drive; analysis side = the lab's `ir-collect` toolchain |

---

## 2. USB contents

```text
usb-collect\
  9SEC_EvidW.exe        The collector (single exe, .NET Framework 4.5+, no installation)
  config.ini            Forensic settings (ForensicStrict + Fastest packaging + time budget)
  COLLECT.bat           One-step collection (requires elevation, output to USB, custody log)
  CHECKSUMS.txt         SHA-256 of 9SEC_EvidW.exe (verify before deployment)
  MANUAL.md             This manual
  FIELD_SOP.md          One-page field quick reference card
  README.md             Quick overview
  *.zh-TW.md            Traditional Chinese translations of the three documents
  (created by collection)
  <HOST>-<UTC>.zip      The evidence package
  <HOST>-<UTC>.zip.sha256  Hash sidecar (written by IR_Collect)
  collection_log.txt    Custody record (one line appended per collection)
```

---

## 3. Preparation (once, on your own machine)

1. Copy the whole `usb-collect\` folder to the root of the USB drive.
2. **Verify the collector's integrity**: compute the SHA-256 of `9SEC_EvidW.exe` on the drive and compare it with `CHECKSUMS.txt`.
   ```powershell
   Get-FileHash .\9SEC_EvidW.exe -Algorithm SHA256
   ```
   Take the drive out only if they match. Expected value: `c2b3f714e047128e55d687876bccaaa61cd7084c0e9a6a6291fa58a027e6cbd7`.
3. Confirm the drive is **writable** and has **enough space** (a collection ZIP is often several hundred MB; a large $MFT can make it bigger).
4. Confirm the drive is clean and dedicated to this task (so no unrelated data gets mixed in).

---

## 4. Field collection steps (compromised endpoint)

> For a one-page quick reference see `FIELD_SOP.md`.

1. **Confirm authorization**: collect only within the written / verbal authorization scope.
2. Insert the USB drive. Run `COLLECT.bat` **as administrator** (right-click → "Run as administrator").
   - Not elevated → `$MFT` / registry hives / SRUM cannot be collected, so it would only be a **partial collection**; COLLECT.bat stops and tells you.
3. The screen shows: host name, operator, UTC time, output file name, and the **collector SHA-256** (write it down).
4. **Acknowledge the risk** (IR_Collect 0.25.0 and later): ForensicStrict warns that "live response disturbs the system; it is not a zero footprint", then asks twice. Type `YES` and press Enter, then type `FORENSIC-STRICT` (upper case) and press Enter. Any other answer cancels the collection (exit code `3`) and no ZIP is written.
5. Collection runs for a few minutes — **do not remove the USB drive**.
6. When it finishes, `<HOST>-<UTC>.zip` + `.zip.sha256` exist, and a line is appended to `collection_log.txt`. Exit code `4` means the collection finished with coverage gaps: the ZIP is usable, and `collection_coverage.json` inside it lists what is missing.
7. **Verify the hash before leaving**:
   ```powershell
   Get-FileHash .\<HOST>-<UTC>.zip -Algorithm SHA256
   ```
   If it matches the content of `<HOST>-<UTC>.zip.sha256`, the collection is trustworthy. Eject the USB drive safely.

---

## 5. Chain of custody and integrity

- **Tool integrity**: verify the SHA-256 of `9SEC_EvidW.exe` (against `CHECKSUMS.txt`) before and after collection.
- **Evidence integrity**: `<zip>.sha256` is the hash of the whole package; the `summary`/coverage inside the ZIP carries `evidence_digest` (a rollup of per-file hashes) and `tool_version`.
- **Records**: each collection appends `UTC | host | operator | evidence | exit` to `collection_log.txt`. The operator should also record the on-site time, authorization basis, and USB serial number in the case notes.
- **Several hosts**: run COLLECT.bat once on each host; file names are distinguished by host name, so the lab can correlate across hosts.

---

## 6. Analysis back in the lab (never touching the victim host)

> For installing, configuring, and validating the analysis host, see [`DEPLOYMENT_CHECKLIST.md`](../DEPLOYMENT_CHECKLIST.md).

1. **Copy** the ZIP and `.zip.sha256` from the USB drive into an allowlisted lab evidence folder, and verify them first with `artifact-forensic/verify_sha256_manifest`; trust them only if they match. This tool only proves that the bytes match the sidecar; the sidecar's origin itself must still be supported by the chain of custody.
2. Make the `ir-collect` MCP server's evidence roots cover the folder holding the ZIP: in `.agents/mcp_config.json` (or your client's configuration), point `IRCOLLECT_EVIDENCE_ROOTS` at that folder.
3. Call the `ir-collect` tools from an AI agent (Claude / Codex / Cursor / AGY all work):
   - **In one step (recommended)**: `analyze_triage_zip("<path>\<HOST>-<UTC>.zip")` — extracts safely and analyzes automatically, returning facts + Guided Hunt ATT&CK leads.
   - Or extract it into a folder yourself, then `analyze_artifact_folder("<folder>")`.
   - Several hosts: after analyzing each one, `correlate_hosts([...])` finds entities shared across hosts (Hash / User…); `expand_investigation_graph("Hash","<sha1>",2,[...])` expands the investigation graph.
   - An existing IR_Collect JSON report: `ingest_analysis_report("<report>.json")` takes it in directly.
4. AGY users can also run `/deep-analysis <folder>` on the extracted folder for the full state machine (analysis → @shar causal analysis → strict review → report).

> A Guided Hunt hit is **an explainable lead derived from facts, not a verdict**; the analyst (on the lab side) makes the determination.

---

## 7. Forensic notes and limitations

- **It is still live response**: running the collector from the USB drive still leaves minimal traces on the endpoint (for example the collector's own Prefetch / process). This trade-off cannot be avoided completely and should be recorded truthfully.
- **Elevation = full coverage**: an unelevated collection lacks `$MFT` / hives / SRUM, and `load_warnings` says so; never read "missing evidence" as "did not happen".
- **Time base**: evidence times mix local time and UTC; on the analysis side `ir-collect` / IR_Collect compare them consistently, and in the field you only need to record the UTC collection time.
- **Do not analyze on the victim host**: analysis always happens back in the lab, to avoid contamination and data leaving the site.
- **No upload**: ForensicStrict already blocks outbound traffic; the ZIP comes back on the physical USB drive, never over the network.

---

## 8. Troubleshooting

| Situation | What to do |
|---|---|
| COLLECT.bat says it needs Administrator | Right-click → "Run as administrator" |
| No `<HOST>-<UTC>.zip` was created | Check the exit code in the window. `3` = a ForensicStrict confirmation was not typed exactly (`YES`, then `FORENSIC-STRICT`); run again. Otherwise it is usually permissions or too little space on the USB drive; free space and run again |
| `exit=4` in `collection_log.txt` | The collection finished with coverage gaps; keep the ZIP and note the gaps listed in `collection_coverage.json` |
| The ZIP hash does not match `.sha256` | Treat its integrity as doubtful and collect again; never draw conclusions from doubtful evidence |
| Analysis returns "outside evidence roots" | Point `IRCOLLECT_EVIDENCE_ROOTS` at the folder holding the ZIP |
| Analysis returns "no summary JSON" | Confirm that `IRCOLLECT_EXE` points to a valid 9SEC_EvidW.exe (the lab needs a copy too) |
| The certutil hash output looks wrong | Use PowerShell `Get-FileHash` instead; it does not affect the collection result |

---

## 9. One-page flow

```text
[Before]  Copy the kit to the USB drive -> verify the 9SEC_EvidW.exe SHA-256
   |
[Field]   Run COLLECT.bat elevated -> <HOST>-<UTC>.zip (+.sha256) on the USB drive -> note hash/log -> eject safely
   |
[Lab]     Copy the ZIP off -> verify SHA-256 -> ir-collect: analyze_triage_zip / correlate / graph
   |
[Verdict] @shar causal analysis + strict review + report (leads, not verdicts)
```

# Forensic USB Collection Kit

English | [繁體中文](README.zh-TW.md)

> This English version is authoritative. Update both versions together
> (`tests/test_translations.py` checks that they agree).

> The public source repository does not include `9SEC_EvidW.exe`. Before building a field USB drive, get the collector from a build / release you are entitled to use and distribute, put it in this directory, and verify its SHA-256 against `CHECKSUMS.txt`.

Take it to the **compromised endpoint for collection only**, then analyze back in the **forensic lab** with the `ir-collect` MCP server and AI (Model A).
No AI / MCP runs on the victim host, keeping the footprint minimal.

## Quick start

- **Field (endpoint)**: run `COLLECT.bat` elevated → type `YES`, then `FORENSIC-STRICT` when asked → it writes `<HOST>-<UTC>.zip` (+ `.sha256`) to the USB drive → verify the hash → eject safely. For the quick reference card see [`FIELD_SOP.md`](FIELD_SOP.md).
- **Lab**: copy the ZIP off the drive → verify the SHA-256 → make `ir-collect`'s `IRCOLLECT_EVIDENCE_ROOTS` cover its folder → the AI calls `analyze_triage_zip("<...>.zip")` (extracts and analyzes in one step).

Full instructions: [`MANUAL.md`](MANUAL.md).

## Contents

| File | Purpose |
|---|---|
| `9SEC_EvidW.exe` | The collector (a single exe, no installation) |
| `config.ini` | Forensic settings (ForensicStrict + Fastest packaging) |
| `COLLECT.bat` | One-step collection (elevation, output to the USB drive, custody log) |
| `CHECKSUMS.txt` | The collector's SHA-256 (verify before deployment) |
| `MANUAL.md` / `FIELD_SOP.md` | User manual / field quick reference card |

## Principles

Collect only, write to the USB drive and never to the suspect disk, keep the custody record (`.sha256` + `collection_log.txt`), and analyze back in the lab.
A Guided Hunt hit is **a lead, not a verdict**.

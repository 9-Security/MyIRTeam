# Field Collection Quick Reference (FIELD SOP)

English | [繁體中文](FIELD_SOP.zh-TW.md)

> This English version is authoritative. Update both versions together
> (`tests/test_translations.py` checks that they agree).

> Compromised endpoint — **collect only, do not analyze**. For full instructions see `MANUAL.md`.

## Before collection

1. [ ] Confirm the **authorization** scope.
2. [ ] The USB drive is writable, has enough space, and is dedicated to this task.
3. [ ] (Recommended) The `9SEC_EvidW.exe` SHA-256 has been checked against `CHECKSUMS.txt`.

## Collection (on the endpoint)

4. [ ] Insert the USB drive.
5. [ ] Right-click `COLLECT.bat` → **Run as administrator**.
       (Not elevated = no $MFT/hive/SRUM, only a partial collection.)
6. [ ] Write down the **UTC time** and the **collector SHA-256** shown on screen.
7. [ ] When asked, type `YES` and press Enter, then `FORENSIC-STRICT` and press Enter.
       (Any other answer cancels the collection.)
8. [ ] Wait for it to finish (a few minutes) — **do not remove the USB drive**.

## After collection

9. [ ] Confirm that `<HOST>-<UTC>.zip` and `.zip.sha256` were created.
10. [ ] Verify the hash: `Get-FileHash .\<HOST>-<UTC>.zip -Algorithm SHA256` must equal the content of `.sha256`.
11. [ ] Record in the case notes: on-site time, authorization basis, USB serial number, host name.
12. [ ] **Eject** the USB drive safely. Analysis happens back in the lab.

## Several hosts

- Run `COLLECT.bat` once on each host; the file name carries the host name automatically, so the lab can correlate across hosts.

## Red lines

- Never analyze on the victim host, never upload, and never draw conclusions from evidence whose hash is in doubt.
- "Missing evidence" does not mean "did not happen".

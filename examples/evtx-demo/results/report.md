# Lateral movement analysis of three Windows Security logs

## 1. Summary

- **Conclusion:** The logs show two servers being **targets** of lateral movement, not sources. All three intrusions came from the same internal IP, `10.23.123[.]11`, using the domain account `OFFSEC\admmig`. Each one used a different remote-execution method that runs commands as SYSTEM or as admmig: a remote service carrying an encoded PowerShell payload, WMI command execution, and a scheduled task. — **CONFIRMED**
- **Confidence:** High for what happened, because process trees, share access and service/task creation line up to the millisecond. Medium for which tool was used (Impacket, Cobalt Strike or Metasploit): that rests on command-line patterns only.
- **Disposition:** `ESCALATE_L2`
- **Most important next step:** Investigate `10.23.123[.]11` and treat the `OFFSEC\admmig` credentials as compromised.

> ⚠️ **Scope check:** These are not one server or one incident. The logs cover **two hosts on three dates**: `srvdefender01` on 2021-04-21 and 2021-04-26, and `fs01` on 2021-06-10. The file names look like curated demo samples. Confirm they belong to your case before you combine them into one timeline.

## 2. Case fields

| Field | Value |
|---|---|
| Case / ticket ID | NOT AVAILABLE |
| Report time (UTC) | 2026-12-07 ~04:00 |
| Workflow | `offline-artifact-investigation` |
| Event type | Lateral movement / remote execution (incoming) |
| Detection source | User-supplied EVTX; EvtxECmd 2026.11.0 + Hayabusa 3.10.0 |
| First / last observed malicious activity (UTC) | 2021-04-21 14:56:41 / 2021-06-10 21:21:29 |
| Affected hosts | `srvdefender01.offsec.lan`, `fs01.offsec.lan` (their own IPs NOT AVAILABLE) |
| Affected accounts | `OFFSEC\admmig` (SID `S-1-5-21-4230534742-2542757381-3142984815-1111`), has admin-level privileges (4672) |
| Evidence scope | 3 standalone EVTX files (Security channel) |

Row numbers below ("row N") are EvtxECmd row numbers within each file. Hayabusa `RecordID` values are the original Windows EventRecordIDs.

## 3. Findings

| # | Finding | State | Evidence | Notes |
|---|---|---|---|---|
| **F1** | **srvdefender01, 2021-04-21: remote service install with an encoded PowerShell payload.** admmig from 10.23.123.11 connects to IPC$ and ADMIN$, reads `ADMIN$\System32\WindowsPowerShell\v1.0\powershell.exe`, opens the `svcctl` pipe, then installs service **`iOWamcEn`** (4697, manual start). Its ImagePath is `%COMSPEC% /b /c start /b /min powershell.exe -nop -w hidden -noni -c … FromBase64String('H4sI…') … GzipStream …`. | **CONFIRMED** | seq 8 `ev_c7311586…` rows 1–6 | Remote service creation over SMB/SCM |
| F1a | The service ran: `services.exe` → `cmd.exe` (0x1510) → `powershell.exe` (0x1140) → **`SysWOW64\powershell.exe`** (0x13B8), all at SYSTEM integrity, within 3 s of the install. | **CONFIRMED** | seq 8 rows 7–11 | Switching to 32-bit PowerShell is typical for loading 32-bit shellcode |
| F1b | The payload is a gzip-compressed (`H4sI` header) base64 stager whose code was not seen (the string was truncated). It matches the psexec_psh stager template used by Cobalt Strike and Metasploit. | **UNCONFIRMED** | seq 8 rows 6–10; seq 10 Hayabusa: `CobaltStrike Service Installations - Security` (high), `PowerShell Scripts Installed as Services` (high), `Base64 Encoded PowerShell` ×3 | Payload not decoded; which framework it came from is not proven. "Encrypted" in the file name is not shown by the log; it shows base64 + gzip. |
| **F2** | **srvdefender01, 2021-04-26: WMI remote command execution.** Five NTLM type-3 logons by admmig from 10.23.123.11, each with special privileges (4672). Then `WmiPrvSE.exe` started `cmd.exe /Q /c cd \ 1> \\127.0.0.1\ADMIN$\__1619425227.894209 2>&1` and later `cmd.exe /Q /c cd 1> …` as admmig. | **CONFIRMED** | seq 6 `ev_a10de247…` rows 3–22, 60 | Remote WMI execution |
| F2a | The output was written to `C:\Windows\__1619425227.894209` locally via `\\127.0.0.1\ADMIN$` (WriteData), read repeatedly from 10.23.123.11 via ADMIN$, then opened with DELETE access (`%%1537`). | **CONFIRMED** | seq 6 rows 25–59, 63–75 | Read-and-delete cleanup of output files |
| F2b | The tool was **Impacket wmiexec.py**: `cmd.exe /Q /c … 1> \\127.0.0.1\ADMIN$\__<epoch>` is its exact output pattern. | **LIKELY** | seq 11 Hayabusa: `HackTool - Potential Impacket Lateral Movement Activity` ×2 (high) | A reimplementation would leave the same pattern |
| F2c | Only shell-setup commands (`cd \`, `cd`) were seen. No commands to gather information or take action appear in this file. | **NOT_OBSERVED** | seq 6–7, all 97 rows read | The capture may end early (the file ends at 08:26:04) |
| **F3** | **The Security log on srvdefender01 was cleared** (1102) under admmig's SID at 08:25:31, **5 seconds** before the WMI logons. | **CONFIRMED** (clear event) / **LIKELY** (same operator) | seq 6 row 1; seq 11 Hayabusa `Log Cleared` (high) | Could also be the dataset author cleaning up; see section 5 |
| **F4** | **fs01, 2021-06-10: remote scheduled task.** NTLM type-3 logon by admmig from 10.23.123.11 → IPC$ `atsvc` pipe → task **`\bouWFQYO`** created (4698). The task is **Hidden**, runs as SYSTEM (S-1-5-18), and its action is `cmd.exe /C whoami > %windir%\Temp\bouWFQYO.tmp 2>&1`. | **CONFIRMED** | seq 5 `ev_5589aecb…` rows 2–5 | Remote scheduled-task execution |
| F4a | The task ran (`svchost` → `cmd` → `whoami`). It was deleted after 23 ms (4699). The output was read twice from 10.23.123.11 via `ADMIN$\Temp\bouWFQYO.tmp`, then opened with DELETE access. | **CONFIRMED** | seq 5 rows 6–12 | Covering tracks; checking which account the command ran as |
| F4b | The tool was **Impacket atexec.py**: random 8-character task name, the fixed `StartBoundary` 2015-07-15T20:35:13.2757294, and the Temp\<name>.tmp output file. | **LIKELY** | seq 5 row 5 | Based on the template pattern only |
| F5 | A Kerberos type-3 logon by admmig from **10.23.23[.]9** on fs01, 6 s before the attack. | **UNCONFIRMED** | seq 5 row 1 | Unclear whether it is related; this host may be a second source |
| F6 | Hayabusa `Pass the Hash Activity 2` (both hosts) | **UNCONFIRMED** | seq 11, seq 12 | An NTLM network logon alone does not show whether a hash or a password was used |
| F7 | Hayabusa `Hermetic Wiper TG Process Patterns` | **CONTRADICTED** | seq 11 | It fires on the same command line as the Impacket match. No wiper behaviour was observed. |

## 4. Timeline (UTC)

| Time | Host | Activity | Evidence | State |
|---|---|---|---|---|
| 2021-04-21 14:56:41.78 | srvdefender01 | admmig@10.23.123.11 → IPC$, ADMIN$; reads powershell.exe | seq 8 rows 1–3 | CONFIRMED |
| 14:56:41.91 | srvdefender01 | `svcctl` pipe opened | seq 8 row 5 | CONFIRMED |
| 14:56:43.23 | srvdefender01 | Service `iOWamcEn` installed (4697) | seq 8 row 6 | CONFIRMED |
| 14:56:43.25–46.60 | srvdefender01 | services → cmd → powershell → SysWOW64 powershell (SYSTEM) | seq 8 rows 7–11 | CONFIRMED |
| 2021-04-26 08:25:31.04 | srvdefender01 | Security log cleared (1102), admmig SID | seq 6 row 1 | CONFIRMED |
| 08:25:36.56–36.91 | srvdefender01 | 5 × NTLM type-3 logons by admmig from 10.23.123.11, plus 4672 | seq 6 rows 2–21 | CONFIRMED |
| 08:25:37.26 | srvdefender01 | WmiPrvSE → `cmd /Q /c cd \ 1> \\127.0.0.1\ADMIN$\__1619425227.894209` | seq 6 row 22 | CONFIRMED |
| 08:25:38.44 | srvdefender01 | WmiPrvSE → `cmd /Q /c cd 1> …`; output read and deleted | seq 6 rows 56–75 | CONFIRMED |
| 2021-06-10 21:21:20.64 | fs01 | Kerberos logon by admmig from 10.23.23.9 | seq 5 row 1 | UNCONFIRMED (relation) |
| 21:21:26.36 | fs01 | NTLM logon by admmig from 10.23.123.11; `atsvc` pipe opened | seq 5 rows 2–3 | CONFIRMED |
| 21:21:26.38 | fs01 | Hidden SYSTEM task `\bouWFQYO` created | seq 5 row 5 | CONFIRMED |
| 21:21:26.39–.42 | fs01 | cmd → whoami (SYSTEM) | seq 5 rows 6, 7, 10 | CONFIRMED |
| 21:21:26.41 | fs01 | Task deleted (4699) | seq 5 row 8 | CONFIRMED |
| 21:21:26.42–29.44 | fs01 | `Temp\bouWFQYO.tmp` read twice via ADMIN$, then deleted | seq 5 rows 9, 11, 12 | CONFIRMED |

Observation: the WMI output file name ends in Unix time 1619425227 (2021-04-26 08:20:27 UTC). That is about 5 minutes before the log time, which fits Impacket naming the file from the attacking machine's clock. This could help when correlating with logs from 10.23.123.11.

## 5. Counter-evidence and alternative explanations

- **Could an admin have done this legitimately?** Legitimate remote management doesn't hide the PowerShell window, run gzip+base64 encoded commands, give services random names, create hidden tasks that delete themselves within 23 ms, or clear the Security log just before connecting. All of these appear here, so a benign explanation is unlikely.
- **Large numbers of Hayabusa hits on cscript and other built-in programs (LOLBIN):** These are `MonitoringHost.exe` → `cscript MonitorKnowledgeDiscovery.vbs` once a minute, plus `ASMHost` → `secedit /export` (Microsoft Monitoring Agent / Azure Security Pack). This is **benign** background activity and is excluded from the findings.
- **Log clearing (F3):** These files look like curated samples. The clear may have been done by whoever prepared the dataset, so linking it to the attacker is LIKELY, not CONFIRMED.
- **Tool attribution (F1b, F2b, F4b):** Based only on command-line patterns. These conclude "how" it was done, not "who" did it.

## 6. MITRE ATT&CK mapping

| Tactic | Technique | Finding | State |
|---|---|---|---|
| Lateral Movement | `T1021.002` SMB/Windows Admin Shares | F1, F2a, F4a | CONFIRMED |
| Execution / Persistence | `T1569.002` Service Execution; `T1543.003` Windows Service | F1, F1a | CONFIRMED |
| Execution | `T1047` Windows Management Instrumentation | F2 | CONFIRMED |
| Execution | `T1053.005` Scheduled Task | F4 | CONFIRMED |
| Execution | `T1059.001` PowerShell; `T1059.003` Windows Command Shell | F1a, F2, F4a | CONFIRMED |
| Defense Evasion | `T1027` Obfuscated Files or Information (base64 + gzip) | F1b | CONFIRMED (encoding) |
| Defense Evasion | `T1070.001` Clear Windows Event Logs | F3 | CONFIRMED (event) / LIKELY (attacker) |
| Defense Evasion | `T1070.004` File Deletion | F2a, F4a | CONFIRMED |
| Defense Evasion | `T1564` Hide Artifacts (hidden task) | F4 | CONFIRMED |
| Discovery | `T1033` System Owner/User Discovery (whoami) | F4a | CONFIRMED |
| Credential Access / Lateral Movement | `T1078.002` Valid Accounts: Domain Accounts | F1–F4 | CONFIRMED |
| Lateral Movement | `T1550.002` Pass the Hash | F6 | UNCONFIRMED |

## 7. Indicators of compromise

| Type | Value (defanged) | Context | First seen (UTC) | Evidence | State |
|---|---|---|---|---|---|
| IPv4 | `10.23.123[.]11` | Source of all three remote executions | 2021-04-21 14:56:41 | seq 5, 6, 8 | CONFIRMED |
| IPv4 | `10.23.23[.]9` | Kerberos logon by admmig to fs01 just before the attack | 2021-06-10 21:21:20 | seq 5 | UNCONFIRMED |
| Account | `OFFSEC\admmig` | Credentials used in every intrusion | 2021-04-21 | seq 5, 6, 8 | CONFIRMED |
| Service name | `iOWamcEn` | Service carrying the PowerShell stager | 2021-04-21 14:56:43 | seq 8 | CONFIRMED |
| Scheduled task | `\bouWFQYO` | Hidden SYSTEM task running whoami | 2021-06-10 21:21:26 | seq 5 | CONFIRMED |
| File | `C:\Windows\Temp\bouWFQYO.tmp` | atexec output (deleted) | 2021-06-10 21:21:26 | seq 5 | CONFIRMED |
| File | `C:\Windows\__1619425227.894209` | wmiexec output (deleted) | 2021-04-26 08:25:37 | seq 6 | CONFIRMED |

I can export these to STIX 2.1 or CSV with `export_iocs` if you need them.

## 8. Coverage and limitations

- **Analysed:** All 3 files, read in full: 64 + 97 + 12 records, with `scan_complete=true`. Hashes were the same before and after parsing (no changes).
- **The F1 payload was truncated** (strings over 2000 characters are shortened) and **not decoded** (decoding with a script is not allowed). Its follow-on behaviour (C2 address, process injection) is unknown.
- **Missing logs:** System 7045, PowerShell 4104/Operational, Sysmon (network/process), WMI-Activity, and TaskScheduler/Operational. Collecting these could show what the payload did and its network connections.
- **No logs from the source host 10.23.123.11.** That host is where the attacker operated from. These files only show the receiving end.
- Each file covers only a few minutes of activity. Nothing before or after that window was seen.
- Hayabusa did **not** flag the 4698 hidden-task creation; F4 comes from my own review of the parsed events. Hayabusa returns only a limited sample of matching rows, but its rule-title counts are complete. capa and YARA are unavailable, which does not affect this analysis.

## 9. Escalation decision (SOC L1 → L2)

- **Decision:** Escalate.
- **Criteria met:** CONFIRMED SYSTEM-level remote execution on 2 servers, a privileged domain account used, an encoded payload, and log clearing.
- **Handoff notes for L2:** Start with 10.23.123.11 and the Security, 4624 and 4648 logs on the domain controller, looking for other targets of admmig. Check whether service `iOWamcEn` still exists on srvdefender01 and whether its payload was still running after 2021-04-21.

## 10. Recommended actions (recommendations only; the analyst decides)

- **Containment:** Reset the `admmig` password; Kerberos ticket invalidation (krbtgt reset) is for L2 to decide. Isolate `10.23.123.11` from the network for review.
- **Further investigation:** Collect System, PowerShell, Sysmon and TaskScheduler logs from both servers. Find the other hosts admmig logged on to (4624 type 3 / 4648). Identify 10.23.23.9.
- **Detection:** Alert on 4697 or 7045 with a `powershell … -w hidden … FromBase64String` ImagePath, 4698 with `<Hidden>true` plus 4699 within one second, WmiPrvSE spawning `cmd /Q /c … \\127.0.0.1\ADMIN$\__*`, and 1102.

## 11. Chain of custody

Ledger session `ledger_59dc0a1f025f40b69af9d540a86ba9bd`, file `cases/ledger/20261207T035905Z-1952-d540a86ba9bd.jsonl`

| seq | Tool / target | Evidence ID | `prev_record_hash` |
|---|---|---|---|
| 1 | get_artifact_forensic_info | `ev_4da008501ead455ba7eed2f30a68786f` | `94c882aedeb1631f819e6a264eb6314bc162cc6c05a7b28b5bf31e245af20e67` |
| 2 | inventory – WMIexec | `ev_30ed1c35459d424e87b3df96f7e09c72` | `7b07ebdc2041b523ce3e6c2d3d3bb626eee258bec64a96a83e561ef48977cd05` |
| 3 | inventory – ATexec | `ev_30071a1c03ab47208ea9d8fd2ec82725` | `fd836cc5e8aec7655606ead57bf49f87676ac459f7ace431532465370a87dcc2` |
| 4 | inventory – Service payload | `ev_461c949866b34ca9a0550cdcc940a2a1` | `e7f13b847490bafb97c8e0afceb1e8a6db689e5143a7c52b87a2ccddb6f2307d` |
| 5 | EvtxECmd – ATexec | `ev_5589aecbb9b645b29446ac4c23e31e20` | `4d67cce801689e9b2daa6d2782afbbbf054da11b1ea97eef25214b5dcf2a6068` |
| 6 | EvtxECmd – WMIexec p1 | `ev_a10de2478baf43e2a2b85ae4e8b22361` | `53c7fcff6fe28539d2cc9249c3ff20f318d505c3c99a402118ad034c541d5b88` |
| 7 | EvtxECmd – WMIexec p2 | `ev_ec8316dcd17140c3be54fc30700471fe` | `c57399397e16c0997f303b0eb93ab223121c02d71fcbed6866a49b9ea94ba027` |
| 8 | EvtxECmd – Service p1 | `ev_c7311586ad374d4099bf9890a9aa96a0` | `6ae309b749f62aefcb2927f5ec4af0df2bd162ee86b784fb78b9842197453c50` |
| 9 | EvtxECmd – Service p2 | `ev_8ad91229f169411398e131e31c65bfd7` | `2b5347b21c3962b0097e11e0d38e82aee523b3a50f20f2b1e04848c1f7c51383` |
| 10 | Hayabusa – Service | `ev_f2e2ba38ab134262bfc904dd730a90ef` | `ee70278cfa1ac679d34f4833e41f794c21b8a2da88a274ccb9f95520733e701d` |
| 11 | Hayabusa – WMIexec | `ev_e164adfe9591470097221f207dd989f0` | `ca6e798d104121e64ad7b0b353eac1a475867699ed68eb6554f37d3ba38cb170` |
| 12 | Hayabusa – ATexec | `ev_64e7fa2f82c943d6bd7e0e3dd000ab40` | `e5c2b952114b76144e16a08adefb3968e756884cbc44a006dea4aacf5f17a108` |

**Input SHA-256** (unchanged before and after parsing):
- WMIexec: `a9ab5847280f06ecad7598ff54a02bd73330ef2d093619d78c20728deeba6060`
- ATexec: `befcc72aacc572fded5cb05f9022c00c9cf307044bebec66b5af8ae213a86752`
- Service payload: `46b69b857cb1663e4f2096a62d15e6388ddad5aa9528413ca97cefc7a9809501`

Analyzer SHA-256: EvtxECmd `8d3ea1c6…2f91`, Hayabusa `8542ae4b…db20` (both verified against pinned hashes).

---

Do you want an HTML version of this report saved under `reports/`? I won't create it unless you say yes. To do maintenance in this chat afterwards, send `#end-investigation`.
# Example report — DEMO-2026-001 (synthetic)

> This is an example of a dialog report that follows
> [`templates/report-template.md`](../../templates/report-template.md), written
> from the MCP results of the synthetic demo case in this folder. Every host,
> account, domain, and hash is fictional. Evidence IDs, snapshot IDs, and ledger
> values are from one example run and will differ in yours.

## 1. Summary

- **Conclusion:** A macro-enabled document opened on WKSTN-DEMO-01 most likely
  started an encoded PowerShell download of `updsvc.exe` (`LIKELY`). The binary
  ran and persisted as a scheduled task (`CONFIRMED`). Three hours later it used
  the `DEMO\svc_backup` credentials against SRV-DEMO-02, where the same binary
  was written through `ADMIN$` with that account and installed as the
  auto-start service `NetSyncSvc` (`CONFIRMED`).
- **Confidence:** High for execution, persistence, and lateral movement (direct
  event, Prefetch, and Amcache evidence on both hosts). Medium for the initial
  access vector (no mail or document-open evidence).
- **Disposition:** `ESCALATE_L2` and `CONTAINMENT_RECOMMENDED`.
- **Most important next step:** reset the `DEMO\svc_backup` credentials and
  isolate both hosts after the evidence listed in section 10 is preserved.

## 2. Case fields

| Field | Value |
|---|---|
| Case / ticket ID | DEMO-2026-001 |
| Report time (UTC) | NOT AVAILABLE (example) |
| Workflow | `deep-analysis` (report-only path: `IR_Collect.exe` not installed) |
| Event type | Suspected malware execution with persistence and lateral movement |
| Detection source and time (UTC) | NOT AVAILABLE (reports were supplied without the originating alert) |
| First / last observed activity (UTC) | 2026-11-18 01:12:05 / 2026-11-18 04:27:21 |
| Affected hosts | WKSTN-DEMO-01 (10.20.30.41), SRV-DEMO-02 |
| Affected accounts | `DEMO\alice` (user session), `DEMO\svc_backup` (used for lateral movement) |
| Evidence scope | Four IR_Collect JSON reports: two `summary_v3`, one `correlation_v1`, one `graph_v1` |

## 3. Findings

| # | Finding | State | Evidence | Notes |
|---|---|---|---|---|
| F1 | `WINWORD.EXE` started `powershell.exe -nop -w hidden -enc ...` as `DEMO\alice` | `CONFIRMED` | E1 `GH-OFFICE-CHILD-001` (Security 4688) | Parent-child relationship is recorded directly. |
| F2 | The opened document `Invoice_8841.docm` triggered F1 | `LIKELY` | E1 `GH-OFFICE-CHILD-001` (USN create 35 s before 4688) | No evidence links the document to the WINWORD process; mail delivery not in scope. |
| F3a | `updsvc.exe` was created under `%APPDATA%\Microsoft\Network` and executed | `CONFIRMED` | E1 `GH-PS-ENC-001` (USN create), `GH-EXEC-SUSPATH-001` (Prefetch, BAM, Amcache) | |
| F3b | The file came from `hxxp://cdn-update[.]invalid/u/updsvc.exe` via the PowerShell download | `LIKELY` | E1 `GH-PS-ENC-001` (4104 script with that URL and target path, USN create 6 s later) | Inferred from the file appearing at the script's target path; no network telemetry confirms the transfer (section 8). |
| F4 | Scheduled task `\Microsoft\Windows\NetSync\Updater` runs `updsvc.exe` at logon | `CONFIRMED` | E1 `GH-TASK-001` (4698, task definition) | The name imitates a Windows component path. |
| F5 | `updsvc.exe` on WKSTN-DEMO-01 used `DEMO\svc_backup` credentials against SRV-DEMO-02 | `CONFIRMED` | E1 `GH-CRED-EXPLICIT-001` (4648 with process path), E2 `GH-LOGON-NET-001` (4624 type 3 from 10.20.30.41) | How the credentials were obtained is unknown. |
| F6 | `updsvc.exe` was written to `ADMIN$\Temp` and installed as service `NetSyncSvc` (LocalSystem, auto start), then ran | `CONFIRMED` | E2 `GH-LOGON-NET-001` (5145), `GH-SVC-001` (USN, 7045, Prefetch, Amcache) | |
| F7 | The same binary (SHA1 `5df7e547…2b15`) ran on both hosts | `CONFIRMED` | E3 shared Hash entity (host_count 2), E1/E2 Amcache | |
| F8 | `Teams.exe` running from the user profile is malicious | `CONTRADICTED` | E1 `GH-EXEC-SUSPATH-001` (Amcache publisher Microsoft Corporation, first seen 2026-10-27) | Standard per-user Teams install path, present three weeks before the incident, and absent from the E4 graph. |

## 4. Timeline (UTC)

| Time | Host | Activity | Evidence | State |
|---|---|---|---|---|
| 2026-10-27 08:03:12 | WKSTN-DEMO-01 | `Teams.exe` first recorded in Amcache (publisher Microsoft) | E1 | context |
| 2026-11-18 01:12:05 | WKSTN-DEMO-01 | `Invoice_8841.docm` created in Downloads | E1 | `CONFIRMED` |
| 2026-11-18 01:12:40 | WKSTN-DEMO-01 | WINWORD starts encoded PowerShell | E1 | `CONFIRMED` |
| 2026-11-18 01:12:41 | WKSTN-DEMO-01 | Script block calls a download of `hxxp://cdn-update[.]invalid/u/updsvc.exe` | E1 | `CONFIRMED` (call); `LIKELY` (transfer) |
| 2026-11-18 01:12:47 | WKSTN-DEMO-01 | `updsvc.exe` created under `%APPDATA%\Microsoft\Network` | E1 | `CONFIRMED` |
| 2026-11-18 01:12:51 | WKSTN-DEMO-01 | `updsvc.exe` executes (Prefetch, BAM, Amcache) | E1 | `CONFIRMED` |
| 2026-11-18 01:13:30 | WKSTN-DEMO-01 | Scheduled task `\Microsoft\Windows\NetSync\Updater` created | E1 | `CONFIRMED` |
| 2026-11-18 04:27:09 | WKSTN-DEMO-01 | `updsvc.exe` uses explicit credentials for `DEMO\svc_backup` to SRV-DEMO-02 | E1 | `CONFIRMED` |
| 2026-11-18 04:27:12 | SRV-DEMO-02 | Network logon (type 3) by `DEMO\svc_backup` from 10.20.30.41 | E2 | `CONFIRMED` |
| 2026-11-18 04:27:14 | SRV-DEMO-02 | `updsvc.exe` written through `ADMIN$` to `C:\Windows\Temp` | E2 | `CONFIRMED` |
| 2026-11-18 04:27:20 | SRV-DEMO-02 | Service `NetSyncSvc` installed (auto start, LocalSystem) | E2 | `CONFIRMED` |
| 2026-11-18 04:27:21 | SRV-DEMO-02 | `updsvc.exe` executes | E2 | `CONFIRMED` |

## 5. Counter-evidence and alternative explanations

- **Legitimate Office automation (F1, F2):** some business macros start
  PowerShell. Against it: hidden window, encoded command, download from an
  external host to an AppData path, and immediate persistence. Not excluded:
  the document's macro content was not analyzed.
- **Software deployment (F4, F6):** deployment tools create tasks and services
  remotely. Against it: the task and service point to a user-profile and a
  `Temp` path, the service account is a backup account used from a user
  workstation, and the binary has no publisher in Amcache. Confirm with the
  change and deployment records before closing this alternative.
- **Backup activity (F5):** `svc_backup` is expected to log on to servers.
  Against it: the logon came from a workstation and the credential use was by
  `updsvc.exe`, not by backup software.
- **Teams (F8):** treated as benign; see the finding.

## 6. MITRE ATT&CK mapping

| Tactic | Technique | Finding | State |
|---|---|---|---|
| Initial Access | `T1566.001` Phishing: Spearphishing Attachment | F2 | `UNCONFIRMED` (no mail evidence) |
| Execution | `T1204.002` User Execution: Malicious File | F2 | `LIKELY` |
| Execution | `T1059.001` Command and Scripting Interpreter: PowerShell | F1 | `CONFIRMED` |
| Defense Evasion | `T1027.010` Obfuscated Files or Information: Command Obfuscation | F1 | `CONFIRMED` |
| Command and Control | `T1105` Ingress Tool Transfer | F3b | `LIKELY` |
| Persistence | `T1053.005` Scheduled Task/Job: Scheduled Task | F4 | `CONFIRMED` |
| Lateral Movement | `T1021.002` Remote Services: SMB/Windows Admin Shares | F6 | `CONFIRMED` |
| Defense Evasion, Persistence | `T1078.002` Valid Accounts: Domain Accounts | F5 | `CONFIRMED` (use); `LIKELY` (misuse) |
| Persistence | `T1543.003` Create or Modify System Process: Windows Service | F6 | `CONFIRMED` |
| Execution | `T1569.002` System Services: Service Execution | F6 | `CONFIRMED` |

## 7. Indicators of compromise

| Type | Value (defanged) | Context | First seen (UTC) | Evidence | State |
|---|---|---|---|---|---|
| URL | `hxxp://cdn-update[.]invalid/u/updsvc.exe` | Download source in script block | 2026-11-18 01:12:41 | E1 | `CONFIRMED` (in script); `LIKELY` (served the file) |
| Domain | `cdn-update[.]invalid` | Download host | 2026-11-18 01:12:41 | E1 | `CONFIRMED` |
| SHA1 | `5df7e547af1609c6abf134cb4429c7c9cf822b15` | `updsvc.exe` on both hosts | 2026-11-18 01:12:51 | E1, E2, E3 | `CONFIRMED` |
| File path | `C:\Users\alice\AppData\Roaming\Microsoft\Network\updsvc.exe` | Payload on workstation | 2026-11-18 01:12:47 | E1 | `CONFIRMED` |
| File path | `C:\Windows\Temp\updsvc.exe` | Payload on server | 2026-11-18 04:27:14 | E2 | `CONFIRMED` |
| Scheduled task | `\Microsoft\Windows\NetSync\Updater` | Workstation persistence | 2026-11-18 01:13:30 | E1 | `CONFIRMED` |
| Service | `NetSyncSvc` | Server persistence | 2026-11-18 04:27:20 | E2 | `CONFIRMED` |
| File name | `Invoice_8841.docm` | Suspected lure document | 2026-11-18 01:12:05 | E1 | `LIKELY` |
| Account | `DEMO\svc_backup` | Credentials used for lateral movement | 2026-11-18 04:27:09 | E1, E2 | `CONFIRMED` (misused) |

## 8. Coverage and limitations

- `IR_Collect.exe` was not installed: `get_ircollect_info` returned `FAILED`, so
  the workflow took the report-only path. The reports were ingested as
  supplied; the raw artifacts behind them were not re-analyzed.
- WKSTN-DEMO-01: SRUM was locked during collection, so network usage is
  unavailable. Absence of other connections is **not** shown.
- The `-enc` command line is truncated in the 4688 record; the decoded content
  comes only from script block logging (4104).
- No mail, proxy, DNS, or EDR telemetry was supplied. The initial access vector
  and any exfiltration remain unassessed.
- The binary itself was not available, so no static analysis (capa, YARA) was
  performed.
- `summary_v3` does not report per-artifact coverage
  (`NOT_PROVIDED_BY_SUMMARY_SCHEMA`); an artifact type that is missing from
  the counts was not necessarily absent on the host.

## 9. Escalation decision (SOC L1 to L2)

- **Decision:** escalate.
- **Criteria met:** `CONFIRMED` execution and persistence on two hosts, misuse
  of a privileged service account, and a service running as LocalSystem.
- **Handoff notes for L2:** start from E1 `GH-CRED-EXPLICIT-001` and E2
  `GH-LOGON-NET-001`. Open questions: how the `svc_backup` credentials were
  obtained, whether other hosts received `updsvc.exe` (hunt for the SHA1 and
  `NetSyncSvc`), and what the binary does.

## 10. Recommended actions

Recommendations only; the analyst decides and performs them.

- **Containment** (non-destructive, human-approved): network-isolate both
  hosts after preserving memory if available; disable or reset
  `DEMO\svc_backup` and review where it is used; block the domain at the proxy
  and DNS layer.
- **Further investigation:** collect the full triage package and the binary
  from both hosts; review `svc_backup` logons domain-wide since 2026-11-18;
  retrieve the mail that delivered `Invoice_8841.docm`; hunt for the SHA1, the
  task name, and the service name across the fleet.
- **Detection and tuning:** alert on Office applications starting
  PowerShell with `-enc`; alert on service creation with an image under
  `\Windows\Temp`; alert on service-account logons from user workstations.

## 11. Chain of custody

| Server | Evidence IDs | Ledger `session_id` | `seq` | `prev_record_hash` |
|---|---|---|---|---|
| ir-collect | `get_ircollect_info`: `ev_513f19548a2e4133882912dca7e3354d` (FAILED) | `ledger_1c0c44f8cde8443f87d64b784280cbcc` | 1 | `85316aaf62e1aea8e9d8e8f2dda0c87502e5152addd1f0fc5720176e38d0ad68` |
| ir-collect | E1 `ev_fec74694a6d045d686dfff22e7d78721` (WKSTN-DEMO-01 summary) | same | 2 | `4585bdc3d5e408f6f9aba867099cc07cc291415caefc048c86561beadf5435a5` |
| ir-collect | E2 `ev_4d7618351c49469cb5b275ff0f901246` (SRV-DEMO-02 summary) | same | 3 | `e0c7cc5b8a50bb38271a6d343338b076307e8036dc130f177ad472e98d0d88e5` |
| ir-collect | E3 `ev_5563a495177149c4a0e06b05e282b8ff` (correlation) | same | 4 | `e06890bf87943ca764bec2a8218c996b0d51cfbc65b65384d208e00ea14244ae` |
| ir-collect | E4 `ev_568bdc846769407592120f655b579693` (graph from the SHA1) | same | 5 | `a8ee50d89bcc29ca5b7191cbd5884fb3fbc13e5f864e96dad3ad5a6113c8601a` |

Input report `evidence_digest` values: WKSTN-DEMO-01
`12e1b5fa9b5c5db3e7a17b63550a3c22163f758475a998fc21117aaf07c19213`, SRV-DEMO-02
`4c49e70a4d9062073b91dcf12ce50f8d97615d99a18b2c6baff4b16557691a4a`.

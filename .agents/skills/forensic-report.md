---
name: forensic-report
description: Following the current workflow, turn this chat's MCP evidence, @shar causal correlation, and final review into a dialog report, and create a new HTML report after consent.
---

# Forensic report output

English | [繁體中文](../../docs/zh-TW/agents/skills/forensic-report.md)

## Common content

Output it in the current chat first, and unless the user explicitly asks for a file, do not create a Markdown, JSON, HTML, or other report file:

1. Investigation type, target, and time range
2. Tools, privileges, and evidence integrity
3. Overall conclusion and confidence level
4. High-risk / suspicious items
5. `@shar` causal correlation summary
6. Evidence that supports and does not support a malicious assessment
7. Evidence contradictions and limitations
8. Recommended actions

Write the dialog report, and any HTML report, in the language the user asked in. Headings, table headers, conclusion labels, and explanations follow that language; tool names, arguments, states, paths, hashes, and other evidence values stay exactly as MCP returned them.

## `/infection-investigation`

Must include the Autoruns review completeness and the per-item baseline table:

| Category | Entry | Image path / command | Publisher | Item risk | Reason |
|---|---|---|---|---|---|

- Cover every Autoruns row actually obtained in this investigation.
- Split large data into tables by Category.
- When the baseline is incomplete, say so explicitly.

## `/event-investigation`

Must include:

- Channels queried successfully and unsuccessfully
- Event ID, RecordId, UTC time, account, process / command line, and a message summary
- Event timeline sorted by UTC
- Cross-checks of service / task / WMI / Defender / RDP and so on
- Never merge different events with the same Event ID into one piece of evidence

Suggested table:

| UTC time | Channel | Event ID | RecordId | Account / process | Summary | Correlation state |
|---|---|---:|---:|---|---|---|

## `/file-investigation`

Must include:

- Path, existence, size, timestamps
- SHA-256 / SHA-1 / MD5
- Version, signature, publisher
- ADS
- Open handles
- Process / parent / network / DLL correlation
- Timestamp limitations and missing historical execution evidence

## No fabrication

Never fabricate hashes, process trees, timelines, IOCs, threat intelligence, historical network activity, or file origins.

## HTML report

Only after the dialog report is complete, ask, in the user's language:

> Should I create a new HTML forensic report in the current project directory from the MCP evidence in this chat?

Create it only after explicit consent:

`forensic_report_YYYYMMDD_HHMMSS.html`

Limits:

- Use only this chat's evidence.
- Do not read, modify, or overwrite earlier reports.
- The HTML must agree with the dialog report's conclusions, tables, causal correlation, and limitations.
- When the base evidence was not obtained, do not generate a fake report.

Completion state: `DIALOG_REPORT_COMPLETE`; after the HTML is created, `HTML_REPORT_COMPLETE`.

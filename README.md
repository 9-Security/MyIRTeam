# MyIRTeam — Agent-neutral DFIR Workspace

English | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md)

[![MyIRTeam MCP server on Glama](https://glama.ai/mcp/servers/9-Security/MyIRTeam/badges/score.svg)](https://glama.ai/mcp/servers/9-Security/MyIRTeam)

An evidence-first DFIR workspace that is **not tied to any one AI agent runtime**.
Live triage is Windows only; offline analysis covers Windows artifacts plus
Linux/macOS UAC collections through the IR_Collect engine (not macOS unified
logs, disk images, or memory analysis). MCP servers perform bounded evidence
collection and offline analysis; the calling AI owns causal reasoning,
counter-evidence, risk, and the report. Claude, Codex, Cursor, AGY, or a custom
agent can use the same core capabilities as long as it can connect to stdio MCP
servers.

The minimal cross-runtime entry point is [`BOOTSTRAP.md`](BOOTSTRAP.md), the
agent-neutral operating contract is [`AI_AGENT_GUIDE.md`](AI_AGENT_GUIDE.md), the
machine-readable capabilities are in [`agent-manifest.json`](agent-manifest.json),
and the MCP configuration starting point is
[`mcp-config.example.json`](mcp-config.example.json). [`AGENTS.md`](AGENTS.md) is
the entry point for agents that support that format; [`.agents/`](.agents/) is only
an optional AGY adapter, not a core dependency.

> Language of the other documents: all are in English. `AI_AGENT_GUIDE.md`,
> `AGENTS.md`, `PORTABLE.md`, `DEPLOYMENT_CHECKLIST.md`, `PRIVACY.md`, `VALIDATION.md`,
> `ir-collect-mcp/DESIGN.md`, the `mcp-server/`, `artifact-forensic-mcp/` and
> `examples/evtx-demo/` READMEs, and the `usb-collect/` manuals also have Traditional Chinese translations (`*.zh-TW.md`); the AGY
> adapter under `.agents/` has its translation in
> [`docs/zh-TW/agents/`](docs/zh-TW/agents/agents.md). All are kept in step by
> `tests/test_translations.py`.

## Why MyIRTeam

AI agents can read logs and artifacts faster than any analyst, but in an
investigation speed is not the hard part. An agent that guesses a verdict,
touches the compromised host, or cannot show where a claim came from creates more
work for the analyst who has to sign the report. MyIRTeam is built around the
opposite habits: the agent does the tedious collection, parsing, and correlation;
every claim stays traceable to evidence; and the analyst keeps the judgment.

### Core principles

| Principle | What it means in practice |
|---|---|
| **Evidence first, leads are not verdicts** | MCP tools return facts, provenance, and leads. The calling AI does the causal analysis and must state each conclusion as `CONFIRMED`, `LIKELY`, `UNCONFIRMED`, `CONTRADICTED`, or `NOT_OBSERVED`, with counter-evidence and limitations. A YARA or Hayabusa hit is a lead to check, never a verdict. |
| **Do no harm to the evidence** | Live tools are read-only. Suspicious files are never executed, modified, quarantined, or uploaded. Host-changing collection is off by default and passes three gates: a deployment flag, an explicit acknowledgement, and a human confirmation. |
| **Verifiable chain of custody** | Every response is an Evidence Envelope with an ID, snapshot, status, limitations, and provenance. Each tool call is written to a hash-chained ledger, and responses carry anchors that detect a rewritten ledger when they are kept outside the host. |
| **Enforced, not just requested** | Safety rules live in code and configuration as well as in prompts: refusal codes, path allowlists, size and compression limits, and Claude Code hooks that block shells, writes, and direct evidence reads during an investigation. |
| **Agent-neutral and open** | Any MCP-capable agent (Claude, Codex, Cursor, AGY, or your own) gets the same tools, machine-readable workflows, and evidence contract. No vendor lock-in for your process. |
| **Built for the field** | Collect on the endpoint with a USB kit that installs nothing there, then analyze in the lab with no AI on the victim host. The analysis workspace is portable: copy the folder, and it runs offline with Python and the MCP SDK (see [`PORTABLE.md`](PORTABLE.md)). |

### Who it is for

SOC L1/L2 analysts triaging endpoint alerts, incident responders and DFIR
practitioners working on Windows hosts or analyzing Windows and Linux/macOS UAC
collections, MSSP teams that need repeatable, auditable workflows across
customers, and educators who want to show how an AI agent can assist an
investigation without taking it over.

### What it is not

Not an EDR, not an antivirus, and not an automated verdict engine. It does not
replace a trained analyst: it gives one a faster, safer, and better-documented
way to work. Findings still need human review before they drive containment or
reporting. Live triage is Windows only; offline analysis covers Windows
artifacts and Linux/macOS UAC collections through the IR_Collect engine, and
does not cover macOS unified logs, disk images, or memory analysis.

## Try it in five minutes

The [synthetic demo case](examples/demo-case/README.md) walks through a fictional
two-host intrusion (macro document, encoded PowerShell, scheduled task, lateral
movement with a service account, new service) on any operating system, without
`9SEC_EvidW.exe` or real evidence. Compare your agent's answer with the
[example report](examples/demo-case/example-report.md), which follows the
[investigation report template](templates/report-template.md) every workflow uses.

The [EVTX demo](examples/evtx-demo/README.md) is a recorded run on public logs of real
lateral movement: the report, a refused attempt to read the evidence around the MCP tools,
the hook's answers to those calls, and the verification of the run's chain-of-custody
ledger, which also catches a one-character change.

## Agent-neutral core

```text
Any MCP-capable AI agent
        │
        ├─ myirteam-core MCP  → deterministic intent, capabilities, schemas, machine-readable workflows
        ├─ local-forensic MCP → read-only live Windows triage
        ├─ ir-collect MCP     → deep analysis and correlation of collected Windows and Linux/macOS UAC artifacts
        └─ artifact-forensic  → EZ Tools, Hayabusa, capa, and YARA leads for allowlisted standalone / ZIP-member Windows artifacts
                │
                └─ facts / provenance / leads → interpreted by the calling AI
```

- AGY slash commands, role system, or internal state are not required.
- `@shar` is the SOC causal-analysis alias kept by the AGY adapter; other agents
  run the same reasoning stage directly.
- An adapter may change the UI and command names, but not the MCP evidence boundary
  or the "leads are not verdicts" principle.

`myirteam-core` is a cross-platform, read-only discovery server that provides
`get_bootstrap_instructions`, `resolve_investigation_intent`,
`get_project_capabilities`, `get_workflow`, `get_evidence_schema`, and
`get_report_template` (the [investigation report template](templates/report-template.md)
every workflow uses for its final report), and `export_iocs`, which turns the report's
assessed IoCs into a STIX 2.1 bundle or CSV with a TLP marking for a SIEM or threat
intelligence platform. It never
reads the live host or an evidence path. The resolver selects a workflow from the
manifest and from which parameters are present; it does not open paths. Agents that
cannot read project files directly still receive the same contract through MCP.

All four servers declare the shared entry point and the no-bypass rules in their MCP
initialization `instructions`, so clients that do not load workspace documents still
receive the minimum operating guidance.

Every `local-forensic`, `ir-collect`, and `artifact-forensic` tool returns
`response_format="evidence_v1"` by default: a uniform evidence ID, snapshot, status,
errors, limitations, and provenance. `response_format="legacy"` is off by default:
unless the operator sets `MYIRTEAM_LEGACY_RESPONSE_FORMAT=on`, a legacy request is
refused with `LEGACY_RESPONSE_FORMAT_DISABLED` before the tool runs. The switch exists
only for integrations that have not migrated yet, until legacy output is removed.

## Source-only repository

The public repository contains the MCP source, workflows, schemas, runtime adapters,
documentation, and anonymous test fixtures. It intentionally excludes:

- real endpoint evidence, collected ZIP files, sidecars, and forensic reports;
- machine-specific MCP or agent configuration;
- third-party executables, DLLs, parser maps/plugins, and rule bundles;
- the separately built or distributed `9SEC_EvidW.exe` field collector.

Install optional tools locally according to
[`External Tools/README.md`](External%20Tools/README.md). Their expected versions,
stable paths, and SHA-256 values remain machine-readable in
[`external_tools_manifest.json`](External%20Tools/external_tools_manifest.json).
`python bootstrap_tools.py --install --accept-licenses` downloads and verifies Hayabusa,
capa, YARA-X, IR_Collect, EZ Tools (EZ Tools need the .NET 10 runtime), and the Sysinternals
tools local-forensic runs; it runs only
when you invoke it, and the MCP servers never download anything.
Source-only validation works without these tools; tool-backed E2E tests report `SKIP`
until the pinned tools are installed.

## Quick registration for any agent

```powershell
python -m pip install --require-hashes --only-binary=:all: -r requirements.lock.txt
```

`requirements.lock.txt` pins every package the four servers need, including transitive
ones, to a reviewed version and SHA-256, so pip refuses a file that differs. All four
servers pin the MCP Python SDK v2 line (`mcp>=2.3,<3`) and speak MCP protocol
2025-11-25 and 2026-07-28. Each server runs one tool call at a time. Moving to SDK v3
requires a separate compatibility review.

Then generate MCP configuration for the current project location:

```powershell
python portable_setup.py
```

This writes generic, Claude, Cursor, and AGY JSON plus Codex TOML; import or merge the
matching file and reload the client. Run it again after moving the project or when a
USB drive letter changes; see [`PORTABLE.md`](PORTABLE.md). If the runtime does not
load workspace instructions automatically, import [`BOOTSTRAP.md`](BOOTSTRAP.md) into
its project or system instructions. Every new investigation starts with:

```text
myirteam-core/resolve_investigation_intent("<complete user request>")
myirteam-core/get_workflow("<workflow_id returned by the resolver>")
```

Codex loads this entry point from [`AGENTS.md`](AGENTS.md), AGY from the
[`.agents/`](.agents/) adapter, and Claude Code from [`CLAUDE.md`](CLAUDE.md). Other
clients use `BOOTSTRAP.md`; a client that can only discover MCP may call
`myirteam-core/get_bootstrap_instructions` first. Every client still uses the same
manifest resolver and machine-readable workflows.

## Four usage modes

| Mode | Purpose | Entry point |
|---|---|---|
| **Live host AI investigation** | Live triage of the Windows host running the MCP server; start the MCP client as administrator, or Windows hides part of the evidence | `local-forensic` MCP ([`mcp-server/`](mcp-server/)); workflow IDs `infection-investigation`, `event-investigation`, `file-investigation` |
| **Offline deep analysis** | Safe-copy analysis of collected Windows artifact folders / ZIPs and Linux/macOS UAC collections (folders, `.tar`, `.tar.gz`, `.tgz`, or ZIP; `input_kind="unix_collection"`): facts, ATT&CK Guided Hunt, cross-host correlation, and an investigation graph. Archives are guarded by member, size, and compression-ratio limits with before/after source SHA-256; missing count maps are explicitly marked unavailable. Engine facts cover IR_Collect Windows cases and Linux/macOS UAC collections (reporting the `uac` block and `not_parsed_by_engine` as a coverage limitation; not macOS unified logs, disk images, or memory analysis); Windows files under original paths (KAPE, Velociraptor, CyLR, or manual copies) also receive engine facts for one Windows installation per input, always followed by Hayabusa and raw artifact analysis through `artifact-forensic` for their raw artifacts, which also works without the IR_Collect engine installed (`artifact-forensic` has Windows parsers only and is never used for UAC) | `ir-collect` MCP ([`ir-collect-mcp/`](ir-collect-mcp/)); workflow ID `deep-analysis` (AGY alias `/deep-analysis <folder>`) |
| **Offline artifact hunt** | Verify sidecars, inventory and hash evidence and ZIP members with explicit artifact coverage; parse ZIP or standalone Windows EVTX, Prefetch, Amcache and Registry (including bounded `.LOG1/.LOG2`), and MFT / USN; inspect PE, entropy, and strings; produce Hayabusa, capa, and YARA leads that match the source type | `artifact-forensic` MCP ([`artifact-forensic-mcp/`](artifact-forensic-mcp/)); workflow IDs `offline-artifact-investigation`, `offline-file-investigation` |
| **Model A: USB collection → lab analysis** | Take a forensic USB to the compromised endpoint and **only collect**; analyze back in the lab (no AI runs on the victim host) | Collect with [`usb-collect/`](usb-collect/) → analyze with `ir-collect` |

## Model A: collect on the endpoint, analyze in the lab (recommended field workflow)

The victim host runs a single collector that writes its output to the USB drive, for a
minimal footprint. All analysis happens in the lab; the AI never touches the victim
host.

```
[Field] Run usb-collect\COLLECT.bat elevated  ->  <HOST>-<UTC>.zip (+.sha256) on the USB
   |                                               (written to USB, not the endpoint C:; custody logged)
[Lab]   Verify SHA-256  ->  ir-collect: analyze_triage_zip("<...>.zip")
   |                        (or correlate_hosts / expand_investigation_graph)
[Verdict] Calling AI performs SOC causal analysis + strict review + report (Guided Hunt hits are leads, not verdicts)
```

- Field quick reference: [`usb-collect/FIELD_SOP.md`](usb-collect/FIELD_SOP.md)
- Lab analysis host deployment: [`DEPLOYMENT_CHECKLIST.md`](DEPLOYMENT_CHECKLIST.md)
- Full manual: [`usb-collect/MANUAL.md`](usb-collect/MANUAL.md)
- Analysis engine (MCP) design and tool list: [`ir-collect-mcp/DESIGN.md`](ir-collect-mcp/DESIGN.md), [`ir-collect-mcp/README.md`](ir-collect-mcp/README.md)

## ir-collect MCP (AI-agnostic, usable from any MCP client)

Wraps the IR_Collect **offline analysis engine** as a standalone MCP server that any
agent runtime can consume. Seven tools: six read-only analysis tools
(`get_ircollect_info`, `analyze_artifact_folder`, `analyze_triage_zip`,
`ingest_analysis_report`, `correlate_hosts`, `expand_investigation_graph`) and one
**gated** collection tool (`collect_triage_package`, disabled by default). See
[`ir-collect-mcp/`](ir-collect-mcp/).

> Deployment note: analysis tools safely refuse every path until
> `IRCOLLECT_EVIDENCE_ROOTS` is set. Point it at your evidence folder in the active
> MCP client configuration; see [`mcp-config.example.json`](mcp-config.example.json)
> for a generic example and [`.agents/mcp_config.json`](.agents/mcp_config.json) for
> the AGY adapter.

## Enforced controls and chain of custody

- **Tool annotations**: every MCP tool declares `readOnlyHint` / `destructiveHint`, so
  a client can tell read-only tools from host-changing ones before calling them.
- **Evidence ledger**: the three evidence servers append every call to an append-only,
  hash-chained JSONL ledger under `cases/ledger/`. `provenance.ledger_ref` in each
  response points to its record and carries `prev_record_hash` as an external anchor:
  record `seq` and `prev_record_hash` in a ticket or SIEM, then verify with
  `python -m myirteam_common.ledger verify <file> --anchor <seq>:<prev_record_hash>`.
  This detects a ledger that was rewritten even with recomputed hashes. Basic check:
  `python -m myirteam_common.ledger verify <file>`. The ledger core is a standalone,
  stdlib-only package, [`packages/mcp-evidence-ledger`](packages/mcp-evidence-ledger/README.md)
  (format: [SPEC.md](packages/mcp-evidence-ledger/SPEC.md)), usable by other MCP servers.
- **Three gates for live collection**: deployment flag → `acknowledge_live_response` →
  MCP elicitation confirmation by a person (operator recorded in the response and the
  ledger).
- **Claude Code investigation mode**: hooks in [`.claude/settings.json`](.claude/settings.json)
  block Shell, file writes, subagents, direct evidence reads, and live collection once
  the resolver has been called (a new HTML report needs the user's approval); the user
  ends the mode with a message that is just `#end-investigation` (a short label before it
  is allowed).
  `permissions.deny` also blocks edits (Edit rules also cover Write) to the ledger, the hooks,
  `.claude/settings*.json`, and the hook state at all times. These controls constrain
  the agent's file tools; production hosts should still protect `cases/ledger/` and
  `.claude/` with operating-system permissions.
- **MCP-native entry points**: every workflow is an MCP prompt of `myirteam-core`
  (Claude Code: `/mcp__myirteam-core__infection-investigation`, and so on); contract
  documents are exposed as `myirteam://` resources; `evidence_v1` responses are also
  returned as `structuredContent`.
- **Autoruns summary and paging**: `collect_autoruns(view="summary")` returns counts,
  factual attribute flags, and a snapshot ID; `read_autoruns_snapshot` pages that same
  snapshot instead of returning thousands of rows at once.
- **Paging of other live results**: a large result returns its first rows, and
  `read_live_snapshot` reads the rest of the same collection. Results that can miss rows
  because the server is not elevated carry the limitation `NOT_ELEVATED`.

See [`AI_AGENT_GUIDE.md`](AI_AGENT_GUIDE.md) §5 for details.

## Validation and development

All tests run through [`tests/suite/test_scripts.py`](tests/suite/test_scripts.py).
Each test is still a standalone script (`python -B <script>`), so it can be run on a
field Windows host without pytest. A new test script must be registered in that list,
or the suite fails.

```powershell
python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.lock.txt
python -m pytest -q -rs                                  # all source + MCP SDK tests (SKIP without the SDK)
python -m ruff check .                                   # lint
python -m mypy                                           # myirteam_common, portable_*.py, validation, and the three server packages
python portable_setup.py --check-reference               # committed MCP configs match the tool pins
```

Coverage (each script runs in a subprocess under `coverage run --parallel-mode`;
settings and the threshold are in `[tool.coverage]` of `pyproject.toml`):

```powershell
python -m coverage erase                                 # clear data left by earlier (or interrupted) runs
$env:MYIRTEAM_COVERAGE = "1"; python -m pytest -q -rs; Remove-Item Env:MYIRTEAM_COVERAGE
python -m coverage combine
python -m coverage report                                # fails below fail_under
```

Tool-level tests (`tests/test_local_forensic_tools.py`,
`ir-collect-mcp/tests/test_ircollect_tools.py`,
`artifact-forensic-mcp/tests/test_artifact_tools.py`) replace the PowerShell,
Sysinternals, IR_Collect, Hayabusa, capa, YARA, and EZ Tools runners with fakes (the
bounded runners themselves are exercised against the current Python interpreter).
They verify that parameter validation happens before execution, that inputs are
passed only through `FORENSIC_*` environment variables, the Evidence Envelope tool
name and target, and that source evidence is not modified.

Manual E2E tests that need real external tools or a real host are not part of the
suite:

```powershell
python artifact-forensic-mcp\tests\e2e_static_tools.py   # installed pinned tools; missing tools are SKIP
python ir-collect-mcp\tests\e2e_sample_case.py           # installed pinned 9SEC_EvidW.exe; missing tool is SKIP
```

- **Single source of truth for tool pins**: external tool versions and SHA-256 values
  are maintained only in
  [`External Tools/external_tools_manifest.json`](External%20Tools/external_tools_manifest.json);
  `mcp_env_pin` names the matching server environment variable. `portable_setup.py`
  generates per-machine configuration from it, and `--write-reference` regenerates
  `mcp-config.example.json` and `.agents/mcp_config.json`. The servers' built-in
  `BUNDLED_*` constants are runtime fallbacks that `static_validate.py` keeps equal to
  the manifest.
- **CI**: `source-only` (Windows, no SDK) checks that the core does not depend on the
  SDK; `full` (Windows / Ubuntu × Python 3.11 / 3.13) runs lint, type checks, config
  drift, and all tests, and the Ubuntu / Python 3.13 cell also enforces the coverage
  threshold. Dependabot checks pip and GitHub Actions weekly.

## Other documents

- Agent-neutral AI agent contract: [`AI_AGENT_GUIDE.md`](AI_AGENT_GUIDE.md)
- Minimal cross-runtime startup contract: [`BOOTSTRAP.md`](BOOTSTRAP.md)
- Claude Code startup adapter: [`CLAUDE.md`](CLAUDE.md)
- Machine-readable capabilities and tool list: [`agent-manifest.json`](agent-manifest.json)
- Generic MCP configuration template: [`mcp-config.example.json`](mcp-config.example.json)
- Portable deployment and USB relocation: [`PORTABLE.md`](PORTABLE.md)
- Lab analysis host deployment checklist: [`DEPLOYMENT_CHECKLIST.md`](DEPLOYMENT_CHECKLIST.md)
- Evidence privacy, air-gapped use, and local models: [`PRIVACY.md`](PRIVACY.md)
- Validation on public DFIR datasets: [`VALIDATION.md`](VALIDATION.md)
- Investigation report template: [`templates/report-template.md`](templates/report-template.md)
- Synthetic demo case and quickstart: [`examples/demo-case/`](examples/demo-case/README.md)
- Recorded demo on public EVTX: [`examples/evtx-demo/`](examples/evtx-demo/README.md)
- Evidence / workflow schemas: [`schemas/`](schemas/)
- Machine-readable workflows: [`workflows/`](workflows/)
- External tool placement: [`External Tools/README.md`](External%20Tools/README.md)
- Vulnerability reporting and evidence submission policy: [`SECURITY.md`](SECURITY.md)

## Contributing

Bug reports, workflow feedback from real use (with the evidence left out), synthetic
test fixtures, translations, and new artifact parsers are all welcome. Start with
[`CONTRIBUTING.md`](CONTRIBUTING.md) for the development setup, the checks CI runs,
and the evidence rules for contributions; everyone taking part follows the
[Code of Conduct](CODE_OF_CONDUCT.md). Changes are listed in
[`CHANGELOG.md`](CHANGELOG.md). Report vulnerabilities privately as described in
[`SECURITY.md`](SECURITY.md).

## License

MyIRTeam source code and project-authored documentation are released under the
[MIT License](LICENSE). Third-party tools are not included and remain subject to their
own licenses or EULAs.

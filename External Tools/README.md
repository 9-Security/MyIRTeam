# External tools

This directory defines stable local paths for optional forensic tools. The public
source repository intentionally contains only this guide and
`external_tools_manifest.json`; it does not contain executables, DLLs, parser maps,
plugins, rule bundles, or runtime files.

## Installation policy

1. Obtain each tool separately from its official project source, or use
   `bootstrap_tools.py` for the GitHub release tools, EZ Tools and Sysinternals tools
   listed below.
2. Review and accept that project's license or EULA yourself.
3. Place the complete distribution at the manifest's `stable_relative_path`, or let
   the bootstrap script install there after verification.
4. Verify the version and SHA-256 against `external_tools_manifest.json`
   (`python bootstrap_tools.py --verify` checks every pinned tool).
5. Restart the MCP client and call the corresponding server info tool.

The manifest is the single source of truth for pins. A tool's `mcp_env_pin`
names the MCP server and environment variable that receive its SHA-256;
`portable_setup.py` generates MCP configs from it (`--check-reference` detects
drift in the committed reference configs).

### Trust models

- **GitHub release tools** (Hayabusa, capa, YARA-X, IR_Collect): trusted by reviewed
  archive SHA-256 and executable SHA-256 pins in this manifest.
- **EZ Tools** (EvtxECmd, PECmd, AmcacheParser, RECmd, MFTECmd): trusted by
  Authenticode signer (ZimTech LLC / Sectigo), because Eric Zimmerman's distribution
  serves only the newest build at a stable URL. `Get-AuthenticodeSignature` may contact
  online revocation or chain-building services; MyIRTeam does not rely on revocation for
  install decisions—use manifest `signer_thumbprints` / `revoked_thumbprints` and optional
  `--trust-thumbprint` instead. The installer records the installed executable SHA-256 and
  whole-folder `tree_sha256` in `local_pins.json`. `portable_setup.py` prefers the exe pin
  when it matches the installed file. The manifest exe pin is the **tested build's main
  executable** MyIRTeam validated; `tested_tree_sha256` is the reviewed whole-folder digest.
  MCP servers check only the exe pin. `bootstrap_tools.py --verify` checks the entire tree.
  Other signed builds may work but are flagged as not yet tested until the manifest is
  updated. During an upgrade the previous tool folder is renamed to `<ToolDir>.previous`
  only until the new build passes verification; if verification fails, the previous folder
  is restored and `.previous` is removed.
- **Sysinternals** (autorunsc, sigcheck, tcpvcon, handle): Microsoft also serves only the
  newest build. The installer accepts a 64-bit executable whose Authenticode signature is
  valid, timestamped, issued to Microsoft Corporation, and chains through a pinned Microsoft
  code-signing CA (`ca_signature_trust.intermediate_thumbprints`) to the pinned Microsoft root.
  It installs only the executable and `Eula.txt` into `Sysinternals Suite/`. local-forensic
  checks the executable's SHA-256 pin before each run and refuses a folder holding anything but
  `.exe`, `.chm` and `.txt` files. A newer signed build is recorded in `local_pins.json` and
  flagged as not yet tested.

### Bootstrap installer

MCP servers never download tools. From the project root, after you review each
license (Hayabusa is AGPL-3.0):

```powershell
python bootstrap_tools.py --verify
python bootstrap_tools.py --install --accept-licenses
```

Install only selected tools: `python bootstrap_tools.py --install hayabusa evtxecmd --accept-licenses`.

Fetch newer signed EZ Tools or Sysinternals builds without changing the tested manifest pin:
`python bootstrap_tools.py --upgrade --accept-licenses` (or name specific tool IDs).

If ZimTech ships a build signed with a new certificate you have reviewed, add
`--trust-thumbprint <THUMBPRINT>` with `--install` or `--upgrade`.

Re-check Authenticode on installed EZ binaries (may contact revocation services online):
`python bootstrap_tools.py --verify --signatures`.

Air-gapped: download the release ZIPs on a connected machine, copy them into a
folder using each manifest URL's file name (for example `EvtxECmd.zip`), then:

```powershell
python bootstrap_tools.py --install --from-dir C:\staging\archives --accept-licenses
```

EZ Tools 2026.11 builds require the **.NET 10** runtime (Microsoft.NETCore.App). Unlisted
entries still require manual installation from their official sources.

MyIRTeam MCP servers never download or update external tools automatically.
`bootstrap_tools.py` runs only when you invoke it explicitly. A missing tool is a
supported deployment state: the relevant MCP operation reports a limitation instead of
using an unregistered fallback.

## Official project sources

- Sysinternals Suite: [Microsoft Sysinternals](https://learn.microsoft.com/sysinternals/downloads/sysinternals-suite)
- Eric Zimmerman Tools: [Eric Zimmerman's official tools site](https://ericzimmerman.github.io/)
- Hayabusa: [Yamato-Security/hayabusa releases](https://github.com/Yamato-Security/hayabusa/releases)
- capa: [mandiant/capa releases](https://github.com/mandiant/capa/releases)
- YARA-X: [VirusTotal/yara-x releases](https://github.com/VirusTotal/yara-x/releases)
- IR_Collect: [9-Security/IR_Collect releases](https://github.com/9-Security/IR_Collect/releases)
- Volatility 3: [volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3)
- WinPmem: [Velocidex/WinPmem releases](https://github.com/Velocidex/WinPmem/releases)

KAPE is not redistributed by this source repository. Install it only through a source and
license channel you are authorized to use. Do not replace a pinned
file silently: update the manifest, built-in pins, portable configuration pins, and tests
together.

## Stable local layout

- Put `autorunsc64.exe`, `sigcheck64.exe`, `tcpvcon64.exe`, and `handle64.exe` under
  `Sysinternals Suite/` at the project root (`bootstrap_tools.py` does this). Keep only
  `.exe`, `.chm` and `.txt` files there.
- Keep each analyzer folder free of other files: local-forensic and artifact-forensic refuse
  to run a tool next to an unexpected DLL, `.manifest`, `.config` or folder.
- Put other analyzers at the `stable_relative_path` declared in
  `external_tools_manifest.json`.
- Put the separately obtained field collector at `usb-collect/9SEC_EvidW.exe` only when
  building an authorized USB collection kit.

Never commit the installed tool directories. Their presence is local deployment state,
not source code.

## Safety rules

- An empty SHA-256 pin means integrity is not verified and the backend must not be
  selected automatically.
- KAPE, WinPmem, ProcDump, and live collection remain gated and are never part of the
  default anomaly investigation.
- Parser, detection, and capability matches are investigation leads, not verdicts.
# External tools

This directory defines stable local paths for optional forensic tools. The public
source repository intentionally contains only this guide and
`external_tools_manifest.json`; it does not contain executables, DLLs, parser maps,
plugins, rule bundles, or runtime files.

## Installation policy

1. Obtain each tool separately from its official project source, or use
   `bootstrap_tools.py` for the four GitHub release tools listed below.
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

### Bootstrap installer (GitHub release tools only)

MCP servers never download tools. From the project root, after you review each
license (Hayabusa is AGPL-3.0):

```powershell
python bootstrap_tools.py --verify
python bootstrap_tools.py --install --accept-licenses
```

Install only selected tools: `python bootstrap_tools.py --install hayabusa capa --accept-licenses`.

Air-gapped: download the release ZIPs on a connected machine, copy them into a
folder using each manifest URL's file name, then:

```powershell
python bootstrap_tools.py --install --from-dir C:\staging\archives --accept-licenses
```

The bootstrap script covers Hayabusa, capa, YARA-X, and IR_Collect only. EZ Tools,
Sysinternals, and other entries still require manual installation from their official
sources.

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

- Put `autorunsc.exe`, `sigcheck.exe`, `tcpvcon.exe`, and `handle.exe` under
  `Sysinternals Suite/` at the project root.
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
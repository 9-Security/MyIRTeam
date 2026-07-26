# External tools

This directory defines stable local paths for optional forensic tools. The public
source repository intentionally contains only this guide and
`external_tools_manifest.json`; it does not contain executables, DLLs, parser maps,
plugins, rule bundles, or runtime files.

## Installation policy

1. Obtain each tool separately from its official project source.
2. Review and accept that project's license or EULA yourself.
3. Place the complete distribution at the manifest's `stable_relative_path`.
4. Verify the version and SHA-256 against `external_tools_manifest.json`.
5. Restart the MCP client and call the corresponding server info tool.

MyIRTeam never downloads or updates external tools automatically. A missing tool is a
supported deployment state: the relevant MCP operation reports a limitation instead of
using an unregistered fallback.

## Official project sources

- Sysinternals Suite: [Microsoft Sysinternals](https://learn.microsoft.com/sysinternals/downloads/sysinternals-suite)
- Eric Zimmerman Tools: [Eric Zimmerman's official tools site](https://ericzimmerman.github.io/)
- Hayabusa: [Yamato-Security/hayabusa releases](https://github.com/Yamato-Security/hayabusa/releases)
- capa: [mandiant/capa releases](https://github.com/mandiant/capa/releases)
- YARA-X: [VirusTotal/yara-x releases](https://github.com/VirusTotal/yara-x/releases)
- Volatility 3: [volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3)
- WinPmem: [Velocidex/WinPmem releases](https://github.com/Velocidex/WinPmem/releases)

KAPE and IR_Collect are not redistributed by this source repository. Install them only
through a source and license channel you are authorized to use. Do not replace a pinned
file silently: update the manifest, built-in pins, portable configuration pins, and tests
together.

## Stable local layout

- Put `autorunsc.exe`, `sigcheck.exe`, `tcpvcon.exe`, and `handle.exe` under
  `Sysinternals Suite/` at the project root.
- Put other analyzers at the `stable_relative_path` declared in
  `external_tools_manifest.json`.
- Put the separately obtained field collector at `usb-collect/IR_Collect.exe` only when
  building an authorized USB collection kit.

Never commit the installed tool directories. Their presence is local deployment state,
not source code.

## Safety rules

- An entry with an empty SHA-256 or version is a catalog placeholder. Integrity is not
  verified and the backend must not be selected automatically. Machine-readable policy
  fields scope the SHA-256 and version requirement to automatic selection.
- KAPE, WinPmem, ProcDump, and live collection remain gated and are never part of the
  default anomaly investigation.
- Parser, detection, and capability matches are investigation leads, not verdicts.

# MyIRTeam Portable Deployment

English | [繁體中文](PORTABLE.zh-TW.md)

> This English version is authoritative. Update both versions together
> (`tests/test_translations.py` checks that they agree).

The whole project can be copied to another folder or a USB drive. Bundled tools
and relative settings always resolve from the project root that contains
`portable_mcp.py`, never from the MCP client's current working directory.

## First-time setup

Run in the project root:

```powershell
python portable_setup.py
```

This:

1. Creates `evidence/` and `yara-rules/` (if they do not exist yet).
2. Generates the configuration for each client from the current drive letter,
   full path, and the absolute path of the current Python.
3. Points all four servers at the same `portable_mcp.py`, keeping the tool
   SHA-256 pins.

It generates by default:

- `mcp-config.generated.json`: generic `mcpServers` format.
- `mcp-config.claude.generated.json`: Claude JSON.
- `mcp-config.cursor.generated.json`: Cursor JSON.
- `mcp-config.agy.generated.json`: AGY JSON.
- `mcp-config.codex.generated.toml`: tables to merge into the Codex `config.toml`.

Optional external tools (Hayabusa, capa, YARA-X, IR_Collect, EZ Tools, Sysinternals) can be
verified or installed from pinned or signature-checked downloads before or after
`portable_setup.py`:

```powershell
python bootstrap_tools.py --verify
python bootstrap_tools.py --install --accept-licenses
python bootstrap_tools.py --upgrade --accept-licenses
```

For air-gapped hosts, place the release ZIPs in a staging folder and use
`python bootstrap_tools.py --install --from-dir <folder> --accept-licenses`.
See `External Tools/README.md` for licenses and scope.

These files never overwrite a client's global configuration automatically.
Import or merge the matching file and reload MCP; if a client's schema differs,
map each server keeping the meaning of its `command`, `args`, and `env`.

After MCP reloads, the first tool call of every new investigation is always
`myirteam-core/resolve_investigation_intent`, followed by `get_workflow` with the
workflow ID the resolver returns. Codex, AGY, and Claude Code load the same entry
point from `AGENTS.md`, `.agents/`, and `CLAUDE.md` respectively. For other
runtimes, put `BOOTSTRAP.md` into the Project / System Instructions; if a runtime
can only discover rules through MCP, call
`myirteam-core/get_bootstrap_instructions` first.

To specify external evidence or rule folders:

```powershell
python portable_setup.py `
  --evidence-root cases `
  --yara-rule-root rules
```

Each option can be repeated. Relative paths resolve from the project root;
absolute paths stay as they are. To preview without writing files:

```powershell
python portable_setup.py --stdout
```

To generate only one client format, use `--client codex`, `--client claude`,
`--client cursor`, `--client agy`, or `--client generic`; then `--output <path>`
can also set the output file.

## Moving the project, changing the drive letter, or upgrading

Nothing inside the project needs to change. Just run this once more in the new
location, and after each upgrade (the generated configs now start the
launcher with `python -B -E`, which ignores `PYTHONPATH` and other `PYTHON*`
variables; older configs keep working without that protection):

```powershell
python portable_setup.py
```

Then have the MCP client reload the newly generated matching configuration. The
MCP client has to know where the launcher is before it starts, so the client side
still needs one absolute entry point; the generator exists to update this one
unavoidable external anchor.

You can also test the portable entry point by hand:

```powershell
.\portable-mcp.cmd myirteam-core
```

This starts a stdio server that waits for MCP messages, which is normal; MCP
clients usually start it.

## Security boundary

- By default only `evidence/` is allowed as an offline evidence root.
- By default only `yara-rules/` is allowed as a YARA rule root.
- The whole project, a USB drive's root, or a whole disk is never allowed
  automatically.
- If evidence is kept elsewhere, it must be added to the allowlist explicitly
  with `--evidence-root`.
- The field-collection-only `usb-collect/` does not need Python, AI, or MCP
  started on the victim side.

`mcp-config.example.json` is a manual configuration example;
`mcp-config*.generated.*` are products of the current machine / drive location,
should be regenerated after moving, and should not be kept as fixed project
configuration.

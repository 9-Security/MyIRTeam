"""Implementation modules of the local-forensic MCP server.

These modules hold validation, normalisation, and the fixed PowerShell
scripts. The MCP tool layer and every function that locates or runs an
external program (Sysinternals tools, PowerShell) stay in
``autoruns_mcp.py``, which re-exports the names defined here.
"""

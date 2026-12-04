"""Implementation modules of the ir-collect MCP server.

These modules hold logic that does not run IR_Collect and does not read
the runtime CONFIG. The MCP tool layer, configuration loading, the built-in
SHA-256 pin, every function that runs IR_Collect, and the live-collection
gates and operator approval stay in ``server.py``, which re-exports the
names defined here for backward compatibility.
"""

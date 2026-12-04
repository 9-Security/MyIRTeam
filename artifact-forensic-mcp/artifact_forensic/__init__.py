"""Implementation modules of the artifact-forensic MCP server.

These modules hold logic that does not depend on server state that tests or
operators replace at runtime (CONFIG, tool runners, RECmd profiles). The MCP
tool layer, configuration loading, built-in SHA-256 pins, and every function
that runs an external analyzer stay in ``server.py``, which re-exports the
names defined here for backward compatibility.
"""

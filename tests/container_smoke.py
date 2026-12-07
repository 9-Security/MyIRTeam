"""Start an MCP server command over stdio and check that it lists the core tools.

Usage: python -B tests/container_smoke.py <command> [args...]

CI runs it against the container image (`docker run -i --rm myirteam-core`); locally it
also works with `python -B core-mcp/server.py`. Exits non-zero when the server does not
start, does not answer, or lacks the expected tools. Not part of the test suite: it needs
the MCP SDK and, in CI, Docker.
"""

from __future__ import annotations

import asyncio
import sys

EXPECTED_TOOLS = {"resolve_investigation_intent", "get_workflow"}
TIMEOUT_SECONDS = 120


async def list_tool_names(command: str, args: list[str], mode: str) -> set[str]:
    from mcp import StdioServerParameters
    from mcp.client import Client

    parameters = StdioServerParameters(command=command, args=args)
    async with Client(parameters, mode=mode) as client:
        result = await client.list_tools()
    return {tool.name for tool in result.tools}


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    command, args = argv[0], argv[1:]
    for mode in ("legacy", "2026-07-28"):
        names = asyncio.run(asyncio.wait_for(list_tool_names(command, args, mode), TIMEOUT_SECONDS))
        missing = EXPECTED_TOOLS - names
        if missing:
            print(f"{mode}: missing tools {sorted(missing)}; got {sorted(names)}", file=sys.stderr)
            return 1
        print(f"{mode}: {len(names)} tools, including {sorted(EXPECTED_TOOLS)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

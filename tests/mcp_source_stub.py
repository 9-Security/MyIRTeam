"""Install minimal MCP SDK stubs so server modules import without the real SDK."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import Any, Callable


class FakeMCPServer:
    def __init__(self, _name: str, **kwargs: Any) -> None:
        self.instructions = kwargs.get("instructions")
        self.name = _name

    def tool(self, **_kwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def decorator(function: Callable[..., Any]) -> Callable[..., Any]:
            return function

        return decorator

    def resource(self, *_args: Any, **_kwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def decorator(function: Callable[..., Any]) -> Callable[..., Any]:
            return function

        return decorator

    def add_prompt(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def run(self, **_kwargs: Any) -> None:
        return None


class _Resolve:
    def __init__(self, _fn: Callable[..., Any]) -> None:
        self.fn = _fn


class _Elicit:
    def __init__(self, _message: str, _schema: type[Any]) -> None:
        pass


class _ElicitationResult:
    pass


def install_mcp_source_stubs() -> None:
    """Register stub ``mcp.*`` modules for source-only server imports."""
    mcp = types.ModuleType("mcp")
    mcp_server = types.ModuleType("mcp.server")
    mcp_mcpserver = types.ModuleType("mcp.server.mcpserver")
    mcp_resolve = types.ModuleType("mcp.server.mcpserver.resolve")
    mcp_elicitation = types.ModuleType("mcp.server.elicitation")
    mcp_prompts = types.ModuleType("mcp.server.mcpserver.prompts")
    mcp_prompts_base = types.ModuleType("mcp.server.mcpserver.prompts.base")

    mcp_mcpserver.MCPServer = FakeMCPServer
    mcp_mcpserver.Context = type("Context", (), {})
    mcp_resolve.Resolve = _Resolve
    mcp_resolve.Elicit = _Elicit
    mcp_elicitation.AcceptedElicitation = type("AcceptedElicitation", (), {})
    mcp_elicitation.DeclinedElicitation = type("DeclinedElicitation", (), {})
    mcp_elicitation.CancelledElicitation = type("CancelledElicitation", (), {})
    mcp_elicitation.ElicitationResult = _ElicitationResult

    class Prompt:  # noqa: D106
        def __init__(self, **kwargs: Any) -> None:
            self.__dict__.update(kwargs)

    class PromptArgument:  # noqa: D106
        def __init__(self, **kwargs: Any) -> None:
            self.__dict__.update(kwargs)

    mcp_prompts_base.Prompt = Prompt
    mcp_prompts_base.PromptArgument = PromptArgument

    sys.modules.setdefault("mcp", mcp)
    sys.modules.setdefault("mcp.server", mcp_server)
    sys.modules.setdefault("mcp.server.mcpserver", mcp_mcpserver)
    sys.modules.setdefault("mcp.server.mcpserver.resolve", mcp_resolve)
    sys.modules.setdefault("mcp.server.elicitation", mcp_elicitation)
    sys.modules.setdefault("mcp.server.mcpserver.prompts", mcp_prompts)
    sys.modules.setdefault("mcp.server.mcpserver.prompts.base", mcp_prompts_base)


def find_repo_root(start: Path | None = None) -> Path:
    cur = (start or Path(__file__)).resolve()
    for _ in range(8):
        if (cur / "tests" / "mcp_source_stub.py").is_file():
            return cur
        if cur.parent == cur:
            break
        cur = cur.parent
    raise RuntimeError(f"could not find repo root from {start or Path(__file__)}")


def bootstrap(start: Path | None = None) -> None:
    """Put this module on ``sys.path`` (if needed) and install MCP stubs."""
    root = find_repo_root(start)
    tests_dir = str(root / "tests")
    if tests_dir not in sys.path:
        sys.path.insert(0, tests_dir)
    install_mcp_source_stubs()

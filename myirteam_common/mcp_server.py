"""MyIRTeam MCPServer factory and serialized tool registration.

MCP Python SDK v2 runs synchronous tool handlers on worker threads, so calls can
overlap unless we serialize them explicitly. Every MyIRTeam server uses
``create_myirteam_server`` and its ``.tool`` decorator to keep the v1 behaviour:
one tool body runs at a time per server process. Resolvers (for example operator
elicitation) run in the framework before the tool body and are not held behind
this lock.
"""

from __future__ import annotations

import functools
import hashlib
import inspect
import json
import math
import os
import sys
import threading
import time
import tomllib
from pathlib import Path
from typing import Any, Callable

_PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


def myirteam_version() -> str:
    """The MyIRTeam release version from pyproject.toml, reported as serverInfo.version.

    pyproject.toml is the release source of truth (tests keep CORE_VERSION equal to it),
    so servers report the product version without another constant to bump.
    """
    try:
        with _PYPROJECT.open("rb") as handle:
            version = tomllib.load(handle)["project"]["version"]
    except (OSError, KeyError, tomllib.TOMLDecodeError):
        return ""
    return version if isinstance(version, str) else ""

try:
    from mcp.server.mcpserver import Context, MCPServer
    from mcp.server.request_state import (
        AESGCMRequestStateCodec,
        InvalidRequestState,
        RequestStateCodec,
        RequestStateSecurity,
    )
except ImportError:
    _mcp_module = sys.modules.get("mcp")
    if _mcp_module is None or hasattr(_mcp_module, "__path__"):
        raise

    class Context:  # type: ignore[no-redef]
        """Stub Context for source-only tests without the MCP SDK."""

    class InvalidRequestState(Exception):  # type: ignore[no-redef]
        """Stub for source-only tests without the MCP SDK."""

    class RequestStateCodec:  # type: ignore[no-redef]
        """Stub for source-only tests without the MCP SDK."""

    class AESGCMRequestStateCodec:  # type: ignore[no-redef]
        def __init__(self, _keys: Any) -> None:
            return None

    class RequestStateSecurity:  # type: ignore[no-redef]
        def __init__(self, **_kwargs: Any) -> None:
            return None

    class MCPServer:  # type: ignore[no-redef]
        def __init__(
            self,
            name: str | None = None,
            *,
            instructions: str | None = None,
            version: str = "",
            request_state_security: RequestStateSecurity | None = None,
            **kwargs: Any,
        ) -> None:
            self.instructions = instructions
            self.name = name or "mcp-server"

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


REQUEST_STATE_TTL_SECONDS = 600.0


class SingleUseRequestStateCodec:
    """Make every sealed ``request_state`` token usable once.

    Protocol 2026-07-28 carries an elicitation answer in client-supplied
    ``input_responses`` next to the sealed ``request_state``. The SDK binds the state
    to the tool and its arguments and expires it, but accepts the same token again
    within its lifetime, so a client that retries the final round (for example after
    a timeout during a long collection) would run the approved action again.
    Rejecting a second use makes one operator approval start at most one action;
    a lost final round fails closed and the client asks again.

    The wrapped codec authenticates first, so only tokens this process minted are
    remembered. A token is identified by its decrypted payload, not by its text, so
    a second encoding of the same ciphertext cannot pass as new even with a lenient
    codec. An entry is dropped only when it is older than the state's lifetime on
    the monotonic clock and the payload's own wall-clock ``exp`` (which the SDK
    checks) has also passed, so a wall clock set back cannot revive a used token.
    """

    def __init__(self, inner: RequestStateCodec, ttl_seconds: float) -> None:
        self._inner = inner
        self._ttl = ttl_seconds
        self._used: dict[str, tuple[float, float | None]] = {}
        self._lock = threading.Lock()

    def seal(self, payload: bytes) -> str:
        return self._inner.seal(payload)

    def unseal(self, token: str) -> bytes:
        payload = self._inner.unseal(token)
        digest = hashlib.sha256(payload).hexdigest()
        now = time.monotonic()
        wall_now = time.time()
        with self._lock:
            expired = [
                key
                for key, (used_at, expires_at) in self._used.items()
                if now - used_at > self._ttl and (expires_at is None or wall_now > expires_at)
            ]
            for key in expired:
                del self._used[key]
            if digest in self._used:
                raise InvalidRequestState("request state already used")
            self._used[digest] = (now, _payload_expiry(payload))
        return payload


def _payload_expiry(payload: bytes) -> float | None:
    """The wall-clock ``exp`` the SDK seals into request state, if readable."""
    try:
        claims = json.loads(payload)
    except (UnicodeDecodeError, ValueError):
        return None
    expiry = claims.get("exp") if isinstance(claims, dict) else None
    if isinstance(expiry, bool) or not isinstance(expiry, (int, float)) or not math.isfinite(expiry):
        return None
    return float(expiry)


def single_use_request_state_security() -> RequestStateSecurity:
    """AES-256-GCM sealing with a per-process key, and single-use tokens."""
    codec = SingleUseRequestStateCodec(
        AESGCMRequestStateCodec([os.urandom(32)]),
        REQUEST_STATE_TTL_SECONDS,
    )
    return RequestStateSecurity(codec=codec, ttl=REQUEST_STATE_TTL_SECONDS)


class MyIRTeamMCPServer:
    """Thin wrapper that serializes synchronous MCP tool bodies."""

    def __init__(self, server: MCPServer) -> None:
        self._server = server
        self._tool_lock = threading.Lock()
        instructions = getattr(server, "instructions", None)
        if instructions is None:
            low = getattr(server, "_lowlevel_server", None)
            instructions = getattr(low, "instructions", None) if low is not None else None
        self.instructions = instructions

    @property
    def server(self) -> MCPServer:
        """Underlying SDK server for in-process ``Client`` sessions."""
        return self._server

    def __getattr__(self, name: str) -> Any:
        if name == "add_tool":
            # Tools must go through ``tool`` so their bodies are serialized.
            raise AttributeError("register MyIRTeam tools with the .tool decorator")
        return getattr(self._server, name)

    def tool(self, *args: Any, **kwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        register = self._server.tool(*args, **kwargs)

        def decorator(function: Callable[..., Any]) -> Callable[..., Any]:
            if inspect.iscoroutinefunction(function):
                return register(function)

            @functools.wraps(function)
            def sync_wrapper(*inner_args: Any, **inner_kwargs: Any) -> Any:
                with self._tool_lock:
                    return function(*inner_args, **inner_kwargs)

            return register(sync_wrapper)

        return decorator


def create_myirteam_server(
    name: str,
    *,
    version: str | None = None,
    instructions: str,
    request_state_security: RequestStateSecurity | None = None,
    **kwargs: Any,
) -> MyIRTeamMCPServer:
    """Create an MCPServer with MyIRTeam serialization and optional request-state policy."""
    if request_state_security is None:
        request_state_security = single_use_request_state_security()
    server = MCPServer(
        name,
        instructions=instructions,
        version=myirteam_version() if version is None else version,
        request_state_security=request_state_security,
        **kwargs,
    )
    return MyIRTeamMCPServer(server)

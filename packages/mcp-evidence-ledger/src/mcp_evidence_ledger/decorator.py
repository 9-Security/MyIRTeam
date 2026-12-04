"""The ``audited`` decorator: seal every call of a tool into a ledger."""

from __future__ import annotations

import functools
import inspect
import time
from typing import Any, Callable

from .canonical import utc_now
from .ledger import Ledger


BeforeCall = Callable[[Ledger, str, dict[str, Any]], Any]
WrapResult = Callable[[Any], Any]


def _identity(response: Any) -> Any:
    return response


def bind_arguments(signature: inspect.Signature, args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    """Return the call's arguments by name, without MCP ``Context`` objects."""
    try:
        bound = signature.bind_partial(*args, **kwargs)
        bound.apply_defaults()
        values = dict(bound.arguments)
    except TypeError:
        values = {"args": list(args), **kwargs}
    # MCP Context objects are transport state, not tool parameters.
    return {
        name: value
        for name, value in values.items()
        if type(value).__name__ != "Context"
    }


def audited(
    ledger: Ledger,
    *,
    before_call: BeforeCall | None = None,
    wrap_result: WrapResult | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator that seals every call of a tool into ``ledger``.

    - ``before_call(ledger, tool_name, arguments)`` may return a response to
      refuse the call before the tool runs; the refusal is sealed like any
      other response. Return ``None`` to let the call proceed.
    - ``wrap_result(response)`` converts the sealed response for the transport
      (for example into an MCP ``CallToolResult``). The ledger digest covers
      the response before wrapping.
    - An exception raised by the tool or by ``before_call`` is recorded and
      re-raised.

    Apply it below the framework's tool decorator so the framework registers
    the audited wrapper. ``functools.wraps`` keeps the original signature and
    docstring, which frameworks resolve through ``__wrapped__``.
    """

    wrap = wrap_result or _identity

    def decorator(function: Callable[..., Any]) -> Callable[..., Any]:
        signature = inspect.signature(function)
        tool_name = function.__name__

        def refuse(arguments: dict[str, Any], started: str) -> tuple[bool, Any]:
            if before_call is None:
                return False, None
            try:
                refusal = before_call(ledger, tool_name, arguments)
            except Exception as exc:
                # A failing policy hook is recorded like a failing tool.
                ledger.record_exception(
                    tool=tool_name,
                    arguments=arguments,
                    started_at_utc=started,
                    duration_ms=0,
                    exc=exc,
                )
                raise
            if refusal is None:
                return False, None
            return True, wrap(
                ledger.seal(
                    tool=tool_name,
                    arguments=arguments,
                    started_at_utc=started,
                    duration_ms=0,
                    response=refusal,
                )
            )

        def finish(arguments: dict[str, Any], started: str, clock: float, response: Any) -> Any:
            return wrap(
                ledger.seal(
                    tool=tool_name,
                    arguments=arguments,
                    started_at_utc=started,
                    duration_ms=int((time.perf_counter() - clock) * 1000),
                    response=response,
                )
            )

        def fail(arguments: dict[str, Any], started: str, clock: float, exc: Exception) -> None:
            ledger.record_exception(
                tool=tool_name,
                arguments=arguments,
                started_at_utc=started,
                duration_ms=int((time.perf_counter() - clock) * 1000),
                exc=exc,
            )

        if inspect.iscoroutinefunction(function):

            @functools.wraps(function)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                arguments = bind_arguments(signature, args, kwargs)
                started = utc_now()
                clock = time.perf_counter()
                refused, result = refuse(arguments, started)
                if refused:
                    return result
                try:
                    response = await function(*args, **kwargs)
                except Exception as exc:
                    fail(arguments, started, clock, exc)
                    raise
                return finish(arguments, started, clock, response)

            return async_wrapper

        @functools.wraps(function)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            arguments = bind_arguments(signature, args, kwargs)
            started = utc_now()
            clock = time.perf_counter()
            refused, result = refuse(arguments, started)
            if refused:
                return result
            try:
                response = function(*args, **kwargs)
            except Exception as exc:
                fail(arguments, started, clock, exc)
                raise
            return finish(arguments, started, clock, response)

        return wrapper

    return decorator

"""Response adapters: how a ledger reads and annotates tool responses.

The ledger itself does not know any response format. An adapter decides
whether a response can carry a ledger reference, which status and identifiers
are recorded, and how a write failure is made visible in the response.
"""

from __future__ import annotations

from typing import Any, Protocol


class ResponseAdapter(Protocol):
    """Interface the ledger uses to read and annotate tool responses."""

    def attach_ref(self, response: Any, ref: dict[str, Any]) -> bool:
        """Attach ``ref`` to ``response`` in place; return False if it cannot carry one."""
        ...

    def detach_ref(self, response: Any) -> None:
        """Remove a reference attached by ``attach_ref`` (after a failed write)."""
        ...

    def describe(self, response: Any) -> dict[str, Any]:
        """Return ``status``, ``evidence_id``, and ``snapshot_id`` for the record."""
        ...

    def mark_failure(self, response: Any, message: str) -> Any:
        """Make a ledger write failure visible in ``response`` and return it."""
        ...


def infer_status(response: Any) -> str:
    """Best-effort status for responses without a structured envelope."""
    if isinstance(response, dict):
        if response.get("error"):
            return "FAILED"
        explicit = str(response.get("status") or "").upper()
        if explicit:
            return explicit
    if isinstance(response, str) and response.strip().lower().startswith("error:"):
        return "FAILED"
    return "UNKNOWN"


class PlainResponseAdapter:
    """Default adapter: records a status and never annotates the response."""

    def attach_ref(self, response: Any, ref: dict[str, Any]) -> bool:
        return False

    def detach_ref(self, response: Any) -> None:
        return None

    def describe(self, response: Any) -> dict[str, Any]:
        return {"status": infer_status(response), "evidence_id": None, "snapshot_id": None}

    def mark_failure(self, response: Any, message: str) -> Any:
        return response

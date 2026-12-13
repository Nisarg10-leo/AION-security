"""Explicit integration adapter boundaries with AION Persons 2, 3, and 5.

Person 4 does NOT implement CORTEX ingestion (Person 2), Neo4j graph projection (Person 3),
or VERITAS/PREVENT reasoning (Person 5). These typed boundaries make every downstream
dependency explicit and fail honestly when downstream engines are unavailable.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


class DownstreamDependencyUnavailable(RuntimeError):
    """Raised when a downstream AION component (Person 2/3/5) is not wired."""

    def __init__(self, owner: str, component: str, contract: str) -> None:
        self.owner = owner
        self.component = component
        self.contract = contract
        super().__init__(
            f"Downstream dependency unavailable: {owner} ({component}) for contract {contract}."
        )


@dataclass(frozen=True, slots=True)
class AdapterDispatchResult:
    """Explicit result envelope from an adapter boundary call."""

    status: str  # "EXECUTED" | "BLOCKED_UNAVAILABLE_DEPENDENCY"
    contract_version: str
    target_op: str
    request_payload: dict[str, Any]
    adapter_selector: dict[str, Any] | None = None
    response_payload: dict[str, Any] | None = None
    dependency_note: str | None = None


class VeritasEnginePort(Protocol):
    """Port matching Person 5 `aion.domains.veritas.api.handle(session, wire)`."""

    def execute_veritas(self, request_json: bytes) -> bytes: ...


class PreventGatePort(Protocol):
    """Port matching Person 5 `aion.domains.veritas.prevent.gate(session, catalog, request)`."""

    def execute_gate(self, request_payload: dict[str, Any]) -> dict[str, Any]: ...


class DashboardFacadePort(Protocol):
    """Port matching D004-A `dashboard.1` facade for `op='guardrails'`."""

    def execute_dashboard(self, request_payload: dict[str, Any]) -> dict[str, Any]: ...


class GraphLookupPort(Protocol):
    """Port matching Person 3 Neo4j/MNEMOSYNE typed entity & history projection lookup."""

    def lookup_entity(self, kind: str, identifier: str) -> list[dict[str, Any]]: ...

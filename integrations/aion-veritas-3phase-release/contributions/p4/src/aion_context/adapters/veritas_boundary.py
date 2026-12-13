"""VERITAS (`veritas.1`) and PREVENT (`prevent.1`) downstream adapter boundaries."""

from __future__ import annotations

import json
from typing import Any

from ..models import GateRequest, StructuredOutput, VeritasRequest
from .contracts import AdapterDispatchResult, PreventGatePort, VeritasEnginePort


class VeritasAdapterBoundary:
    """Validates and dispatches `veritas.1` requests to an optional Person 5 engine port."""

    def __init__(self, engine: VeritasEnginePort | None = None) -> None:
        self._engine = engine

    def dispatch(self, structured: StructuredOutput) -> AdapterDispatchResult:
        if structured.contract_version != "veritas.1":
            raise ValueError(f"Expected veritas.1 contract, got {structured.contract_version!r}")
        # Re-verify wire contract at adapter boundary
        wire_bytes = json.dumps(structured.payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        VeritasRequest.model_validate_json(wire_bytes)
        if self._engine is None:
            return AdapterDispatchResult(
                status="BLOCKED_UNAVAILABLE_DEPENDENCY",
                contract_version=structured.contract_version,
                target_op=structured.target_op,
                request_payload=structured.payload,
                dependency_note=(
                    "Person 5 VERITAS engine (aion.domains.veritas.api.handle with TemporalStore "
                    "Session & OntologyIndex) is not wired in this standalone Person 4 package."
                ),
            )
        raw_out = self._engine.execute_veritas(
            json.dumps(structured.payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        return AdapterDispatchResult(
            status="EXECUTED",
            contract_version=structured.contract_version,
            target_op=structured.target_op,
            request_payload=structured.payload,
            response_payload=json.loads(raw_out.decode("utf-8")),
        )


class PreventGateAdapterBoundary:
    """Validates and dispatches `prevent.1` GateRequests to an optional Person 5 gate port."""

    def __init__(self, gate_port: PreventGatePort | None = None) -> None:
        self._gate_port = gate_port

    def dispatch(self, structured: StructuredOutput) -> AdapterDispatchResult:
        if structured.contract_version != "prevent.1":
            raise ValueError(f"Expected prevent.1 contract, got {structured.contract_version!r}")
        GateRequest.model_validate_json(json.dumps(structured.payload, separators=(",", ":"), sort_keys=True))
        if self._gate_port is None:
            return AdapterDispatchResult(
                status="BLOCKED_UNAVAILABLE_DEPENDENCY",
                contract_version=structured.contract_version,
                target_op=structured.target_op,
                request_payload=structured.payload,
                dependency_note=(
                    "Person 5 PREVENT gate (aion.domains.veritas.prevent.gate with Session & "
                    "approved Catalog) is not wired in this standalone Person 4 package."
                ),
            )
        response: dict[str, Any] = self._gate_port.execute_gate(structured.payload)
        return AdapterDispatchResult(
            status="EXECUTED",
            contract_version=structured.contract_version,
            target_op=structured.target_op,
            request_payload=structured.payload,
            response_payload=response,
        )

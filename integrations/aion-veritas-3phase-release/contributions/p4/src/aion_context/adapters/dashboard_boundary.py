"""Dashboard facade (`dashboard.1`) and guardrail selector adapter boundary."""

from __future__ import annotations

import json
from typing import Any

from ..models import DashboardRequest, GuardrailLookupSelector, StructuredOutput
from .contracts import AdapterDispatchResult, DashboardFacadePort


def filter_guardrails_by_selector(
    guardrails: list[dict[str, Any]], selector: GuardrailLookupSelector
) -> list[dict[str, Any]]:
    """Apply Person 4's guardrail_id / revision_fingerprint / scope selector over dashboard output."""
    matched: list[dict[str, Any]] = []
    for row in guardrails:
        if row.get("change_id") != selector.change_id:
            continue
        if selector.guardrail_id is not None and row.get("guardrail_id") != selector.guardrail_id:
            continue
        if (
            selector.revision_fingerprint is not None
            and row.get("revision_fingerprint") != selector.revision_fingerprint
        ):
            continue
        matched.append(row)
    return matched


class DashboardAdapterBoundary:
    """Validates and dispatches `dashboard.1` requests to an optional dashboard facade port."""

    def __init__(self, facade: DashboardFacadePort | None = None) -> None:
        self._facade = facade

    def dispatch(self, structured: StructuredOutput) -> AdapterDispatchResult:
        if structured.contract_version != "dashboard.1":
            raise ValueError(f"Expected dashboard.1 contract, got {structured.contract_version!r}")
        DashboardRequest.model_validate_json(json.dumps(structured.payload, separators=(",", ":"), sort_keys=True))
        selector = (
            GuardrailLookupSelector.model_validate_json(
                json.dumps(structured.adapter_selector, separators=(",", ":"), sort_keys=True)
            )
            if structured.adapter_selector is not None
            else None
        )
        if self._facade is None:
            return AdapterDispatchResult(
                status="BLOCKED_UNAVAILABLE_DEPENDENCY",
                contract_version=structured.contract_version,
                target_op=structured.target_op,
                request_payload=structured.payload,
                adapter_selector=structured.adapter_selector,
                dependency_note=(
                    "D004-A dashboard.1 facade / Person 5 GuardrailTracker lifecycle replay is not "
                    "wired in this standalone Person 4 package."
                ),
            )
        response = self._facade.execute_dashboard(structured.payload)
        if selector is not None:
            combined = [*response.get("guards", []), *response.get("guardrail_history", [])]
            response = {
                **response,
                "filtered_guardrails": filter_guardrails_by_selector(combined, selector),
            }
        return AdapterDispatchResult(
            status="EXECUTED",
            contract_version=structured.contract_version,
            target_op=structured.target_op,
            request_payload=structured.payload,
            adapter_selector=structured.adapter_selector,
            response_payload=response,
        )

"""Tests for explicit downstream adapter boundaries with AION Persons 2, 3, and 5."""

from __future__ import annotations

import json
from typing import Any

from aion_context.adapters import (
    DashboardAdapterBoundary,
    PreventGateAdapterBoundary,
    VeritasAdapterBoundary,
)
from aion_context.pipeline.resolver import ContextResolver


def test_adapters_report_unavailable_dependency_honestly_when_unwired(
    resolver: ContextResolver,
) -> None:
    t_veritas = resolver.resolve(
        "Assess exposure for synthetic:veritas:assessment-checkout at 2026-02-15T12:00:00Z sequence 3."
    )
    assert t_veritas.stage09_structured_request is not None
    out_v = VeritasAdapterBoundary().dispatch(t_veritas.stage09_structured_request)
    assert out_v.status == "BLOCKED_UNAVAILABLE_DEPENDENCY"
    assert out_v.response_payload is None
    assert "Person 5" in (out_v.dependency_note or "")

    t_gate = resolver.resolve(
        "Evaluate proposed change synthetic:prevent:remove-checkout-primary at 2026-02-15T12:00:00Z sequence 2."
    )
    assert t_gate.stage09_structured_request is not None
    out_g = PreventGateAdapterBoundary().dispatch(t_gate.stage09_structured_request)
    assert out_g.status == "BLOCKED_UNAVAILABLE_DEPENDENCY"

    t_dash = resolver.resolve(
        "Explain guardrail guardrail:f72c990a8f74ae678aa53a0a02cfa438aa246c6a565ca0543206c0a325d9ff9f "
        "for synthetic:prevent:remove-checkout-primary at 2026-02-15T12:00:00Z sequence 2."
    )
    assert t_dash.stage09_structured_request is not None
    out_d = DashboardAdapterBoundary().dispatch(t_dash.stage09_structured_request)
    assert out_d.status == "BLOCKED_UNAVAILABLE_DEPENDENCY"


def test_adapters_execute_when_mock_downstream_ports_are_wired(
    resolver: ContextResolver,
) -> None:
    class MockVeritasPort:
        def execute_veritas(self, request_json: bytes) -> bytes:
            req = json.loads(request_json.decode("utf-8"))
            return json.dumps({"echo_op": req["query"]["op"]}).encode("utf-8")

    class MockDashboardPort:
        def execute_dashboard(self, request_payload: dict[str, Any]) -> dict[str, Any]:
            return {
                "guards": [
                    {
                        "change_id": "synthetic:prevent:remove-checkout-primary",
                        "guardrail_id": "guardrail:f72c990a8f74ae678aa53a0a02cfa438aa246c6a565ca0543206c0a325d9ff9f",
                        "revision_fingerprint": "782c17f41ffd12b43f5e096c392d12a9141b11e5d746b11c6de8e0d70c6fc6f0",
                        "status": "ACTIVE",
                    }
                ],
                "guardrail_history": [],
            }

    t_v = resolver.resolve(
        "Assess exposure for synthetic:veritas:assessment-checkout at 2026-02-15T12:00:00Z sequence 3."
    )
    assert t_v.stage09_structured_request is not None
    res_v = VeritasAdapterBoundary(engine=MockVeritasPort()).dispatch(t_v.stage09_structured_request)
    assert res_v.status == "EXECUTED"
    assert res_v.response_payload == {"echo_op": "assess_exposure"}

    t_d = resolver.resolve(
        "Explain guardrail guardrail:f72c990a8f74ae678aa53a0a02cfa438aa246c6a565ca0543206c0a325d9ff9f "
        "for synthetic:prevent:remove-checkout-primary at 2026-02-15T12:00:00Z sequence 2."
    )
    assert t_d.stage09_structured_request is not None
    res_d = DashboardAdapterBoundary(facade=MockDashboardPort()).dispatch(
        t_d.stage09_structured_request
    )
    assert res_d.status == "EXECUTED"
    assert res_d.response_payload is not None
    assert len(res_d.response_payload["filtered_guardrails"]) == 1

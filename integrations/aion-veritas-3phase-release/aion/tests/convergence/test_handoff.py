"""Exercise the D004-A cursor, projection and immutable policies with the supplied logs."""

from pathlib import Path

import pytest

from aion.contracts import canonical_json
from aion.domains.convergence.graph import create, vocabulary
from aion.domains.convergence.runtime import (
    DashboardRequest,
    DashboardResponse,
    Runtime,
    State,
    handle,
)

ROOT = Path(__file__).resolve().parents[2] / "domains/cybersecurity/veritas"
CHECKOUT = "synthetic:prevent:remove-checkout-primary"


@pytest.fixture(scope="module")
def prevent():
    return Runtime(ROOT, "prevent")


@pytest.fixture(scope="module")
def veritas():
    return Runtime(ROOT, "veritas")


def test_advancing_fixture_cursor_checks_exact_next_id_and_reassesses(veritas):
    wire = veritas.store.export_log()
    before = veritas.operate(
        DashboardRequest(
            schema_version="dashboard.1",
            op="load",
            state=State(scenario="veritas"),
        )
    )
    assert before.next_accepted_request_id == "synthetic:veritas:control-change"
    replay = DashboardRequest(
        schema_version="dashboard.1",
        op="replay_event",
        state=before.state,
        accepted_request_id=before.next_accepted_request_id,
    )
    after = veritas.operate(replay)
    assert after.accepted_commit.request_id == before.next_accepted_request_id
    assert [(row.previous_state, row.current_state) for row in after.decision_changes] == [
        ("SUPPORTED_UNDER_POLICY", "REVIEW_REQUIRED"),
    ]
    duplicate = veritas.operate(replay.model_copy(update={"state": after.state}))
    assert duplicate.error == "EVENT_MISMATCH" and duplicate.state == after.state
    assert veritas.store.export_log() == wire


def test_guardrail_transition_and_reset_use_actual_frozen_cutoffs(prevent):
    request = DashboardRequest(
        schema_version="dashboard.1", op="evaluate_change", change_id=CHECKOUT
    )
    assert prevent.operate(request).gate.status == "BLOCK_UNDER_MODELED_POLICY"
    later = request.model_copy(update={"state": State(sequence=5)})
    assert prevent.operate(later).gate.status == "PASS_UNDER_MODELED_POLICY"
    guardrails = prevent.operate(
        DashboardRequest(
            schema_version="dashboard.1",
            op="guardrails",
            state=later.state,
        )
    )
    relevant = [row for row in guardrails.guardrail_history if row.change_id == CHECKOUT]
    assert [row.status for row in relevant] == ["ACTIVE", "RETIRED"]
    reset = prevent.operate(
        DashboardRequest(
            schema_version="dashboard.1",
            op="reset",
            state=later.state,
        )
    )
    assert reset.state.sequence == 2


def test_graph_and_import_model_preserve_scope_and_provenance(prevent):
    state = State(sequence=5)
    offer = DashboardRequest(schema_version="dashboard.1", op="graph", state=state)
    result = prevent.operate(offer)
    assert result.graph.knowledge.fingerprint == result.context.snapshot_fingerprint
    assert (
        result.graph.reasoning.context.snapshot_fingerprint == result.context.snapshot_fingerprint
    )
    graph = create(prevent, state.sequence)
    assert all(
        row["from_key"] in graph.nodes
        and row["to_key"] in graph.nodes
        and row["scope"] == graph.scope
        for row in graph.edges.values()
    )
    assert {row["predicate"] for row in graph.edges.values()} >= {
        "CITES",
        "JUSTIFIED_BY",
        "PROTECTS_ASSET",
        "PREVIOUS_GUARDRAIL_REVISION",
        "dependencyHasChildOccurrence",
    }
    mapping = vocabulary(prevent.session.index)
    assert len(mapping["classes"]) == 36 and len(mapping["predicates"]) == 89


def test_read_facade_rejects_unknown_scope_and_invalid_wire():
    assert DashboardResponse.from_json(handle(ROOT, b"{}")).error == "INVALID_REQUEST"
    envelope = DashboardRequest(schema_version="dashboard.1", op="graph", state=State(sequence=200))
    reply = DashboardResponse.from_json(handle(ROOT, canonical_json(envelope)))
    assert reply.error == "UNAVAILABLE_SCOPE"

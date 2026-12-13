"""Integration coverage for the frozen D004-A adapter and SENTINEL command port."""

import pytest
from aion.domains.convergence.runtime import DashboardRequest, State
from aion_person5.controller import Person5Controller

from unified.graph import inspect
from unified.service import SAMPLE_QUESTION, Application


@pytest.fixture(scope="module")
def app():
    return Application()


def test_person4_to_person5_to_core(app):
    result = app.analyst(SAMPLE_QUESTION, "veritas", 3)
    assert result["resolution_status"] == "RESOLVED"
    assert result["dispatch"]["operation"] == "assess_risk_decision"
    assert result["dispatch"]["response"]["decision"]["status"] == "REVIEW_REQUIRED"
    assert result["timings"]["core_ms"] > 0


@pytest.mark.parametrize(
    "question",
    [
        "Please investigate everything without any context.",
        "Review risk decision for the payment decision under policy veritas:scoped-decision:1 at 2026-02-15T12:00:00Z sequence 3.",
        "Assess exposure for synthetic:veritas:assessment-checkout on payments deployment at 2026-02-15T12:00:00Z through sequence 3.",
        (
            "Review risk decision synthetic:veritas:decision-checkout and payments under policy "
            "veritas:scoped-decision:1 and rule version 1 at valid_at 2026-02-15T12:00:00Z through sequence 3."
        ),
    ],
)
def test_analyst_abstention_does_not_dispatch(app, question):
    result = app.analyst(question, "veritas", 3)
    assert result["resolution_status"] != "RESOLVED"
    assert result["dispatch"] is None


def test_selected_history_is_enforced(app):
    rejected = app.analyst(SAMPLE_QUESTION, "veritas", 2)
    assert rejected["dispatch"]["error"] == "DISPATCH_REJECTED"
    assert app.analyst(SAMPLE_QUESTION, "sentinel", 3)["error"] == "INVALID_REQUEST"


def test_p5_exact_next_review_and_reset(app):
    runtime, _ = app.legacy("veritas")
    controller = Person5Controller(runtime)
    loaded = controller.load("veritas")
    wrong = controller.dispatch(
        DashboardRequest(
            schema_version="dashboard.1",
            op="replay_event",
            state=loaded.state,
            accepted_request_id="not-the-next-commit",
        )
    )
    assert wrong.error == "EVENT_MISMATCH"
    assert controller.replay_next(wrong).action == "halted_on_error"
    review = controller.review_next_event(loaded)
    assert review.replay.action == "replayed_next"
    assert review.replay.response.state.sequence == 3
    assert review.decisions.error is None and review.explanations
    states = {
        row.decision_id.split(":")[-1]: row.status for row in review.decisions.decisions
    }
    assert states == {
        "decision-checkout": "REVIEW_REQUIRED",
        "decision-payments": "SUPPORTED_UNDER_POLICY",
        "decision-processor": "INSUFFICIENT_EVIDENCE",
    }
    reset = controller.dispatch(
        DashboardRequest(
            schema_version="dashboard.1",
            op="reset",
            state=State(scenario="veritas", sequence=3),
        )
    )
    assert reset.state.sequence == 2
    assert reset.decisions == loaded.decisions


def test_allowlist_and_replay_do_not_mutate(app):
    assert app.execute("write_data", 4)["error"] == "INVALID_REQUEST"
    assert app.execute("gate", 4, key="uncatalogued")["error"] == "UNKNOWN_ID"
    assert app.execute("replay", 5, key=app.indices[7])["error"] == "EVENT_MISMATCH"
    original = app.runtime.session.store.export_log()
    replay = app.execute("replay", 5, key=app.indices[6])
    assert replay["response"]["replay"]["to_scope"]["through_sequence"] == 6
    assert app.runtime.session.store.export_log() == original


def test_graph_degradation_with_core_available(app, monkeypatch):
    monkeypatch.delenv("NEO4J_PASSWORD", raising=False)
    assert (
        inspect("admitted", runtime=app.runtime)["graph_status"] == "GRAPH_UNAVAILABLE"
    )
    response = app.execute("combined", 6)["response"]
    assert response["context"]["scope"]["through_sequence"] == 6
    assert any(len(row["proof_ids"]) == 13 for row in response["combined_assessments"])


def test_p5_engine_error_propagates(app, monkeypatch):
    controller = app.sentinel

    def unavailable(_):
        raise RuntimeError("engine unavailable")

    monkeypatch.setattr(controller, "dispatch", unavailable)
    assert app.execute("combined", 4)["error"] == "ENGINE_UNAVAILABLE"

"""Integration checks for historical evidence, policy and isolated defense planning."""

import json
from datetime import timedelta
from pathlib import Path

import pytest

from aion.contracts import canonical_json
from aion.cortex.adapter import check_adapter
from aion.domains.veritas import fixture as f
from aion.domains.veritas.api import handle
from aion.domains.veritas.contracts import Request, Response
from aion.domains.veritas.counterfactual import optimize
from aion.domains.veritas.demo import (
    CHEAP,
    CHECKOUT,
    FULL,
    PAYMENTS,
    PROCESSOR,
    TEMPORARY,
    inventory_hash,
    options,
    point,
    transactions,
)
from aion.domains.veritas.engine import Session, assess, change_report
from aion.domains.veritas.vocabulary import checked_index

ROOT = Path(__file__).resolve().parents[2] / "domains/cybersecurity/veritas"


@pytest.fixture(scope="module")
def session():
    index = checked_index(ROOT)
    history, token = f.store()
    for event in transactions(ROOT):
        f.commit(history, token, event)
    return Session(history, index)


def test_additive_adapter_and_rules(session):
    decision = check_adapter(ROOT)
    assert decision.outcome == "VALIDATED" and not decision.diagnostics
    assert len(session.index.ancestors) == 36
    assert {rule.rule_id for rule in session.rules.resolve(session.pin).rules} >= {
        "R01",
        "V01-direct",
        "V01-transitive",
        "V02",
        "V03",
    }


def test_primary_event_keeps_inventory_and_independent_decision(session):
    old, new = session.frame(point(2)), session.frame(point(3))
    a, b = assess(old, CHECKOUT), assess(new, CHECKOUT)
    assert inventory_hash(old) == inventory_hash(new)
    assert a.status == "SUPPORTED_UNDER_POLICY"
    assert b.status == "REVIEW_REQUIRED" and b.exposure.status == "POTENTIAL_EXPOSURE"
    assert assess(old, PAYMENTS) == assess(new, PAYMENTS)
    assert {value.state for value in b.assumptions} == {"INEFFECTIVE", "SUPPORTED"}
    changes = change_report(session, point(2), point(3), {CHECKOUT: a}, {CHECKOUT: b})
    assert len(changes) == 1
    assert changes[0].invalidated_assumptions == (f.naming("assumption", "checkout-boundary"),)
    assert changes[0].event_ids and changes[0].changed_evidence
    assert changes[0].remaining_source_families == ("checkout-monitor",)


def test_binding_internal_service_to_critical_asset(session):
    early = assess(session.frame(point(3)), PROCESSOR)
    revised = assess(session.frame(point(4)), PROCESSOR)
    assert early.exposure.applicability_supported and not early.exposure.asset_relevance_supported
    assert early.status == "INSUFFICIENT_EVIDENCE"
    assert revised.exposure.asset_relevance_supported and revised.status == "REVIEW_REQUIRED"


def test_conflicts_are_exact_scope_and_unsupported_effectiveness_is_ignored(session):
    assert assess(session.frame(point(7)), CHECKOUT).status == "REVIEW_REQUIRED"
    assert assess(session.frame(point(8)), CHECKOUT).status == "REVIEW_REQUIRED"
    result = assess(session.frame(point(9)), CHECKOUT)
    assert result.status == "CONFLICTING_EVIDENCE"
    assert result.exposure.status == "CONFLICTING_EVIDENCE"


def test_missing_stale_expired_and_independent_evidence(session):
    retained = assess(session.frame(point(6)), PAYMENTS)
    assert retained.status == "SUPPORTED_UNDER_POLICY"
    assert retained.assumptions[0].independent_sources == ("payments-b",)
    absent = assess(session.frame(point(10)), PAYMENTS)
    assert absent.status == "INSUFFICIENT_EVIDENCE" and absent.assumptions[0].state == "MISSING"
    stale = assess(
        session.frame(point(2).model_copy(update={"valid_at": f.AT + timedelta(days=7)})), CHECKOUT
    )
    assert stale.status == "INSUFFICIENT_EVIDENCE"
    assert {row.state for row in stale.assumptions} == {"STALE"}
    assert (
        assess(session.frame(point(2).model_copy(update={"valid_at": f.REVIEW})), CHECKOUT).status
        == "EXPIRED"
    )


def test_incremental_matches_recomputation_with_targeted_reevaluation(session):
    ledger, token = f.store()
    current = Session(ledger, session.index)
    tracker = current.tracker(f.AT)
    events = transactions(ROOT)
    for event in events[:2]:
        f.commit(ledger, token, event)
    tracker.refresh()
    for event, selected in zip(
        events[2:6], ((CHECKOUT,), (PROCESSOR,), (), (PAYMENTS,)), strict=True
    ):
        receipt = f.commit(ledger, token, event)
        snapshot, decisions = tracker.refresh()
        assert tracker.reassessed == selected
        fresh = current.frame(snapshot.context.scope)
        assert decisions == {key: assess(fresh, key) for key in decisions}
        assert f.commit(ledger, token, event) == receipt
        assert tracker.refresh()[1] == decisions and tracker.reassessed == ()


def test_optimizer_verifies_cost_downtime_compatibility_and_isolation(session):
    before = session.store.export_log()
    frame = session.frame(point(4))
    result = optimize(frame, options())
    assert result.recommended is not None and result.recommended.options == TEMPORARY
    assert (result.recommended.cost_units, result.recommended.downtime_minutes) == (250, 25)
    full = next(row for row in result.alternatives if row.options == (FULL,))
    assert not full.violations and (full.cost_units, full.downtime_minutes) == (900, 120)
    cheap = next(row for row in result.alternatives if row.options == (CHEAP,))
    assert cheap.violations and len(cheap.remaining_assessments) == 2
    denied = optimize(
        frame, options().model_copy(update={"compatible_pairs": (), "max_downtime_minutes": 90})
    )
    assert denied.status == "NO_FEASIBLE_OPTION"
    serial = optimize(frame, options().model_copy(update={"downtime_model": "serial"}))
    assert serial.recommended is not None and serial.recommended.downtime_minutes == 40
    assert session.store.export_log() == before


@pytest.mark.parametrize(
    "name",
    (
        "assess-exposure",
        "assess-risk-decision",
        "list-affected-decisions",
        "explain-decision-change",
        "reconstruct-historical-assessment",
        "evaluate-defensive-options",
    ),
)
def test_frozen_integration_examples_match_real_outputs(session, name):
    base = ROOT / "integration"
    request = Request.from_json((base / f"{name}.request.json").read_bytes())
    response = Response.from_json(handle(session, canonical_json(request)))
    assert response.error is None
    assert response.model_dump(mode="json") == json.loads(
        (base / f"{name}.response.json").read_bytes()
    )


def test_api_errors_distinguish_input_id_and_unavailable_cutoff(session):
    sample = json.loads((ROOT / "integration" / "assess-exposure.request.json").read_bytes())
    assert (
        Response.from_json(handle(session, '{"schema_version":"veritas.1"}')).error
        == "INVALID_REQUEST"
    )
    sample["query"]["assessment_id"] = "missing:id"
    assert Response.from_json(handle(session, json.dumps(sample))).error == "UNKNOWN_ID"
    sample["query"]["scope"]["through_sequence"] = 100
    assert Response.from_json(handle(session, json.dumps(sample))).error == "UNAVAILABLE_SCOPE"

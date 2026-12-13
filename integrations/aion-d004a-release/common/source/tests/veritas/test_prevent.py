"""Guardrail derivation, review lifecycle and read-only approval regressions."""

import json
from pathlib import Path

import pytest

from aion.domains.veritas import fixture as f
from aion.domains.veritas.contracts import Scope
from aion.domains.veritas.demo import CHECKOUT, point
from aion.domains.veritas.engine import Session, assess
from aion.domains.veritas.prevent import GateRequest, GuardrailTracker, gate
from aion.domains.veritas.prevent_demo import CHECKOUT_CHANGE, lifecycle_events, load_catalog
from aion.domains.veritas.vocabulary import checked_index

ROOT = Path(__file__).resolve().parents[2] / "domains/cybersecurity/veritas"


@pytest.fixture(scope="module")
def suite():
    index = checked_index(ROOT)
    ledger, token = f.store()
    for event in lifecycle_events(ROOT):
        f.commit(ledger, token, event)
    return Session(ledger, index), load_catalog(ROOT)


def test_approved_change_fails_when_it_removes_the_only_sufficient_protection(suite):
    session, catalog = suite
    before = session.store.export_log()
    assert assess(session.frame(point(2)), CHECKOUT).status == "SUPPORTED_UNDER_POLICY"
    request = GateRequest(schema_version="prevent.1", change_id=CHECKOUT_CHANGE, scope=point(2))
    result = gate(session, catalog, request)
    assert result.status == "BLOCK_UNDER_MODELED_POLICY"
    (invariant,) = result.invariants
    assert invariant.status == "VIOLATED"
    assert invariant.evidence_fresh_until is not None
    assert any("checkout-pass" in row.evidence_id for row in invariant.evidence)
    assert result.context.scope == request.scope
    assert session.store.export_log() == before


def test_unverified_protection_cannot_retire_an_active_guardrail(suite):
    session, catalog = suite
    states = GuardrailTracker(catalog)
    for n in (2, 4, 5, 6):
        frame = session.frame(point(n))
        states.refresh(
            frame, {k: assess(frame, k) for k in frame.identifiers("RiskAcceptanceDecision")}
        )
    versions = [item for item in states.lifecycle.history if item.change_id == CHECKOUT_CHANGE]
    assert versions[0].status == "ACTIVE"
    assert versions[1].status == "RETIRED" and versions[1].context.scope.through_sequence == 5
    assert versions[1].simulated_supporting_controls == (f.naming("control", "checkout-standby"),)
    assert versions[2].status == "ACTIVE"
    assert len({item.guardrail_id for item in versions}) == 1
    assert len({item.revision_fingerprint for item in versions}) == 3
    frame = session.frame(Scope(valid_at=f.REVIEW, through_sequence=6))
    result = states.refresh(
        frame, {k: assess(frame, k) for k in frame.identifiers("RiskAcceptanceDecision")}
    )
    assert result[CHECKOUT_CHANGE].status == "REVIEW_REQUIRED"
    assert states.lifecycle.latest[versions[-1].guardrail_id].status == "HELD_FOR_REVIEW"
    assert (
        gate(
            session,
            catalog,
            GateRequest(schema_version="prevent.1", change_id=CHECKOUT_CHANGE, scope=point(2)),
        ).status
        == "BLOCK_UNDER_MODELED_POLICY"
    )


def test_catalog_scope_and_read_only_ci_contract_examples(suite):
    session, catalog = suite
    for name, want in (
        ("before", "BLOCK_UNDER_MODELED_POLICY"),
        ("after", "PASS_UNDER_MODELED_POLICY"),
    ):
        directory = ROOT / "prevent"
        request = GateRequest.from_json((directory / f"gate-{name}.request.json").read_bytes())
        result = gate(session, catalog, request)
        assert result.status == want
        assert result.model_dump(mode="json") == json.loads(
            (directory / f"gate-{name}.response.json").read_bytes()
        )
    for key, expected in (
        ("outside-catalog", "INSUFFICIENT_EVIDENCE"),
        ("new-checkout-profile", "INSUFFICIENT_EVIDENCE"),
        ("report-label", "PASS_UNDER_MODELED_POLICY"),
    ):
        record = GateRequest(
            schema_version="prevent.1", change_id=f"synthetic:prevent:{key}", scope=point(2)
        )
        result = gate(session, catalog, record)
        assert result.status == expected
        assert result.context is not None and result.context.scope == record.scope


def test_a_decision_policy_change_holds_existing_restrictions(suite):
    from aion.domains.cybersecurity.sample import lit
    from aion.domains.veritas.vocabulary import VERSION
    from aion.mnemosyne.contracts import RetractClaim

    original, catalog = suite
    history, token = f.store()
    for event in lifecycle_events(ROOT)[:2]:
        f.commit(history, token, event)
    session = Session(history, original.index)
    tracker = session.tracker(f.AT)
    gates = GuardrailTracker(catalog)
    frame, decisions = tracker.refresh()
    gates.refresh(frame, decisions, tracker.reassessed)
    (policy_claim,) = frame.facts.claims(CHECKOUT, "decisionPolicy")
    revised = f.Records.attributed(
        "policy-change", "Synthetic review records a new pending policy scope."
    )
    revised.claim(CHECKOUT, "decisionPolicy", lit("veritas:scoped-decision:2"))
    f.commit(
        history,
        token,
        f.tx(
            "review-policy",
            RetractClaim(
                type="claim_retracted",
                ontology_version=VERSION,
                claim_id=policy_claim.record.claim_id,
                reason="New policy enters owner review",
            ),
            *revised.operations(),
        ),
    )
    frame, decisions = tracker.refresh()
    results = gates.refresh(frame, decisions, tracker.reassessed)
    assert tracker.reassessed == (CHECKOUT,)
    assert results[CHECKOUT_CHANGE].status == "REVIEW_REQUIRED"
    assert [row.status for row in gates.lifecycle.history if row.change_id == CHECKOUT_CHANGE] == [
        "ACTIVE",
        "HELD_FOR_REVIEW",
    ]

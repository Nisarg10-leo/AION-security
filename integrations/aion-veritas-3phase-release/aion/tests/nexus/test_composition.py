"""NEXUS tests exercise the released rule registry, real ledger and scoped projections."""

import json
from datetime import timedelta
from pathlib import Path

import pytest

from aion.contracts import canonical_json
from aion.cortex.adapter import check_adapter
from aion.domains.cybersecurity import sample as d
from aion.domains.cybersecurity.domain import term
from aion.domains.nexus import fixture as f
from aion.domains.nexus.contracts import Response
from aion.domains.nexus.demo import point, read_inputs, run_request
from aion.domains.nexus.engine import CompositionError, NexusSession, NexusTracker, combined
from aion.domains.nexus.simulation import Lifecycle, gate
from aion.domains.nexus.vocabulary import checked_index
from aion.domains.veritas import fixture as v
from aion.domains.veritas.demo import PAYMENTS

ROOT = Path(__file__).resolve().parents[2] / "domains/cybersecurity/nexus"


@pytest.fixture(scope="module")
def dataset():
    index = checked_index(ROOT)
    scenario = read_inputs(ROOT, index)
    store, token = f.fresh(index)
    for transaction in scenario.steps.values():
        f.commit(store, token, transaction)
    return NexusSession(store, index), scenario


def test_additive_ontology_keeps_veritas_single_finding_cardinality(dataset):
    session, _ = dataset
    decision = check_adapter(ROOT)
    assert decision.outcome == "VALIDATED" and not decision.diagnostics
    assert {row.rule_id for row in session.rules.resolve(session.pin).rules} >= {
        "R01",
        "V02",
        "V03",
        "NX01-member",
        "NX02-witness",
        "NX03-conjunction",
        "NX04-support",
    }
    shape = next(
        row
        for row in session.index.ontology.cardinalities
        if row.predicate_id == term("assessmentVulnerability")
    )
    assert (shape.minimum, shape.maximum) == (1, 1)


def test_common_asset_is_insufficient_and_incompatible_world_time_abstains(dataset):
    session, _ = dataset
    ordinary = combined(session, session.frame(point(3)), f.MAIN)
    assert {item.vulnerability_id for item in ordinary.findings} == {d.VULN, f.VULN_B}
    assert all(row.applicability_proof_ids for row in ordinary.applicability_proofs)
    assert ordinary.status == "NOT_ESTABLISHED" and not ordinary.proof_ids
    time = point(4).model_copy(update={"valid_at": v.START + timedelta(hours=1)})
    early = combined(session, session.frame(time), f.MAIN)
    assert early.status == "INSUFFICIENT_EVIDENCE" and not early.proof_ids


def test_alternative_witness_withdrawal_restoration_and_conflict(dataset):
    session, _ = dataset
    received = [combined(session, session.frame(point(num)), f.MAIN) for num in range(4, 10)]
    assert len(received[1].joint_proofs[0].source_families) == 2
    assert len(received[2].joint_proofs[0].source_families) == 1
    assert received[2].proof_ids and not received[3].proof_ids
    assert received[4].proof_ids and received[4].status == "MITIGATED_UNDER_POLICY"
    conflict = received[5]
    assert conflict.status == "CONFLICTING_EVIDENCE" and not conflict.proof_ids
    assert conflict.condition_reviews[0].status == "CONFLICT"
    assert len({row.source_id for row in conflict.condition_reviews[0].citations}) >= 2
    assert combined(session, session.frame(point(4)), f.MAIN) == received[0]


def test_individual_finding_withdrawal_removes_only_dependent_composition(dataset):
    established, scenario = dataset
    store, token = f.fresh(established.index)
    session = NexusSession(store, established.index)
    for tx in tuple(scenario.steps.values())[:4]:
        f.commit(store, token, tx)
    tracking = NexusTracker(session, v.AT)
    frame, before, supports = tracking.refresh()
    assert supports[f.MAIN].proof_ids
    range_claim = frame.facts.claims(
        d.synthetic("revision-nexus-b"), "advisoryDefinesAffectedRange"
    )[0]
    f.commit(
        store, token, v.tx("nexus-test-finding-withdrawal", f.withdraw(range_claim.record.claim_id))
    )
    frame, after, revised = tracking.refresh()
    assert tracking.underlying.reassessed == (f.DECISION_B,)
    assert after[PAYMENTS] == before[PAYMENTS]
    assert not revised[f.MAIN].proof_ids
    assert revised[f.MAIN].status == "INSUFFICIENT_EVIDENCE"
    assert revised[f.MAIN] == combined(session, session.frame(frame.context.scope), f.MAIN)


def test_same_vulnerability_under_two_assessment_ids_is_invalid(dataset):
    established, scenario = dataset
    store, token = f.fresh(established.index)
    session = NexusSession(store, established.index)
    for tx in tuple(scenario.steps.values())[:3]:
        f.commit(store, token, tx)
    record = v.Records.attributed(
        "nexus-test-repeated-vulnerability", "Synthetic duplicate-vulnerability control."
    )
    record.add(
        "CombinedExposureAssessment",
        v.key("nexus-test-repeated-vuln"),
        combinedFirst=d.ref(f.UNAPPROVED_A),
        combinedSecond=d.ref(v.naming("assessment", "checkout")),
        combinedDeployment=d.ref(f.DEPLOYMENT),
        combinedAsset=d.ref(f.ASSET),
        combinedConfiguration=d.lit(f.CONFIG),
    )
    f.commit(
        store,
        token,
        v.tx(
            "nexus-test-duplicate",
            *(f.rewrite(op, session.index, session.pin.fingerprint) for op in record.operations()),
        ),
    )
    with pytest.raises(CompositionError, match="two distinct"):
        session.frame(point(4))


def test_supplier_conflict_cannot_support_a_composition(dataset):
    established, scenario = dataset
    store, token = f.fresh(established.index)
    session = NexusSession(store, established.index)
    for tx in tuple(scenario.steps.values())[:4]:
        f.commit(store, token, tx)
    for report in (
        v.opinion("nexus-supplier-a", "affected", f.CONFIG, "source-a"),
        v.opinion("nexus-supplier-b", "not-affected", f.CONFIG, "source-b"),
    ):
        operations = tuple(
            f.rewrite(op, session.index, session.pin.fingerprint) for op in report.operations()
        )
        f.commit(
            store,
            token,
            v.tx("nexus-" + report.source.record.evidence_id.split("-")[-1], *operations),
        )
    frame = session.frame(point(6))
    outcome = combined(session, frame, f.MAIN)
    assert outcome.status == "CONFLICTING_EVIDENCE"
    assert not outcome.proof_ids
    assert not any(
        row.status == "SUPPORTED"
        and row.fact.subject_id == f.MAIN
        and row.fact.predicate_id == term("combinedSupportedBy")
        for row in frame.view.conclusions
    )


def test_guardrail_created_before_any_decision_and_trusted_state_preserved(dataset):
    session, scenario = dataset
    original = session.store.export_log()
    result = gate(session, point(4), f.INTRODUCE, scenario.changes[f.INTRODUCE])
    assert not result.before.proof_ids and not result.hypothetical.dependent_decisions
    assert result.guardrail and result.guardrail.supporting_proof_ids
    assert result.status == "BLOCK_UNDER_MODELED_POLICY"
    assert (
        result.before.ledger_snapshot_fingerprint != result.hypothetical.ledger_snapshot_fingerprint
    )
    assert session.store.export_log() == original


def test_guardrail_retirement_requires_verified_recheck(dataset):
    session, scenario = dataset
    tracker = Lifecycle()
    statuses = {}
    for cutoff in (4, 7, 11, 12):
        outcome = gate(session, point(cutoff), f.OMIT, scenario.changes[f.OMIT])
        statuses[cutoff] = tracker.observe(outcome).status
    assert statuses == {4: "ACTIVE", 7: "HELD_FOR_REVIEW", 11: "RETIRED", 12: "ACTIVE"}
    assert len({item.guardrail_id for item in tracker.history}) == 1


@pytest.mark.parametrize(
    "name", ("combined-assessment", "prevent-new", "prevent-retirement", "counterfactual")
)
def test_integration_examples_match_live_release_outputs(dataset, name):
    session, scenario = dataset
    directory = ROOT / "integration"
    wire = (directory / f"{name}.request.json").read_bytes()
    response = run_request(session, scenario, wire)
    assert response.error is None
    assert Response.from_json(canonical_json(response)).model_dump(mode="json") == json.loads(
        (directory / f"{name}.response.json").read_bytes()
    )

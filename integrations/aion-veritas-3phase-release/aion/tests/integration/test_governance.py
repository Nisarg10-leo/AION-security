import json

import pytest

from aion.contracts import OntologyMutation, canonical_json
from aion.governance import (
    CandidateValidator,
    MemoryMutationAudit,
    ProposalGrant,
    StaticMutationAuthorizer,
    proposal_digest,
)
from aion.validation.knowledge import SemanticValidator

REVIEWER = "synthetic:reviewer"


def governance(active, store, *proposals):
    audit = MemoryMutationAudit()
    authority = StaticMutationAuthorizer(
        frozenset(ProposalGrant(REVIEWER, proposal_digest(proposal)) for proposal in proposals)
    )
    return CandidateValidator(active, store, authority, audit), audit


def test_additive_candidate_checks_baseline_in_isolation(system):
    active, scenario, store, pipeline = system
    for claim in scenario.claims:
        assert pipeline.submit_claim(claim).outcome == "valid"
    before = canonical_json(active)
    known_claims = store.snapshot().list_claims()
    gap_before = pipeline.submit_claim(scenario.gap_claim)
    runner, audit = governance(active, store, scenario.proposal)
    decision = runner.validate(scenario.proposal, principal_id=REVIEWER)

    assert decision.validation.outcome == "valid"
    candidate = decision.candidate
    assert candidate is not None and candidate is not active
    assert candidate.version == scenario.proposal.proposed_version
    assert set(active.entity_types) < set(candidate.entity_types)
    assert set(active.predicates) < set(candidate.predicates)
    assert canonical_json(active) == before
    assert store.snapshot().list_claims() == known_claims
    assert pipeline.submit_claim(scenario.gap_claim) == gap_before
    trial = scenario.gap_claim.model_copy(update={"ontology_version": candidate.version})
    assert SemanticValidator(candidate).claim(trial, store.snapshot()).outcome == "valid"
    assert store.snapshot().get_claim(trial.claim_id) is None
    (entry,) = audit.entries()
    assert entry.decision == decision.validation
    assert entry.proposal_sha256 == proposal_digest(scenario.proposal)
    assert entry.active_version == active.version
    assert entry.reasons == (
        "Authorized additive declarations and stored-data regression checks passed.",
    )


def test_authority_is_bound_to_principal_and_exact_proposal_digest(system):
    active, scenario, store, _ = system
    proposal = scenario.proposal
    runner, audit = governance(active, store, proposal)
    changed = proposal.model_copy(
        update={"gap_explanation": "Different text under the same mutation ID"}
    )
    for payload, principal in ((proposal, "synthetic:unprivileged"), (changed, REVIEWER)):
        decision = runner.validate(payload, principal_id=principal)
        assert decision.candidate is None
        assert decision.validation.outcome == "invalid"
        assert decision.validation.diagnostics[0].code == "unauthorized_mutation"
    assert len(audit.entries()) == 2
    assert {entry.proposal_sha256 for entry in audit.entries()} == {
        proposal_digest(proposal),
        proposal_digest(changed),
    }


@pytest.mark.parametrize(
    ("change", "expected"),
    (
        ("self_approval", "untrusted_mutation_status"),
        ("wrong_base", "invalid_candidate_version"),
        ("same_version", "invalid_candidate_version"),
        ("unresolved_range", "invalid_candidate"),
        ("duplicate_operation", "invalid_candidate"),
        ("protected_predicate", "protected_invariant"),
        ("protected_version", "protected_invariant"),
        ("missing_evidence", "missing_evidence"),
        ("affected_mismatch", "affected_concepts_mismatch"),
    ),
)
def test_invalid_authorized_candidates_are_rejected_and_audited(system, change, expected):
    active, scenario, store, _ = system
    before = canonical_json(active)
    payload = scenario.proposal.model_dump(mode="json")
    if change == "self_approval":
        payload["approval_status"] = "approved"
    elif change == "wrong_base":
        payload["base_version"] = "urn:synthetic:stale"
    elif change == "same_version":
        payload["proposed_version"] = active.version
    elif change == "unresolved_range":
        payload["operations"][1]["predicate"]["range"] = "urn:synthetic:missing"
    elif change == "duplicate_operation":
        payload["operations"].append(payload["operations"][0])
    elif change == "protected_predicate":
        payload["operations"][1]["predicate"]["predicate_id"] = active.predicates[0].predicate_id
        payload["affected_concepts"][1] = active.predicates[0].predicate_id
    elif change == "protected_version":
        payload["operations"][1]["predicate"]["predicate_id"] = active.version
        payload["affected_concepts"][1] = active.version
    elif change == "missing_evidence":
        payload["supporting_evidence_ids"] = ["synthetic:evidence:missing"]
    elif change == "affected_mismatch":
        payload["affected_concepts"].pop()

    proposal = OntologyMutation.from_json(json.dumps(payload))
    runner, audit = governance(active, store, proposal)
    decision = runner.validate(proposal, principal_id=REVIEWER)
    assert decision.candidate is None
    assert decision.validation.outcome == "invalid"
    assert decision.validation.diagnostics[0].code == expected
    (entry,) = audit.entries()
    assert entry.decision == decision.validation
    assert entry.reasons == (decision.validation.diagnostics[0].message,)
    assert canonical_json(active) == before


def test_destructive_operation_is_invalid_even_with_authorized_principal(system):
    active, scenario, store, _ = system
    payload = scenario.proposal.model_dump(mode="json")
    payload["operations"] = [
        {"op": "remove_predicate", "predicate_id": active.predicates[0].predicate_id}
    ]
    runner, audit = governance(active, store, scenario.proposal)
    decision = runner.validate(json.dumps(payload), principal_id=REVIEWER)
    assert decision.candidate is None
    assert decision.validation.diagnostics[0].code == "invalid_payload"
    assert audit.entries()[0].decision == decision.validation
    assert audit.entries()[0].malformed_payload_sha256 is not None


def test_candidate_checks_stored_data_even_if_adapter_bypassed_ingest(system):
    active, scenario, store, _ = system
    store._writer().put_claim(
        scenario.invalid_claim
    )  # Inject a fault through trusted adapter wiring.
    runner, audit = governance(active, store, scenario.proposal)
    decision = runner.validate(scenario.proposal, principal_id=REVIEWER)
    assert decision.candidate is None
    assert audit.entries()[0].decision.diagnostics[0].code == "candidate_regression"
    assert store.snapshot().get_claim(scenario.invalid_claim.claim_id) == scenario.invalid_claim

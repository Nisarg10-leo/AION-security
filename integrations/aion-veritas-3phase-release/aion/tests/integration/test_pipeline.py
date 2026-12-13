import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from aion.contracts import ClaimRecord


def codes(check):
    return tuple(item.code for item in check.diagnostics)


def test_valid_source_claims_keep_order_attribution_and_conflicts(system):
    _, scenario, store, pipeline = system
    assert all(pipeline.submit_claim(claim).outcome == "valid" for claim in scenario.claims)
    first, second, literal = scenario.claims
    view = store.snapshot()
    assert view.list_claims(subject_id=first.subject_id) == (first, second, literal)
    assert view.get_claim(first.claim_id).evidence_ids == first.evidence_ids
    assert view.get_claim(second.claim_id).contradiction_ids == (first.claim_id,)
    assert (
        view.get_evidence(first.evidence_ids[0]).source_id
        != view.get_evidence(second.evidence_ids[0]).source_id
    )
    assert first.object != second.object


def test_semantically_identical_claims_can_have_separate_sources(system):
    _, scenario, store, pipeline = system
    first, second, _ = scenario.claims
    other = second.model_copy(update={"object": first.object, "contradiction_ids": ()})
    assert pipeline.submit_claim(first).outcome == pipeline.submit_claim(other).outcome == "valid"
    assert store.snapshot().list_claims() == (first, other)
    assert first.source_id != other.source_id and first.evidence_ids != other.evidence_ids


def test_idempotent_replay_and_reused_ids_do_not_overwrite(system):
    _, scenario, store, pipeline = system
    claim = scenario.claims[0]
    entity, evidence = scenario.entities[0], scenario.evidence[0]
    assert pipeline.submit_claim(claim).outcome == "valid"
    assert pipeline.submit_claim(claim.model_dump_json()).outcome == "valid"
    changes = (
        (pipeline.submit_claim, claim.model_copy(update={"extraction_method": "changed"})),
        (pipeline.submit_entity, entity.model_copy(update={"label": "changed"})),
        (pipeline.submit_evidence, evidence.model_copy(update={"locator": "changed"})),
    )
    for submit, changed in changes:
        assert codes(submit(changed)) == ("identity_conflict",)
    view = store.snapshot()
    assert view.get_claim(claim.claim_id) == claim
    assert view.get_entity(entity.entity_id) == entity
    assert view.get_evidence(evidence.evidence_id) == evidence


def test_concurrent_claims_with_same_id_have_one_winner(system):
    _, scenario, store, pipeline = system
    claim = scenario.claims[0]
    other = claim.model_copy(update={"extraction_method": "other"})
    before = store.snapshot()
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(pipeline.submit_claim, (claim, other)))
    assert sorted(result.outcome for result in outcomes) == ["invalid", "valid"]
    assert ("identity_conflict",) in map(codes, outcomes)
    assert (
        store.snapshot().get_claim(claim.claim_id) == (claim, other)[outcomes[0].outcome != "valid"]
    )
    assert before.get_claim(claim.claim_id) is None


def test_unknown_concept_distinguished_from_wrong_kind_and_wrong_range(system):
    _, scenario, store, pipeline = system
    known = scenario.entities[0]
    unknown = known.model_copy(update={"type_id": "urn:synthetic:undeclared-class"})
    check = pipeline.submit_entity(unknown)
    assert check.outcome == "representation_gap"
    assert codes(check) == ("unknown_entity_type",)
    assert check.diagnostics[0].concept_id == unknown.type_id
    wrong_kind = known.model_copy(update={"type_id": scenario.claims[0].predicate_id})
    assert codes(pipeline.submit_entity(wrong_kind)) == ("wrong_concept_kind",)
    invalid = pipeline.submit_claim(scenario.invalid_claim)
    assert invalid.outcome == "invalid"
    assert codes(invalid) == ("wrong_object_type",)
    predicate_role = scenario.claims[0].model_copy(update={"predicate_id": known.type_id})
    assert codes(pipeline.submit_claim(predicate_role)) == ("wrong_concept_kind",)
    gap = pipeline.submit_claim(scenario.gap_claim)
    assert gap.outcome == "representation_gap"
    assert codes(gap) == ("unknown_predicate",)
    assert gap.diagnostics[0].concept_id == scenario.gap_claim.predicate_id
    assert not store.snapshot().list_claims()


def test_missing_references_take_precedence_over_unknown_predicate(system):
    _, scenario, _, pipeline = system
    gap = scenario.gap_claim.model_copy(
        update={"evidence_ids": ("missing:evidence",), "subject_id": "missing:subject"}
    )
    check = pipeline.submit_claim(gap)
    assert check.outcome == "invalid"
    assert codes(check) == ("missing_entity", "missing_evidence", "unknown_predicate")


def test_empty_or_unresolved_evidence_and_dangling_claim_refs(system):
    _, scenario, store, pipeline = system
    first, second, _ = scenario.claims
    empty = first.model_copy(update={"evidence_ids": ()})
    unresolved = first.model_copy(update={"evidence_ids": ("missing:evidence",)})
    assert codes(pipeline.submit_claim(empty)) == ("invalid_payload",)
    assert codes(pipeline.submit_claim(unresolved)) == ("missing_evidence",)
    assert codes(pipeline.submit_claim(second)) == ("missing_claim",)
    assert not store.snapshot().list_claims()


@pytest.mark.parametrize("trusted_status", ("accepted", "disputed", "derived", "retracted"))
def test_ingest_cannot_self_assign_trusted_status(system, trusted_status):
    _, scenario, store, pipeline = system
    body = scenario.claims[0].model_dump(mode="json")
    body["epistemic_status"] = trusted_status
    if trusted_status == "derived":
        body["derivation_ids"] = ["synthetic:premise"]
    claim = ClaimRecord.from_json(json.dumps(body))
    assert codes(pipeline.submit_claim(claim)) == ("disallowed_claim_status",)
    assert not store.snapshot().list_claims()


def test_hypothetical_status_is_preserved(system):
    _, scenario, store, pipeline = system
    claim = scenario.claims[0].model_copy(update={"epistemic_status": "hypothetical"})
    assert pipeline.submit_claim(claim).outcome == "valid"
    assert store.snapshot().get_claim(claim.claim_id).epistemic_status == "hypothetical"


def test_wrong_domain_range_datatype_and_version_are_invalid(system):
    _, scenario, _, pipeline = system
    entity_claim = scenario.claims[0].model_dump(mode="json")
    literal_claim = scenario.claims[2].model_dump(mode="json")
    other = scenario.entities[1].entity_id
    assert codes(pipeline.submit_claim(json.dumps(dict(entity_claim, subject_id=other)))) == (
        "wrong_subject_type",
    )
    assert codes(
        pipeline.submit_claim(json.dumps(dict(entity_claim, object=literal_claim["object"])))
    ) == ("wrong_object_kind",)
    assert codes(
        pipeline.submit_claim(json.dumps(dict(literal_claim, object=entity_claim["object"])))
    ) == ("wrong_object_kind",)
    string_literal = {
        "kind": "literal",
        "datatype": "http://www.w3.org/2001/XMLSchema#string",
        "value": "fixture",
    }
    assert codes(pipeline.submit_claim(json.dumps(dict(literal_claim, object=string_literal)))) == (
        "wrong_datatype",
    )
    assert codes(
        pipeline.submit_claim(json.dumps(dict(entity_claim, ontology_version="urn:wrong")))
    ) == ("ontology_version_mismatch",)


def test_closed_transaction_interval_requires_privileged_history_import(system):
    _, scenario, _, pipeline = system
    body = scenario.claims[0].model_dump(mode="json")
    body["transaction_time"]["superseded_at"] = "2026-01-06T13:00:00Z"
    assert codes(pipeline.submit_claim(json.dumps(body))) == ("closed_transaction_time",)
    body["transaction_time"]["superseded_at"] = "2026-01-06T11:00:00Z"
    assert codes(pipeline.submit_claim(json.dumps(body))) == ("invalid_payload",)

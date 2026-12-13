from pathlib import Path

import pytest

from aion.contracts import canonical_json
from aion.cortex.registry import index_ontology
from aion.plasticity.contracts import (
    AddClass,
    AddConstraint,
    CandidateSet,
    PredicateMapping,
    Proposal,
    SemanticMapping,
)
from aion.plasticity.evaluation import evaluate
from aion.plasticity.experiments import SuppliedProvider, winner
from aion.plasticity.fixtures import load
from aion.plasticity.gaps import assess, review_key
from aion.plasticity.sandbox import admit, apply, reinterpret
from aion.synapse.evaluator import Limits

ROOT = Path(__file__).resolve().parents[2]


def run(fixture, request, **options):
    return evaluate(
        fixture.store,
        fixture.query,
        fixture.rules,
        fixture.pin,
        canonical_json(request),
        **({"policy": fixture.policy} | options),
    )


def supplied(*proposals):
    return SuppliedProvider(canonical_json(CandidateSet(schema_version="5.0", proposals=proposals)))


def test_mapping_gap_false_growth_and_ambiguous_options(adaptation):
    fixture = adaptation
    parent = fixture.store.reasoning_snapshot(fixture.query)
    index = index_ontology(parent.ontology)
    observations = fixture.subset(
        "relation", "alias", "typo", "label", "invalid", "missing", "inferred", "participant"
    ).observations
    assert [assess(item, parent, index, fixture.policy).state for item in observations] == [
        "SUPPORTED_SCHEMA_GAP",
        "NO_GAP",
        "MAPPING_ERROR",
        "SUSPECTED_SCHEMA_GAP",
        "MAPPING_ERROR",
        "MISSING_INFORMATION",
        "UNSUPPORTED_ASSERTION",
        "MISSING_INFORMATION",
    ]
    rep = fixture.policy.mappings[0].representation
    other = PredicateMapping(
        kind="binary", predicate_id=index.ontology.namespace + "alternateLocation"
    )
    from dataclasses import replace

    alternate = replace(
        fixture.policy,
        mappings=(
            SemanticMapping(semantic_key="relation", representation=rep),
            SemanticMapping(semantic_key="relation", representation=other),
        ),
    )
    result = run(fixture, fixture.subset("relation"), policy=alternate)
    assert result.assessments[0].state == "AMBIGUOUS"
    assert len(result.assessments[0].mappings) == 2
    assert result.recommendation == "NO_CHANGE"
    no_growth = run(
        fixture,
        fixture.subset("alias", "typo", "label", "invalid", "missing", "inferred", "participant"),
    )
    assert no_growth.recommendation == "NO_CHANGE" and len(no_growth.ranked) == 1


def test_compositional_generation_evaluates_unseen_development_questions(adaptation):
    fixture = adaptation
    request = fixture.subset("category", "relation", "qualified")
    original = fixture.store.export_log()
    captured = fixture.store.reasoning_snapshot(fixture.query)
    result = run(fixture, request)
    selected = winner(result)
    assert len(selected.proposal.operations) == 6
    assert set(selected.observation_ids) == {o.observation_id for o in request.observations}
    assert selected.competency_ids == ("dev-other-participant", "dev-other-qualified")
    assert all(
        row.observation.observation_id
        not in {q.observation.observation_id for q in request.questions}
        for row in selected.reinterpretations
    )
    assert selected.preserved_negative_assertions == selected.preserved_unsupported_conclusions == 1
    assert selected.proof_graph_preserved and selected.preserved_conclusions == 5
    assert selected.preserved_assertions == len(captured.all_claims)
    assert result.isolated and not result.incomplete
    assert fixture.store.export_log() == original
    assert fixture.store.reasoning_snapshot(fixture.query) == captured
    assert result == run(
        fixture, request.model_copy(update={"observations": tuple(reversed(request.observations))})
    ).model_copy(update={"assessments": result.assessments})


def test_qualified_role_witness_and_provenance_preserved(adaptation):
    result = run(adaptation, adaptation.subset("qualified"))
    picked = winner(result)
    (row,) = picked.reinterpretations
    assert row.scope == "experimental_only"
    assert len(row.claims) == 3 and len(row.entities) == 1
    mapping = row.representation
    assert mapping.kind == "qualified"
    req = row.observation.requirement
    assert req.kind == "qualified"
    expected = {
        mapping.subject_role: req.subject_id,
        mapping.object_role: req.object,
        mapping.qualifier_role: req.qualifier,
    }
    for item in row.claims:
        record = item.observation.record
        assert record.subject_id == row.entity_ids[0]
        actual = (
            record.object.entity_id
            if record.predicate_id == mapping.subject_role
            else record.object
        )
        assert actual == expected[record.predicate_id]
        assert record.evidence_ids == row.observation.evidence_ids
        assert record.source_fingerprint == row.observation.source_fingerprint
        assert record.valid_time == row.observation.valid_time
        assert record.transaction_time.recorded_at == row.observation.recorded_at
    assert picked.provenance_preserved == 1
    assert sorted(len(item.proposal.operations) for item in result.ranked) == [0, 4, 7]


def test_existing_composite_uses_explicit_mapping_and_typed_roles(adaptation):
    from dataclasses import replace

    request = adaptation.subset("qualified")
    proposal = winner(run(adaptation, request)).proposal
    baseline = adaptation.store.reasoning_snapshot(adaptation.query)
    base = index_ontology(baseline.ontology)
    generated = apply(base, proposal, "candidate:" + "a" * 64)
    required = request.observations[0]
    capture = admit(baseline, generated, ())
    mapped = proposal.mappings[0]
    reused = assess(required, capture, generated, replace(adaptation.policy, mappings=(mapped,)))
    assert reused.state == "NO_GAP"
    dry_run = reinterpret(required, mapped.representation, generated, capture)
    assert len(dry_run.claims) == 3
    invalid = mapped.model_copy(
        update={
            "representation": mapped.representation.model_copy(
                update={"qualifier_role": mapped.representation.subject_role},
            )
        }
    )
    suspect = assess(required, capture, generated, replace(adaptation.policy, mappings=(invalid,)))
    assert suspect.state == "MAPPING_ERROR"


def test_deduplication_and_redundant_extension_do_not_inflate_recommendations(adaptation):
    request = adaptation.subset("qualified")
    candidate = winner(run(adaptation, request)).proposal
    reversed_proposal = candidate.model_copy(
        update={"operations": tuple(reversed(candidate.operations))}
    )
    result = run(adaptation, request, provider=supplied(candidate, reversed_proposal))
    assert result.redundant_candidates == 1
    assert len(result.ranked) == 2
    neutral = (
        adaptation.store.reasoning_snapshot(adaptation.query).ontology.namespace
        + "independentUnusedClass"
    )
    nothing = run(
        adaptation,
        request,
        provider=supplied(Proposal(operations=(AddClass(op="add_class", type_id=neutral),))),
    )
    assert nothing.recommendation == "NO_CHANGE"
    assert not next(row for row in nothing.ranked if row.proposal.operations).gates_failed


def test_protected_operations_fail_and_malformed_provider_output_is_explicit(adaptation):
    fixture = adaptation
    captured = fixture.store.reasoning_snapshot(fixture.query)
    shape = next(
        item
        for item in captured.ontology.cardinalities
        if item.predicate_id in captured.ontology.protected_ids
    )
    operations = (
        AddConstraint(
            op="add_constraint",
            class_id=shape.class_id,
            predicate_id=shape.predicate_id,
            minimum=0,
            maximum=256,
        ),
    )
    blocked = run(
        fixture, fixture.subset("relation"), provider=supplied(Proposal(operations=operations))
    )
    assert blocked.recommendation == "NO_CHANGE"
    assert any("protected" in text for row in blocked.ranked for text in row.gates_failed)
    malformed = run(
        fixture,
        fixture.subset("relation"),
        provider=SuppliedProvider(
            b'{"schema_version":"5.0","proposals":[{"operations":[{"op":"remove_class","type_id":"urn:x"}]}]}',
        ),
    )
    assert malformed.incomplete and malformed.recommendation == "NO_CHANGE"
    assert any(row.candidate_id == "PROVIDER_REJECTED" for row in malformed.ranked)
    assert fixture.store.reasoning_snapshot(fixture.query) == captured


def test_malformed_mapped_observation_stops_before_provider(adaptation):
    class Sentinel:
        def propose(self, context):
            raise AssertionError("provider was called with malformed input")

    with pytest.raises(ValueError):
        evaluate(
            adaptation.store,
            adaptation.query,
            adaptation.rules,
            adaptation.pin,
            b'{"schema_version":"5.0","observations":[{}]}',
            provider=Sentinel(),
        )


def test_review_binds_typed_intent_and_duplicate_observations_dedup_definitions(adaptation):
    from dataclasses import replace

    req = adaptation.subset("category")
    original = req.observations[0]
    duplicate = original.model_copy(update={"observation_id": "obs-second-source"})
    # Separate observations with the same semantic profile can share one resulting type.
    result = run(adaptation, req.model_copy(update={"observations": (original, duplicate)}))
    assert len(winner(result).observation_ids) == 2
    assert winner(result).added_classes == 1
    changed = original.model_copy(
        update={
            "requirement": original.requirement.model_copy(update={"entity_id": "other:new-entity"})
        }
    )
    assert review_key(changed) != review_key(original)
    result = run(
        adaptation,
        req.model_copy(update={"observations": (changed,)}),
        policy=replace(adaptation.policy),
    )
    assert (
        result.assessments[0].state == "SUSPECTED_SCHEMA_GAP"
        and result.recommendation == "NO_CHANGE"
    )


def test_renamed_structures_and_unseen_qualifier_type():
    fixture = load(ROOT / "domains" / "fixtures" / "library" / "cortex", rename=True)
    picked = winner(run(fixture, fixture.subset("category", "relation", "qualified")))
    assert picked.candidate_version.startswith("https://synthetic.example/translated/")
    assert picked.added_classes == 2 and picked.added_properties == 4
    assert any(
        c.observation.record.object.kind == "entity"
        for row in picked.reinterpretations
        for c in row.claims
    )
    assert all("/library/" not in path for path in picked.added_definitions)
    assert len(picked.competency_ids) == 2


def test_no_complete_mandatory_reasoning_means_no_recommendation(adaptation):
    report = run(adaptation, adaptation.subset("relation"), reasoning=Limits(max_steps=1))
    assert report.incomplete and report.recommendation == "NO_CHANGE"
    assert not winner(report).proof_graph_preserved
    assert winner(report).gates_failed == ("mandatory baseline reasoning incomplete",)
    assert report.isolated

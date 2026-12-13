from dataclasses import replace
from hashlib import sha256

import pytest
from test_adaptation import run, supplied

from aion.contracts import canonical_json
from aion.contracts.knowledge import EntityReference, SourceFingerprint
from aion.cortex.registry import index_ontology
from aion.mnemosyne.contracts import RecordEvidence, TemporalTransaction
from aion.mnemosyne.fixtures import record
from aion.plasticity.evaluation import evaluate
from aion.plasticity.experiments import winner
from aion.plasticity.gaps import review_key
from aion.plasticity.sandbox import apply
from aion.synapse.contracts import Atom, Rule, Variable, VariableType
from aion.synapse.evaluator import prepare, reference


def test_future_source_evidence_cannot_influence_historical_candidate(adaptation):
    fixture = adaptation
    baseline = fixture.store.reasoning_snapshot(fixture.query)
    stored = baseline.knowledge.evidence[0].evidence
    data = "synthetic later observation with a different snapshot"
    fingerprint = SourceFingerprint(
        snapshot_id="fixture:later", content_sha256=sha256(data.encode()).hexdigest()
    )
    later = stored.model_copy(
        update={
            "record": stored.record.model_copy(
                update={"evidence_id": "fixture:later-evidence", "source_fingerprint": fingerprint}
            ),
            "content": data,
        }
    )
    fixture.clock.select(1)
    record(
        fixture.store,
        fixture.token,
        TemporalTransaction(
            schema_version="3.0",
            request_id="fixture:later-evidence-operation",
            operations=(
                RecordEvidence(
                    type="evidence_recorded",
                    ontology_version=baseline.ontology.definition.version,
                    reason="future evidence test",
                    evidence=later,
                ),
            ),
        ),
    )
    assert fixture.store.reasoning_snapshot(fixture.query) == baseline
    observation = (
        fixture.subset("relation")
        .observations[0]
        .model_copy(
            update={
                "source_id": later.record.source_id,
                "source_record_id": later.record.source_record_id,
                "source_fingerprint": fingerprint,
                "evidence_ids": (later.record.evidence_id,),
            }
        )
    )
    batch = fixture.subset("relation").model_copy(
        update={"observations": (observation,), "questions": ()}
    )
    policy = replace(fixture.policy, reviewed=frozenset({review_key(observation)}))
    early = run(fixture, batch, policy=policy)
    assert early.assessments[0].state == "MISSING_INFORMATION"
    assert early.recommendation == "NO_CHANGE"
    future = evaluate(
        fixture.store,
        fixture.query.model_copy(update={"through_sequence": None}),
        fixture.rules,
        fixture.pin,
        canonical_json(batch),
        policy=policy,
    )
    assert future.assessments[0].state == "SUPPORTED_SCHEMA_GAP"
    assert future.through_sequence == 2 and future.recommendation != "NO_CHANGE"


def test_supplemental_candidate_program_is_separate_and_gains_no_ranking_credit(adaptation):
    fixture = adaptation
    req = fixture.subset("qualified")
    first = run(fixture, req)
    candidate = winner(first)
    mapped = candidate.reinterpretations[0].representation
    assert mapped.kind == "qualified"
    index = index_ontology(fixture.store.reasoning_snapshot(fixture.query).ontology)
    binary = fixture.subset("alias").observations[0]
    predicate_id = fixture.policy.mappings[0].representation.predicate_id
    assert binary.requirement.kind == "binary" and isinstance(
        binary.requirement.object, EntityReference
    )
    generated = apply(index, candidate.proposal, candidate.candidate_id)
    subject_type = generated.predicates[mapped.subject_role].range
    object_type = generated.predicates[mapped.object_role].range
    node = Variable(kind="variable", name="node")
    subject = Variable(kind="variable", name="subject")
    obj = Variable(kind="variable", name="object")
    extra = Rule(
        rule_id="experimental-decoding",
        version="1",
        provenance="synthetic candidate-only illustration",
        variables=(
            VariableType(name=node.name, type_id=mapped.type_id),
            VariableType(name=subject.name, type_id=subject_type),
            VariableType(name=obj.name, type_id=object_type),
        ),
        body=(
            Atom(predicate_id=mapped.subject_role, subject=node, object=subject),
            Atom(predicate_id=mapped.object_role, subject=node, object=obj),
        ),
        head=Atom(predicate_id=predicate_id, subject=subject, object=obj),
    )
    prior = reference(prepare(fixture.store, fixture.query, fixture.rules, fixture.pin))
    next_run = run(fixture, req, supplemental_rules=((candidate.candidate_id, (extra,)),))
    picked = winner(next_run)
    assert picked.candidate_id == candidate.candidate_id
    assert picked.supplemental_status == "COMPLETE" and picked.supplemental_new_conclusions == 1
    assert picked.supplemental_pin != picked.candidate_rule_pin
    assert picked.candidate_rule_pin == candidate.candidate_rule_pin
    assert picked.unexpected_conclusions == 0 and picked.proof_graph_preserved
    assert reference(prepare(fixture.store, fixture.query, fixture.rules, fixture.pin)) == prior
    assert next_run.isolated
    declarations = fixture.rules.resolve(fixture.pin)
    collision = extra.model_copy(update={"rule_id": declarations.rules[0].rule_id})
    bad = run(fixture, req, supplemental_rules=((candidate.candidate_id, (collision,)),))
    assert winner(bad).supplemental_status == "INCOMPLETE"
    assert winner(bad).proof_graph_preserved and winner(bad).supplemental_pin is None


def test_unapproved_provider_mapping_cannot_promote_unsupported_claim(adaptation):
    first = run(adaptation, adaptation.subset("relation"))
    proposal = winner(first).proposal
    blocked = run(
        adaptation,
        adaptation.subset("inferred"),
        provider=supplied(
            proposal.model_copy(
                update={
                    "mappings": (
                        proposal.mappings[0].model_copy(update={"semantic_key": "inferred"}),
                    )
                }
            ),
        ),
    )
    assert blocked.recommendation == "NO_CHANGE"
    assert any(
        "without a supported gap" in err for row in blocked.ranked for err in row.gates_failed
    )


def test_mandatory_baseline_control_failure_disqualifies_candidates(adaptation):
    request = adaptation.subset("relation")
    invalid = request.negative_assertions[0]
    output = run(
        adaptation,
        request.model_copy(
            update={
                "negative_assertions": (
                    invalid.model_copy(update={"expected_code": "max_cardinality"}),
                )
            }
        ),
    )
    assert output.incomplete and output.recommendation == "NO_CHANGE"
    assert any(
        "baseline negative control" in issue for row in output.ranked for issue in row.gates_failed
    )


@pytest.mark.parametrize("value", ('{"schema_version":"5.0","schema_version":"5.0"}', "{"))
def test_untrusted_json_fails_before_generation(adaptation, value):
    with pytest.raises(ValueError):
        evaluate(adaptation.store, adaptation.query, adaptation.rules, adaptation.pin, value)

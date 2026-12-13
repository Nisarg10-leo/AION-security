import json

import pytest

from aion.mnemosyne.contracts import RetractClaim
from aion.mnemosyne.fixtures import record
from aion.synapse.contracts import RulePin, RuleSet
from aion.synapse.evaluator import Limits, prepare, reference
from aion.synapse.experiments import equivalent
from aion.synapse.maintenance import Maintenance
from aion.synapse.proof import explain
from aion.synapse.registry import ReasoningError


def scan(view, predicate):
    return tuple(
        item
        for item in view.conclusions
        if item.status == "SUPPORTED" and item.fact.predicate_id == predicate
    )


def test_typed_rule_approval_is_versioned_and_authorized(reasoning):
    fixture, registry, approve, pin = reasoning
    raw = fixture.program.model_dump_json()
    assert registry.register(raw, fixture.ontology, approval_token=approve) == pin
    reordered = fixture.program.model_copy(update={"rules": tuple(reversed(fixture.program.rules))})
    assert (
        registry.register(reordered.model_dump_json(), fixture.ontology, approval_token=approve)
        == pin
    )
    with pytest.raises(ReasoningError, match="unauthorized"):
        registry.register(raw, fixture.ontology, approval_token=object())
    with pytest.raises(ReasoningError, match="unauthorized"):
        registry.deactivate(pin, ("primary",), "2", fixture.ontology, approval_token=object())
    first, *tail = fixture.program.rules
    edited = first.model_copy(update={"provenance": "modified definition"})
    conflict = fixture.program.model_copy(update={"version": "2", "rules": (edited, *tail)})
    with pytest.raises(ReasoningError, match="new rule version"):
        registry.register(conflict.model_dump_json(), fixture.ontology, approval_token=approve)
    disabled = registry.deactivate(pin, ("primary",), "2", fixture.ontology, approval_token=approve)
    assert registry.resolve(disabled).disabled_rule_ids == ("primary",)
    assert not registry.resolve(pin).disabled_rule_ids
    with pytest.raises(ReasoningError, match="unavailable"):
        registry.resolve(
            RulePin(rule_set_id=pin.rule_set_id, version=pin.version, fingerprint="1" * 64)
        )


@pytest.mark.parametrize(
    "issue", ("unbound", "empty-body", "duplicate-body", "execute", "type", "predicate", "ontology")
)
def test_invalid_input_rule_fragment_fails_closed(reasoning, issue):
    fixture, registry, approve, pin = reasoning
    body = fixture.program.model_dump(mode="json")
    body["version"] = "bad"
    first = body["rules"][0]
    if issue == "unbound":
        first["head"]["subject"]["name"] = "notBound"
    elif issue == "empty-body":
        first["body"] = []
    elif issue == "duplicate-body":
        first["body"] *= 2
    elif issue == "execute":
        first["exec"] = "call external function"
    elif issue == "type":
        first["variables"][0]["type_id"] = "urn:fixture:unrelated"
    elif issue == "predicate":
        first["head"]["predicate_id"] = "urn:fixture:undeclared"
    else:
        body["ontology_fingerprint"] = "0" * 64
    with pytest.raises(ValueError):
        registry.register(json.dumps(body), fixture.ontology, approval_token=approve)
    assert registry.resolve(pin) == fixture.program


def test_two_independently_grounded_bindings_and_self_support_after_withdrawal(reasoning):
    fixture, registry, _, pin = reasoning
    store, token, clock = fixture.history()
    session = Maintenance(store, fixture.query(), registry, pin)
    initial = session.refresh()
    targets = scan(initial, fixture.prefix + "decision")
    assert len(targets) == 2
    assert all(len(item.justification_ids) >= 2 for item in targets)
    assert all(explain(initial, item.conclusion_id).bases for item in targets)
    assert equivalent(initial, reference(prepare(store, fixture.query(), registry, pin)))
    for offset, action in enumerate(
        (fixture.remove_flag, fixture.remove_backup, fixture.restore), 1
    ):
        clock.select(offset)
        record(store, token, action)
        assert session.current().state == "STALE"
        view = session.refresh()
        assert equivalent(view, reference(prepare(store, fixture.query(), registry, pin)))
        if offset == 1:
            assert len(scan(view, fixture.prefix + "decision")) == 1
            assert any(item.unavailable_premise_ids for item in view.invalidated)
        elif offset == 2:
            assert not scan(view, fixture.prefix + "decision")
            assert not scan(view, fixture.prefix + "followup")
            assert all(item.rule_id not in {"cycle", "self"} for item in view.derivations)
            assert scan(view, fixture.prefix + "isolatedOutput")
        else:
            restored = scan(view, fixture.prefix + "decision")
            assert len(restored) == 1 and restored[0].conclusion_id in {
                item.conclusion_id for item in targets
            }
            assert view.reused_components > 0


def test_shared_origin_support_is_neither_double_counted_as_independence_nor_duplicate_id(
    reasoning,
):
    fixture, registry, approve, _ = reasoning
    only_backup = tuple(rule for rule in fixture.program.rules if rule.rule_id == "backup-path")
    program = fixture.program.model_copy(update={"rules": only_backup, "version": "only-backup"})
    pin = registry.register(program.model_dump_json(), fixture.ontology, approval_token=approve)
    store, token, clock = fixture.history()
    clock.select(1)
    record(store, token, fixture.restore)
    view = reference(prepare(store, fixture.query(), registry, pin))
    (root,) = scan(view, fixture.prefix + "decision")
    proof = explain(view, root.conclusion_id)
    assert len(proof.derivations) == len(set(root.justification_ids)) == 2
    assert len(proof.source_ids) == len(proof.evidence_origins) == 1
    assert proof.independence == "unassessed"
    assert proof.bases[0].admission_event_id != proof.bases[1].admission_event_id


def test_approved_recursive_program_without_any_grounding(reasoning):
    fixture, registry, permit, _ = reasoning
    program = fixture.program.model_copy(
        update={
            "rules": tuple(
                rule
                for rule in fixture.program.rules
                if rule.rule_id in {"cycle", "cascade", "self"}
            ),
            "version": "unseeded",
        }
    )
    pin = registry.register(program.model_dump_json(), fixture.ontology, approval_token=permit)
    store, _, _ = fixture.history()
    view = reference(prepare(store, fixture.query(), registry, pin))
    assert view.state == "COMPLETE"
    assert not view.conclusions and not view.derivations
    assert explain(view, "fact:absent").status == "NOT_EVALUATED"


def test_proof_limits_and_failed_refresh_never_publish_partial_or_old_support(reasoning):
    fixture, registry, _, pin = reasoning
    store, token, clock = fixture.history()
    session = Maintenance(store, fixture.query(), registry, pin)
    baseline = session.refresh()
    target = scan(baseline, fixture.prefix + "decision")[0]
    bounded = explain(baseline, target.conclusion_id, max_nodes=1)
    assert bounded.truncated and not bounded.bases and not bounded.derivations
    assert not explain(baseline, target.conclusion_id).truncated
    clock.select(1)
    record(store, token, fixture.remove_flag)
    limited = session.refresh(limits=Limits(max_steps=1))
    assert limited.state == session.current().state == "EVALUATION_INCOMPLETE"
    assert not limited.bases and not limited.conclusions and not limited.derivations
    assert explain(limited, target.conclusion_id).status == "EVALUATION_INCOMPLETE"
    assert "budget" in limited.limitations[-1]
    failed_reference = reference(
        prepare(store, fixture.query(), registry, pin), Limits(max_justifications=1)
    )
    assert failed_reference.state == "EVALUATION_INCOMPLETE" and not failed_reference.conclusions
    assert equivalent(session.refresh(), reference(prepare(store, fixture.query(), registry, pin)))


def test_rule_contract_rejects_duplicate_members(reasoning):
    with pytest.raises(ValueError, match="duplicate"):
        RuleSet.from_json('{"schema_version":"4.0","schema_version":"4.0"}')


def test_literal_constants_and_cycle_proof_edges_are_explicit(reasoning):
    fixture, registry, approve, pin = reasoning
    store, _, _ = fixture.history()
    view = reference(prepare(store, fixture.query(), registry, pin))
    assert any(
        item.rule_id == "self" and item.conclusion_id in item.cyclic_premise_ids
        for item in view.derivations
    )
    assert any(
        item.rule_id == "primary"
        and not item.cyclic_premise_ids
        and item.grounding == "rank_decreasing"
        for item in view.derivations
    )

    primary = next(rule for rule in fixture.program.rules if rule.rule_id == "primary")
    literal = fixture.scenario.batch.claims[2].record.object
    typed = primary.body[1].model_copy(update={"object": literal})
    allowed = primary.model_copy(
        update={
            "rule_id": "literal-match",
            "body": (primary.body[0], typed),
            "variables": tuple(v for v in primary.variables if v.name != "z"),
        }
    )
    program = fixture.program.model_copy(update={"version": "literal", "rules": (allowed,)})
    new_pin = registry.register(program.model_dump_json(), fixture.ontology, approval_token=approve)
    result = reference(prepare(store, fixture.query(), registry, new_pin))
    assert len(scan(result, fixture.prefix + "decision")) == 2


def test_withdrawal_of_one_grounded_cycle_preserves_the_other(reasoning):
    fixture, registry, approve, _ = reasoning
    primary = next(rule for rule in fixture.program.rules if rule.rule_id == "primary")
    seed = primary.model_copy(
        update={
            "rule_id": "separate-ground",
            "body": primary.body[:1],
            "variables": tuple(item for item in primary.variables if item.name != "z"),
        }
    )
    recursive = tuple(
        rule for rule in fixture.program.rules if rule.rule_id in {"cycle", "cascade", "self"}
    )
    program = fixture.program.model_copy(
        update={"version": "distinct-cycles", "rules": (seed, *recursive)}
    )
    pin = registry.register(program.model_dump_json(), fixture.ontology, approval_token=approve)
    store, token, clock = fixture.history(alternatives=False)
    maintenance = Maintenance(store, fixture.query(), registry, pin)
    before = maintenance.refresh()
    assert len(scan(before, fixture.prefix + "followup")) == 2
    clock.select(1)
    record(
        store,
        token,
        fixture.scenario.transaction(
            "remove-first-ground",
            RetractClaim(
                type="claim_retracted",
                ontology_version=fixture.version,
                claim_id=fixture.target_id,
                reason="withdraw only the first grounding source",
            ),
        ),
    )
    after = maintenance.refresh()
    (remaining,) = scan(after, fixture.prefix + "followup")
    proof = explain(after, remaining.conclusion_id)
    assert {row.claim_id for row in proof.bases} == {fixture.scenario.independent_id}
    assert any(derivation.cyclic_premise_ids for derivation in proof.derivations)
    assert equivalent(after, reference(prepare(store, fixture.query(), registry, pin)))

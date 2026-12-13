import json
import random
from datetime import UTC, datetime

import pytest

from aion.contracts.knowledge import UnknownValidity
from aion.mnemosyne.contracts import ChangeStatus, RecordClaim, TemporalTransaction
from aion.mnemosyne.fixtures import record
from aion.synapse.contracts import Atom
from aion.synapse.evaluator import prepare, reference
from aion.synapse.experiments import equivalent
from aion.synapse.maintenance import Maintenance
from aion.synapse.proof import explain
from aion.synapse.registry import ReasoningError


def test_pinned_historical_reasoning_excludes_corrections_and_future_ontology(reasoning):
    fixture, registry, approve, pin = reasoning
    store, token, clock = fixture.history(alternatives=False)
    maintenance = Maintenance(store, fixture.query(), registry, pin)
    initial = maintenance.refresh()
    early = reference(prepare(store, fixture.query(1), registry, pin))
    clock.select(1)
    record(store, token, fixture.correction)
    updated = maintenance.refresh()
    after = reference(prepare(store, fixture.query(1), registry, pin))
    assert early == after
    assert equivalent(initial, early)
    assert fixture.scenario.corrected_id not in {row.claim_id for row in after.bases}
    assert fixture.scenario.corrected_id in {row.claim_id for row in updated.bases}
    assert fixture.scenario.original_id not in {row.claim_id for row in updated.bases}
    current_evidence = {e.evidence_id for row in updated.bases for e in row.evidence}
    older_evidence = {e.evidence_id for row in early.bases for e in row.evidence}
    assert current_evidence - older_evidence
    assert maintenance.current() == updated
    with pytest.raises(ValueError, match="unavailable"):
        prepare(store, fixture.query(0), registry, pin)
    with pytest.raises(ValueError, match="explicit ontology"):
        prepare(store, fixture.query().model_copy(update={"ontology_version": None}), registry, pin)
    with pytest.raises(ReasoningError, match="historical"):
        Maintenance(store, fixture.query(1), registry, pin)
    disabled = registry.deactivate(
        pin, ("primary",), "policy-disabled", fixture.ontology, approval_token=approve
    )
    filtered_old = reference(prepare(store, fixture.query(1), registry, disabled))
    assert not filtered_old.conclusions
    assert filtered_old.context.reconstruction == "pinned_rule_set"
    restored, restored_token, _ = fixture.scenario.store()
    restored.replay(store.export_log(), write_token=restored_token)
    assert reference(prepare(restored, fixture.query(1), registry, pin)) == early


def test_scoped_supersession_respects_valid_time_and_knowledge_cutoff(reasoning):
    fixture, registry, _, pin = reasoning
    store, token, clock = fixture.history(alternatives=False)
    clock.select(1)
    record(store, token, fixture.correction)
    jan17 = datetime(2026, 1, 17, tzinfo=UTC)
    query = fixture.query().model_copy(update={"valid_at": jan17})
    session = Maintenance(store, query, registry, pin)
    before = session.refresh()
    clock.select(2)
    body = fixture.scenario.supersession.model_dump(mode="json")
    for item in body["operations"]:
        item["ontology_version"] = fixture.version
        if item["type"] == "claim_recorded":
            item["claim"]["observation"]["record"]["ontology_version"] = fixture.version
    record(store, token, TemporalTransaction.model_validate_json(json.dumps(body)))
    after = session.refresh()
    assert equivalent(after, reference(prepare(store, query, registry, pin)))
    corrected = fixture.scenario.corrected_id
    assert corrected in {row.claim_id for row in before.bases}
    assert corrected not in {row.claim_id for row in after.bases}
    assert fixture.scenario.superseding_id in {row.claim_id for row in after.bases}
    outer = reference(prepare(store, fixture.query(), registry, pin))
    assert corrected in {row.claim_id for row in outer.bases}
    pinned = reference(
        prepare(store, query.model_copy(update={"through_sequence": 2}), registry, pin)
    )
    assert pinned.derivations == before.derivations


def test_unknown_temporal_and_governed_status_policies(reasoning):
    fixture, registry, _, pin = reasoning
    store, token, clock = fixture.scenario.store()
    entries = []
    for item in fixture.original.operations:
        if (
            isinstance(item, RecordClaim)
            and item.claim.observation.record.claim_id == fixture.target_id
        ):
            claim = item.claim
            observation = claim.observation.model_copy(
                update={
                    "record": claim.observation.record.model_copy(
                        update={"valid_time": UnknownValidity(kind="unknown")}
                    ),
                }
            )
            item = item.model_copy(
                update={"claim": claim.model_copy(update={"observation": observation})}
            )
        entries.append(item)
    record(store, token, fixture.original.model_copy(update={"operations": tuple(entries)}))
    definite = reference(prepare(store, fixture.query(), registry, pin))
    include = fixture.query().model_copy(update={"unknown_mode": "include"})
    possible = reference(prepare(store, include, registry, pin))
    assert fixture.target_id not in {b.claim_id for b in definite.bases}
    assert (
        next(b for b in possible.bases if b.claim_id == fixture.target_id).applicability
        == "possible"
    )
    assert possible.derivations and all(
        d.qualification == "policy_qualified" for d in possible.derivations
    )
    accepted = reference(prepare(store, include, registry, pin, "accepted_only"))
    assert not accepted.bases and not accepted.derivations
    goal = next(
        item
        for item in entries
        if isinstance(item, RecordClaim)
        and item.claim.observation.record.claim_id == fixture.target_id
    )
    clock.select(1)
    change = ChangeStatus(
        type="epistemic_status_changed",
        ontology_version=fixture.version,
        claim_id=goal.claim.observation.record.claim_id,
        status="accepted",
        reason="synthetic governance",
    )
    record(store, token, fixture.scenario.transaction("accept", change))
    assert (
        reference(prepare(store, include, registry, pin, "accepted_only")).bases[0].status
        == "accepted"
    )
    clock.select(2)
    record(
        store,
        token,
        fixture.scenario.transaction("dispute", change.model_copy(update={"status": "disputed"})),
    )
    assert fixture.target_id not in {
        b.claim_id for b in reference(prepare(store, include, registry, pin)).bases
    }


@pytest.mark.parametrize("seed", (19, 73, 211))
def test_generated_finite_rule_graphs_match_independent_oracle(reasoning, seed):
    fixture, registry, approve, _ = reasoning
    rng = random.Random(seed)
    template = next(rule for rule in fixture.program.rules if rule.rule_id == "backup-path")
    scope = [
        fixture.prefix + name
        for name in ("backup", "decision", "followup", "isolatedInput", "isolatedOutput")
    ]
    edges = {(rng.choice(scope), rng.choice(scope)) for _ in range(12)} | {
        (scope[0], scope[1]),
        (scope[1], scope[2]),
        (scope[2], scope[1]),
    }
    rules = tuple(
        template.model_copy(
            update={
                "rule_id": f"edge:{i}",
                "body": (
                    Atom(
                        predicate_id=a, subject=template.head.subject, object=template.head.object
                    ),
                ),
                "head": Atom(
                    predicate_id=b, subject=template.head.subject, object=template.head.object
                ),
            }
        )
        for i, (a, b) in enumerate(sorted(edges))
    )
    program = fixture.program.model_copy(update={"rules": rules, "version": f"seed:{seed}"})
    pin = registry.register(program.model_dump_json(), fixture.ontology, approval_token=approve)
    store, token, clock = fixture.history()
    current = Maintenance(store, fixture.query(), registry, pin)
    interventions = [fixture.remove_flag, fixture.remove_backup, fixture.restore]
    rng.shuffle(interventions)
    for seq in range(4):
        observed = current.refresh(pin=pin)
        expected = reference(prepare(store, fixture.query(), registry, pin))
        assert equivalent(observed, expected)
        # Independent predicate reachability for these one-premise same-binding graphs.
        seeds = {row.fact.predicate_id for row in observed.bases if row.fact.predicate_id in scope}
        reached = set(seeds)
        expected_heads = set()
        enabled = [
            rule for rule in rules if rule.rule_id not in registry.resolve(pin).disabled_rule_ids
        ]
        while True:
            heads = {
                rule.head.predicate_id for rule in enabled if rule.body[0].predicate_id in reached
            }
            if heads == expected_heads:
                break
            expected_heads = heads
            reached.update(heads)
        assert {row.fact.predicate_id for row in expected.conclusions} == expected_heads
        for row in expected.conclusions:
            assert explain(expected, row.conclusion_id).bases
        if seq < 3:
            clock.select(seq + 1)
            record(store, token, interventions[seq])
            available = [rule.rule_id for rule in enabled]
            pin = registry.deactivate(
                pin,
                (rng.choice(available),),
                f"seed:{seed}:{seq}",
                fixture.ontology,
                approval_token=approve,
            )

import json
import random
from datetime import UTC, datetime, timedelta
from hashlib import sha256

import pytest

from aion.contracts import canonical_json
from aion.contracts.knowledge import KnownValidity, SourceFingerprint
from aion.mnemosyne.contracts import (
    CorrectClaim,
    EventLog,
    RecordClaim,
    RecordEvidence,
    RetractClaim,
    TemporalClaim,
    TemporalQuery,
)
from aion.mnemosyne.fixtures import ACTOR, AT, END, START, record
from aion.mnemosyne.limits import MAX_LOG_BYTES, MAX_REQUEST_BYTES
from aion.mnemosyne.projection import TemporalError
from aion.mnemosyne.store import TemporalStore, log_checksum


def _populated(scenario, count=5):
    store, token, clock = scenario.store()
    transactions = (
        scenario.initial,
        scenario.correction,
        scenario.review,
        scenario.supersession,
        scenario.retraction,
    )
    for day, tx in enumerate(transactions[:count]):
        clock.select(day)
        record(store, token, tx)
    return store, token, clock


def _sealed(body):
    log = EventLog.from_json(json.dumps(body))
    return canonical_json(log.model_copy(update={"content_sha256": log_checksum(log)}))


def _ids(store, query=None):
    return {item.claim.observation.record.claim_id for item in store.query(query).claims}


def test_export_and_returned_values_are_detached_and_replay_can_continue(scenario):
    original, token, clock = _populated(scenario, 2)
    raw = original.export_log()
    source_fingerprint = original.query().fingerprint
    result = original.commit(canonical_json(scenario.initial), actor_id=ACTOR, write_token=token)
    first_evidence = next(
        event.operation.evidence
        for event in result.events
        if isinstance(event.operation, RecordEvidence)
    )
    first_evidence.metadata["modified"] = ["outside"]
    current = original.query()
    current.evidence[0].evidence.metadata["outside"] = {"nested": "changed"}
    assert original.export_log() == raw and original.query().fingerprint == source_fingerprint

    remote, other_token, other_clock = scenario.store()
    remote.replay(raw, write_token=other_token)
    assert remote.export_log() == raw
    assert remote.query() == original.query()
    assert (
        remote.commit(
            canonical_json(scenario.initial), actor_id=ACTOR, write_token=other_token
        ).sequence
        == 1
    )
    for c in (clock, other_clock):
        c.select(2)
    record(remote, other_token, scenario.review)
    record(original, token, scenario.review)
    assert remote.export_log() == original.export_log()
    with pytest.raises(TemporalError, match="empty"):
        remote.replay(raw, write_token=other_token)


@pytest.mark.parametrize(
    ("alter", "error"),
    (
        ("checksum", "checksum"),
        ("domain", "domain"),
        ("skip", "sequence"),
        ("event_id", "event identity"),
        ("ordinal", "event identity"),
        ("wrong_evidence_meta", "dependency metadata"),
        ("invalid_payload", "unresolved_entity"),
        ("time", "backwards"),
        ("tail", "event identity"),
    ),
)
def test_corrupt_event_logs_rejected_even_with_updated_checksum(scenario, alter, error):
    store, _, _ = _populated(scenario)
    body = json.loads(store.export_log())
    commits = body["commits"]
    if alter == "domain":
        body["domain_id"] = "fixture:foreign"
    elif alter == "skip":
        commits[1]["sequence"] = 4
    elif alter == "event_id":
        commits[1]["events"][0]["event_id"] = "forged:id"
    elif alter == "ordinal":
        commits[1]["events"][0]["ordinal"] = 1
    elif alter == "wrong_evidence_meta":
        commits[1]["events"][0]["evidence_ids"] = []
    elif alter == "invalid_payload":
        claims = [
            item for item in commits[1]["events"] if item["operation"]["type"] == "claim_recorded"
        ]
        claims[0]["operation"]["claim"]["observation"]["record"]["object"]["entity_id"] = (
            "missing:entity"
        )
    elif alter == "time":
        commits[-1]["committed_at"] = commits[0]["committed_at"]
    elif alter == "tail":
        commits[-1]["events"][0]["event_id"] = "forged:tail"
    encoded = _sealed(body)
    if alter == "checksum":
        body["content_sha256"] = "0" * 64
        encoded = json.dumps(body).encode()
    recovered, token, _ = scenario.store()
    empty = recovered.export_log()
    with pytest.raises(TemporalError, match=error):
        recovered.replay(encoded, write_token=token)
    assert recovered.export_log() == empty
    assert recovered.query().through_sequence == 0


@pytest.mark.parametrize("bad", (b"{", b'{"schema_version":"3.0","schema_version":"3.0"}', b"\xff"))
def test_malformed_request_and_log_are_controlled(scenario, bad):
    store, token, _ = scenario.store()
    with pytest.raises(ValueError):
        store.commit(bad, actor_id=ACTOR, write_token=token)
    with pytest.raises(ValueError):
        store.replay(bad, write_token=token)
    assert not store.query().claims


def test_resource_limits_and_unauthorized_revision(scenario):
    store, token, clock = _populated(scenario, 2)
    before = store.export_log()
    clock.select(2)
    with pytest.raises(TemporalError, match="unauthorized"):
        record(store, object(), scenario.retraction)
    with pytest.raises(ValueError, match="exceeds"):
        store.commit(b" " * (MAX_REQUEST_BYTES + 1), actor_id=ACTOR, write_token=token)
    empty, import_token, _ = scenario.store()
    with pytest.raises(ValueError, match="exceeds"):
        empty.replay(b" " * (MAX_LOG_BYTES + 1), write_token=import_token)
    with pytest.raises(TemporalError, match="unauthorized"):
        empty.replay(before, write_token=object())
    assert not empty.query().claims
    assert store.export_log() == before


def test_invalid_and_duplicate_transitions_do_not_stage_records(scenario):
    store, token, clock = _populated(scenario)
    saved = store.export_log()
    clock.select(5)
    # Exact request retries are idempotent, but reissuing the revision under a new ID
    # cannot quietly write a second event or replace an existing immutable record.
    assert (
        store.commit(
            canonical_json(scenario.correction), actor_id=ACTOR, write_token=token
        ).sequence
        == 2
    )
    replayed_operations = scenario.correction.model_copy(
        update={"request_id": "fixture:new-request"}
    )
    with pytest.raises(TemporalError, match="already recorded"):
        record(store, token, replayed_operations)
    invalid = RetractClaim(
        type="claim_retracted",
        ontology_version=scenario.version,
        claim_id=scenario.corrected_id,
        reason="intentionally target an already withdrawn revision",
    )
    with pytest.raises(TemporalError, match="already closed"):
        record(store, token, scenario.transaction("again", invalid))
    assert store.export_log() == saved


@pytest.mark.parametrize("seed", (13, 29, 41))
def test_generated_out_of_order_revisions_freeze_prior_views(scenario, seed):
    store, token, clock = _populated(scenario, 1)
    rng = random.Random(seed)
    template_evidence = next(
        op for op in scenario.correction.operations if isinstance(op, RecordEvidence)
    )
    template_claim = next(op for op in scenario.initial.operations if isinstance(op, RecordClaim))
    previous_claim = scenario.original_id
    previous_evidence = scenario.batch.evidence[0].record.evidence_id
    historical = {1: store.query(scenario.query(1, valid=AT))}
    for day in range(1, rng.randint(3, 6)):
        clock.select(day)
        claim_id = f"generated:claim:{seed}:{day}"
        evidence_id = f"generated:evidence:{seed}:{day}"
        content = f"generated source revision {seed} - {day}"
        fingerprint = SourceFingerprint(
            snapshot_id=f"generated:snapshot:{seed}:{day}",
            content_sha256=sha256(content.encode()).hexdigest(),
        )
        entry = template_evidence.evidence
        evidence = entry.model_copy(
            update={
                "record": entry.record.model_copy(
                    update={"evidence_id": evidence_id, "source_fingerprint": fingerprint}
                ),
                "content": content,
            }
        )
        # Publication runs backwards while commit order moves forward.
        published = datetime(2026, 1, 22, tzinfo=UTC) - timedelta(days=day)
        revise_evidence = template_evidence.model_copy(
            update={
                "evidence": evidence,
                "previous_id": previous_evidence,
                "source_times": template_evidence.source_times.model_copy(
                    update={"published_at": published}
                ),
            }
        )
        source = template_claim.claim.observation
        claim = template_claim.model_copy(
            update={
                "claim": TemporalClaim(
                    observation=source.model_copy(
                        update={
                            "record": source.record.model_copy(
                                update={
                                    "claim_id": claim_id,
                                    "source_fingerprint": fingerprint,
                                    "evidence_ids": (evidence_id,),
                                    "valid_time": KnownValidity(
                                        kind="known",
                                        start=START + timedelta(days=rng.randrange(8)),
                                        end=END,
                                    ),
                                }
                            )
                        }
                    ),
                    source_times=revise_evidence.source_times,
                )
            }
        )
        correct = CorrectClaim(
            type="claim_corrected",
            ontology_version=scenario.version,
            previous_id=previous_claim,
            replacement_id=claim_id,
            reason="generated source correction",
        )
        record(
            store,
            token,
            scenario.transaction(f"generated-{seed}-{day}", correct, claim, revise_evidence),
        )
        # Admission order can differ from original request ordinal. The whole commit is visible together.
        assert claim_id in _ids(store) and previous_claim not in _ids(store)
        assert all(
            store.query(scenario.query(at, valid=AT)) == saved for at, saved in historical.items()
        )
        historical[day + 1] = store.query(scenario.query(day + 1, valid=AT))
        previous_claim, previous_evidence = claim_id, evidence_id

    clock.select(10)
    record(
        store,
        token,
        scenario.transaction(
            "generated-retract",
            RetractClaim(
                type="claim_retracted",
                ontology_version=scenario.version,
                claim_id=previous_claim,
                reason="generated withdrawal",
            ),
        ),
    )
    assert previous_claim not in _ids(store) and scenario.independent_id in _ids(store)
    assert len(store.evidence_history(scenario.version, previous_evidence)) == len(historical)
    restored = TemporalStore(scenario.domain, write_token=token)
    restored.replay(store.export_log(), write_token=token)
    for seq, saved in historical.items():
        query = scenario.query(seq, valid=AT)
        assert restored.query(query) == store.query(query) == saved
    assert restored.query(TemporalQuery(schema_version="3.0")) == store.query()


def test_source_revision_cannot_change_bytes_under_another_ontology_version(scenario):
    store, token, clock = _populated(scenario)
    before = store.query()
    new_version = next(
        entry.ontology_version
        for entry in before.ontologies
        if entry.ontology_version != scenario.version
    )
    source = scenario.batch.evidence[0]
    digest = sha256(b"contradictory bytes").hexdigest()
    changed = source.model_copy(
        update={
            "content": "contradictory bytes",
            "record": source.record.model_copy(
                update={
                    "source_fingerprint": source.record.source_fingerprint.model_copy(
                        update={"content_sha256": digest}
                    ),
                }
            ),
        }
    )
    operation = RecordEvidence(
        type="evidence_recorded",
        ontology_version=new_version,
        reason="probe same source revision with changed bytes",
        evidence=changed,
    )
    clock.select(5)
    with pytest.raises(TemporalError, match="different content digests across ontology scopes"):
        record(store, token, scenario.transaction("foreign-digest", operation))
    assert store.query() == before
    exact = operation.model_copy(update={"evidence": source})
    record(store, token, scenario.transaction("same-source-next-ontology", exact))
    assert (
        store.query(TemporalQuery(schema_version="3.0", ontology_version=new_version))
        .evidence[0]
        .evidence
        == source
    )


def test_canonical_size_limit_is_identical_for_online_and_replay(scenario):
    store, token, _ = scenario.store()
    request = scenario.initial.model_dump(mode="json", exclude_defaults=True)
    evidence = next(
        op["evidence"] for op in request["operations"] if op["type"] == "evidence_recorded"
    )
    evidence["metadata"] = {"padding": ""}
    base = json.dumps(request, separators=(",", ":")).encode()
    evidence["metadata"]["padding"] = "x" * (MAX_REQUEST_BYTES - len(base) - 1)
    raw = json.dumps(request, separators=(",", ":")).encode()
    assert len(raw) == MAX_REQUEST_BYTES - 1
    with pytest.raises(ValueError, match="exceeds"):
        store.commit(raw, actor_id=ACTOR, write_token=token)
    assert store.query().through_sequence == 0

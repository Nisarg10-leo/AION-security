import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest

from aion.contracts import canonical_json
from aion.contracts.knowledge import KnownValidity, UnknownValidity
from aion.mnemosyne.contracts import RecordClaim, TemporalClaim, TemporalQuery
from aion.mnemosyne.fixtures import ACTOR, AT, END, FIRST_COMMIT, START, record
from aion.mnemosyne.projection import TemporalError
from aion.mnemosyne.store import TemporalStore


def visible(view):
    return {item.claim.observation.record.claim_id for item in view.claims}


def claim_input(scenario, claim_id):
    return next(
        op
        for op in scenario.initial.operations
        if isinstance(op, RecordClaim) and op.claim.observation.record.claim_id == claim_id
    )


def evolve(scenario, *transactions):
    storage, token, clock = scenario.store()
    for day, tx in enumerate((scenario.initial, *transactions)):
        clock.select(day)
        record(storage, token, tx)
    return storage, token, clock


def test_bitemporal_leakage_retraction_versions_and_evidence(scenario):
    storage, token, clock = evolve(scenario, scenario.correction)
    historical = TemporalQuery(
        schema_version="3.0",
        known_at=FIRST_COMMIT + timedelta(seconds=1),
        valid_at=AT,
    )
    before = storage.query(historical)
    after = storage.query(scenario.query(2, valid=AT))
    assert scenario.original_id in visible(before) and scenario.corrected_id not in visible(before)
    assert scenario.original_id not in visible(after) and scenario.corrected_id in visible(after)
    assert {item.evidence.record.evidence_id for item in before.evidence} < {
        item.evidence.record.evidence_id for item in after.evidence
    }
    assert scenario.corrected_id not in visible(
        storage.query(scenario.query(2, valid=START + timedelta(days=1)))
    )
    assert all(item.ontology_version == scenario.version for item in after.claims)
    assert not storage.query(TemporalQuery(schema_version="3.0", known_at=FIRST_COMMIT)).claims
    assert not storage.query(scenario.query(2, valid=END)).claims
    for day, tx in enumerate((scenario.review, scenario.supersession, scenario.retraction), 2):
        clock.select(day)
        record(storage, token, tx)
    assert storage.query(historical) == before
    assert storage.query(scenario.query(2, valid=AT)) == after
    current = storage.query(scenario.query(valid=AT))
    assert scenario.corrected_id not in visible(current)
    assert scenario.independent_id in visible(current)
    evidence_owner = next(
        item
        for item in current.claims
        if item.claim.observation.record.claim_id == scenario.independent_id
    )
    assert (
        evidence_owner.claim.observation.record.evidence_ids
        == scenario.batch.claims[1].record.evidence_ids
    )
    assert len(current.ontologies) == 2
    assert len(storage.query(historical).ontologies) == 1
    assert all(item.ontology_version == scenario.version for item in current.claims)
    assert len(storage.claim_evidence_history(scenario.version, scenario.corrected_id)) == 4
    assert (
        storage.claim_evidence_history(
            scenario.version,
            scenario.corrected_id,
            cutoff=historical.model_copy(
                update={"valid_at": None},
            ),
        )
        == ()
    )


def test_scoped_supersession_boundaries_and_event_backed_diff(scenario):
    storage, _, _ = evolve(
        scenario, scenario.correction, scenario.review, scenario.supersession, scenario.retraction
    )
    jan16 = datetime(2026, 1, 16, tzinfo=UTC)
    jan19 = datetime(2026, 1, 19, tzinfo=UTC)
    assert scenario.corrected_id in visible(storage.query(scenario.query(3, valid=jan16)))
    at_start = visible(storage.query(scenario.query(4, valid=jan16)))
    at_end = visible(storage.query(scenario.query(4, valid=jan19)))
    assert scenario.superseding_id in at_start and scenario.corrected_id not in at_start
    assert scenario.superseding_id not in at_end and scenario.corrected_id in at_end
    delta = storage.diff(scenario.query(1), scenario.query(5))
    assert [key.claim_id for key in delta.added_visible] == [scenario.superseding_id]
    assert [key.claim_id for key in delta.removed_visible] == [scenario.original_id]
    assert [entry.event.operation.type for entry in delta.changes] == [
        "evidence_revised",
        "entity_registered",
        "claim_recorded",
        "claim_corrected",
        "epistemic_status_changed",
        "disagreement_recorded",
        "evidence_revised",
        "claim_recorded",
        "claim_superseded",
        "claim_retracted",
        "ontology_registered",
    ]
    assert [
        entry.event.previous_status for entry in delta.changes if entry.event.previous_status
    ] == [
        "reported",
        "disputed",
    ]
    assert len(delta.supporting_evidence_changes) == 2
    assert all(
        change.before and change.after and change.event_id
        for change in delta.supporting_evidence_changes
    )
    with pytest.raises(TemporalError, match="equal valid-time"):
        storage.diff(scenario.query(1, valid=AT), scenario.query(5))
    with pytest.raises(TemporalError, match="precede"):
        storage.diff(scenario.query(5), scenario.query(1))


def test_epistemic_review_preserves_source_report_and_ordinary_overlap_is_not_disagreement(
    scenario,
):
    storage, _, _ = evolve(scenario, scenario.correction, scenario.review)
    assert not storage.query(scenario.query(1)).disagreements
    assert not storage.query(scenario.query(2)).disagreements
    view = storage.query()
    assert len(view.disagreements) == 1
    corrected = next(
        item
        for item in view.claims
        if item.claim.observation.record.claim_id == scenario.corrected_id
    )
    assert corrected.epistemic_status == "disputed"
    assert corrected.claim.observation.record.epistemic_status == "reported"
    assert storage.query(scenario.query(2)).fingerprint != view.fingerprint


@pytest.mark.parametrize(
    ("validity", "legacy", "at", "definite", "possible"),
    (
        ({"kind": "unknown"}, {"kind": "unknown"}, "2026-01-10T00:00:00Z", False, True),
        (
            {
                "kind": "interval",
                "start": {"kind": "unknown"},
                "end": {"kind": "known", "at": "2026-02-01T00:00:00Z"},
            },
            {"kind": "unknown"},
            "2026-01-10T00:00:00Z",
            False,
            True,
        ),
        (
            {
                "kind": "interval",
                "start": {"kind": "unknown"},
                "end": {"kind": "known", "at": "2026-02-01T00:00:00Z"},
            },
            {"kind": "unknown"},
            "2026-02-01T00:00:00Z",
            False,
            False,
        ),
        (
            {
                "kind": "interval",
                "start": {"kind": "known", "at": "2026-01-10T05:30:00+05:30"},
                "end": {"kind": "unbounded"},
            },
            {"kind": "known", "start": "2026-01-10T00:00:00Z", "end": None},
            "2026-01-10T00:00:00Z",
            True,
            True,
        ),
        (
            {"kind": "interval", "start": {"kind": "unbounded"}, "end": {"kind": "unbounded"}},
            {"kind": "unknown"},
            "2026-01-10T00:00:00Z",
            True,
            True,
        ),
    ),
)
def test_unknown_open_and_known_validity_are_distinct(
    scenario, validity, legacy, at, definite, possible
):
    body = scenario.initial.model_dump(mode="json")
    target = next(
        op
        for op in body["operations"]
        if op["type"] == "claim_recorded"
        and op["claim"]["observation"]["record"]["claim_id"] == scenario.original_id
    )
    target["claim"]["observation"]["record"]["valid_time"] = legacy
    target["claim"]["validity"] = validity
    storage, token, _ = scenario.store()
    storage.commit(json.dumps(body), actor_id=ACTOR, write_token=token)
    for mode, expected in (
        ("exclude", definite),
        ("include", possible),
        ("only", possible and not definite),
    ):
        spec = TemporalQuery.from_json(
            json.dumps(
                {
                    "schema_version": "3.0",
                    "valid_at": at,
                    "unknown_mode": mode,
                }
            )
        )
        assert (scenario.original_id in visible(storage.query(spec))) is expected


@pytest.mark.parametrize(
    "invalid",
    ("2026-01-10T00:00:00", "2026-02-31T00:00:00Z", "2026-01-10T00:00:00-00:00", 1760000000),
)
def test_invalid_timestamp_rejected(invalid):
    with pytest.raises(ValueError):
        TemporalQuery.from_json(json.dumps({"schema_version": "3.0", "known_at": invalid}))


def test_equal_timestamps_and_concurrent_retries_use_commit_sequence(scenario):
    token = object()
    store = TemporalStore(scenario.domain, write_token=token, clock=lambda: FIRST_COMMIT)

    def send():
        return store.commit(canonical_json(scenario.initial), actor_id=ACTOR, write_token=token)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: send(), range(2)))
    assert results[0] == results[1] and results[0].sequence == 1
    record(store, token, scenario.correction)
    one = TemporalQuery(
        schema_version="3.0",
        known_at=FIRST_COMMIT,
        through_sequence=1,
        valid_at=AT,
    )
    assert scenario.original_id in visible(store.query(one))
    assert scenario.corrected_id in visible(
        store.query(one.model_copy(update={"through_sequence": None}))
    )
    assert (
        store.query(
            one.model_copy(update={"known_at": FIRST_COMMIT - timedelta(microseconds=1)})
        ).through_sequence
        == 0
    )
    with pytest.raises(TemporalError, match="different actor"):
        store.commit(canonical_json(scenario.initial), actor_id="other:trusted", write_token=token)


def test_backwards_commit_clock_rejects_without_consuming_sequence(scenario):
    storage, token, clock = evolve(scenario)
    before = storage.export_log()
    clock.select(-1)
    with pytest.raises(TemporalError, match="backwards"):
        record(storage, token, scenario.correction)
    assert storage.export_log() == before
    clock.select(1)
    assert (
        storage.commit(
            canonical_json(scenario.correction), actor_id=ACTOR, write_token=token
        ).sequence
        == 2
    )


def test_future_effective_and_explicit_temporal_max_count(scenario):
    store, token, clock = evolve(scenario)
    literal_record = claim_input(
        scenario, scenario.batch.claims[2].record.claim_id
    ).claim.observation
    literal = literal_record.record.object
    alt_value = "true" if literal.value == "false" else "1" if literal.value != "1" else "2"

    def new_claim(name, start, end):
        observation = literal_record.model_copy(
            update={
                "record": literal_record.record.model_copy(
                    update={
                        "claim_id": name,
                        "object": literal.model_copy(update={"value": alt_value}),
                        "valid_time": KnownValidity(kind="known", start=start, end=end),
                    }
                )
            }
        )
        return RecordClaim(
            type="claim_recorded",
            ontology_version=scenario.version,
            reason="synthetic temporally distinct value",
            claim=TemporalClaim(observation=observation),
        )

    clock.select(1)
    future_start = datetime(2026, 4, 1, tzinfo=UTC)
    record(
        store,
        token,
        scenario.transaction("future", new_claim("fixture:future", future_start, None)),
    )
    assert "fixture:future" in visible(store.query())
    assert "fixture:future" not in visible(store.query(scenario.query(valid=AT)))
    assert "fixture:future" in visible(store.query(scenario.query(valid=future_start)))
    clock.select(2)
    record(
        store,
        token,
        scenario.transaction("adjacent", new_claim("fixture:adjacent", END, future_start)),
    )
    before = store.export_log()
    clock.select(3)
    with pytest.raises(TemporalError, match="max_cardinality"):
        record(store, token, scenario.transaction("overlap", new_claim("fixture:overlap", AT, END)))
    assert store.export_log() == before


def test_legacy_and_explicit_validity_must_agree(scenario):
    initial = scenario.initial.model_dump(mode="json")
    first = next(op for op in initial["operations"] if op["type"] == "claim_recorded")
    first["claim"]["validity"] = UnknownValidity(kind="unknown").model_dump(mode="json")
    store, token, _ = scenario.store()
    with pytest.raises(ValueError, match="v3 validity"):
        store.commit(json.dumps(initial), actor_id=ACTOR, write_token=token)
    assert store.query().through_sequence == 0

"""M001–M009 controlled measurements with neutral synthetic observations."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
from platform import python_version
from time import perf_counter

from aion.contracts import canonical_json
from aion.contracts.knowledge import KnownValidity
from aion.cortex.adapter import ADAPTER_FILES
from aion.cortex.limits import MAX_JSON_BYTES, read_bounded

from .contracts import RecordClaim, RecordEvidence, RegisterEntity, TemporalClaim, TemporalQuery
from .fixtures import ACTOR, AT, FIRST_COMMIT, Scenario, ScenarioClock, read_scenario, record
from .projection import TemporalError
from .store import TemporalStore


@dataclass(frozen=True, slots=True)
class _Run:
    scenario: Scenario
    store: TemporalStore
    token: object
    clock: ScenarioClock


def _prepare(scenario: Scenario) -> _Run:
    store, token, clock = scenario.store()
    for day, transaction in enumerate(
        (
            scenario.initial,
            scenario.correction,
            scenario.review,
            scenario.supersession,
            scenario.retraction,
        )
    ):
        clock.select(day)
        record(store, token, transaction)
    return _Run(scenario, store, token, clock)


def _time(run: _Run) -> object:
    history = run.store.claim_history(run.scenario.version, run.scenario.original_id)
    commit = history[0]
    operation = commit.event.operation
    if not isinstance(operation, RecordClaim):
        raise TemporalError("fixture history is missing the original reported claim")
    claim = operation.claim
    original = run.store.commit(
        canonical_json(run.scenario.initial), actor_id=ACTOR, write_token=run.token
    )
    validity = claim.observation.record.valid_time
    return {
        "published": claim.source_times.published_at.isoformat()
        if claim.source_times.published_at
        else None,
        "modified": claim.source_times.modified_at.isoformat()
        if claim.source_times.modified_at
        else None,
        "retrieved": claim.source_times.retrieved_at.isoformat()
        if claim.source_times.retrieved_at
        else None,
        "valid_start": validity.start.isoformat()
        if isinstance(validity, KnownValidity) and validity.start
        else None,
        "attempt": original.attempted_at.isoformat(),
        "commit": commit.committed_at.isoformat(),
    }


def _timeline(run: _Run) -> object:
    snapshots = [run.store.query(run.scenario.query(n)) for n in range(6)]
    return {
        "claims": [len(snapshot.claims) for snapshot in snapshots],
        "evidence": [len(snapshot.evidence) for snapshot in snapshots],
        "ontology_versions": [len(snapshot.ontologies) for snapshot in snapshots],
    }


def _correction(run: _Run) -> object:
    scenario = run.scenario
    before = run.store.query(
        TemporalQuery(
            schema_version="3.0",
            valid_at=AT,
            known_at=FIRST_COMMIT + timedelta(seconds=1),
        )
    )
    after = run.store.query(
        TemporalQuery(
            schema_version="3.0",
            valid_at=AT,
            known_at=FIRST_COMMIT + timedelta(days=1, seconds=1),
        )
    )
    earlier_valid = run.store.query(scenario.query(2, valid=datetime(2026, 1, 3, tzinfo=UTC)))
    earlier_ids = {item.claim.observation.record.claim_id for item in before.claims}
    later_ids = {item.claim.observation.record.claim_id for item in after.claims}
    earlier_evidence = {item.evidence.record.evidence_id for item in before.evidence}
    corrected_evidence = {
        item.evidence.record.evidence_id
        for item in scenario.correction.operations
        if isinstance(item, RecordEvidence)
    }
    return {
        "old_known_then": scenario.original_id in earlier_ids,
        "correction_leaked_early": scenario.corrected_id in earlier_ids
        or bool(earlier_evidence & corrected_evidence),
        "correction_known_later": scenario.corrected_id in later_ids,
        "original_visible_after": scenario.original_id in later_ids,
        "corrected_claim_applies_on_jan_3": any(
            item.claim.observation.record.claim_id == scenario.corrected_id
            for item in earlier_valid.claims
        ),
    }


def _retraction(run: _Run) -> object:
    scenario = run.scenario
    earlier = run.store.query(scenario.query(4, valid=AT))
    current = run.store.query(scenario.query(5, valid=AT))
    history = run.store.claim_evidence_history(scenario.version, scenario.corrected_id)
    return {
        "visible_before_withdrawal": any(
            item.claim.observation.record.claim_id == scenario.corrected_id
            for item in earlier.claims
        ),
        "visible_after_withdrawal": any(
            item.claim.observation.record.claim_id == scenario.corrected_id
            for item in current.claims
        ),
        "historical_evidence_events": len(history),
        "original_evidence_preserved": scenario.batch.evidence[0].record.evidence_id
        in {item.evidence.record.evidence_id for item in current.evidence},
    }


def _independent(run: _Run) -> object:
    scenario = run.scenario
    current = run.store.query(scenario.query(5, valid=AT))
    claim = next(
        (
            item
            for item in current.claims
            if item.claim.observation.record.claim_id == scenario.independent_id
        ),
        None,
    )
    original = scenario.batch.claims[1].record
    return {
        "independent_visible": claim is not None,
        "original_source_and_evidence": claim is not None
        and (
            claim.claim.observation.record.source_id == original.source_id
            and claim.claim.observation.record.evidence_ids == original.evidence_ids
        ),
        "status": claim.epistemic_status if claim is not None else None,
    }


def _replay(run: _Run) -> object:
    encoded = run.store.export_log()
    recovered = TemporalStore(run.scenario.domain, write_token=run.token)
    recovered.replay(encoded, write_token=run.token)
    queries = [
        run.scenario.query(i, valid=at)
        for i in range(6)
        for at in (None, AT, datetime(2026, 1, 17, tzinfo=UTC))
    ]
    return {
        "canonical_export_equal": recovered.export_log() == encoded,
        "equivalent_snapshots": sum(recovered.query(q) == run.store.query(q) for q in queries),
        "equal_event_backed_diff": recovered.diff(run.scenario.query(1), run.scenario.query(5))
        == run.store.diff(run.scenario.query(1), run.scenario.query(5)),
    }


def _comparison(run: _Run) -> object:
    scenario = run.scenario
    diff = run.store.diff(scenario.query(1), scenario.query(5))
    in_scope = run.store.query(scenario.query(4, valid=datetime(2026, 1, 17, tzinfo=UTC)))
    in_scope_ids = {item.claim.observation.record.claim_id for item in in_scope.claims}
    return {
        "event_types_in_order": [item.event.operation.type for item in diff.changes],
        "only_superseding_added": [key.claim_id for key in diff.added_visible]
        == [scenario.superseding_id],
        "only_original_removed": [key.claim_id for key in diff.removed_visible]
        == [scenario.original_id],
        "changed_citation_sets": len(diff.supporting_evidence_changes),
        "scoped_replacement": scenario.superseding_id in in_scope_ids
        and scenario.corrected_id not in in_scope_ids,
        "every_transition_has_event_id": all(item.event.event_id for item in diff.changes),
    }


def _independence(run: _Run) -> object:
    scenario = run.scenario
    at_review = run.store.query(scenario.query(3, valid=AT))
    latest = run.store.query(scenario.query(5))
    return {
        "registered_versions": len(latest.ontologies),
        "reviewed_status_separate": any(
            item.epistemic_status == "disputed"
            and item.claim.observation.record.epistemic_status == "reported"
            for item in at_review.claims
        ),
        "one_explicit_disagreement": len(at_review.disagreements) == 1,
        "recorded_versions_retained": all(
            item.ontology_version == scenario.version for item in latest.claims
        ),
    }


def _failure(run: _Run) -> object:
    before = run.store.export_log()
    snapshot = run.store.query()
    source = run.scenario.batch.claims[0]
    bad = source.model_copy(
        update={
            "record": source.record.model_copy(
                update={
                    "claim_id": f"{run.scenario.domain}:bad",
                    "evidence_ids": ("absent:evidence",),
                }
            )
        }
    )
    entity = run.scenario.batch.entities[1]
    transaction = run.scenario.transaction(
        "failed",
        RegisterEntity(
            type="entity_registered",
            ontology_version=run.scenario.version,
            reason="stage an otherwise valid record",
            entity=entity.model_copy(
                update={
                    "record": entity.record.model_copy(update={"entity_id": "fixture:uncommitted"})
                }
            ),
        ),
        RecordClaim(
            type="claim_recorded",
            ontology_version=run.scenario.version,
            reason="intentionally missing evidence",
            claim=TemporalClaim(observation=bad),
        ),
    )
    run.clock.select(6)
    codes = []
    try:
        record(run.store, run.token, transaction)
    except TemporalError as error:
        if error.decision is None:
            raise
        codes = sorted({issue.code for issue in error.decision.diagnostics})
    return {
        "diagnostics": codes,
        "event_log_unchanged": before == run.store.export_log(),
        "snapshot_unchanged": snapshot == run.store.query(),
    }


def run_experiments(root: Path) -> tuple[dict[str, object], bool]:
    paths = {domain: root / domain / "cortex" for domain in ("library", "garden")}
    setup_started = perf_counter()
    runs = {domain: _prepare(read_scenario(path)) for domain, path in paths.items()}
    setup_seconds = round(perf_counter() - setup_started, 6)

    def measure(name: str, execute: Callable[[_Run], object], want: object) -> dict[str, object]:
        start = perf_counter()
        got = {domain: execute(run) for domain, run in runs.items()}
        expected = dict.fromkeys(runs, want)
        return {
            "experiment": name,
            "expected": expected,
            "observed": got,
            "passed": expected == got,
            "elapsed_seconds": round(perf_counter() - start, 6),
        }

    results = [
        measure(
            "M001",
            _time,
            {
                "published": "2026-01-12T00:00:00+00:00",
                "modified": "2026-01-15T00:00:00+00:00",
                "retrieved": "2026-01-21T00:00:00+00:00",
                "valid_start": "2026-01-01T00:00:00+00:00",
                "attempt": "2026-02-10T10:00:00+00:00",
                "commit": "2026-02-10T10:00:01+00:00",
            },
        ),
        measure(
            "M002",
            _timeline,
            {
                "claims": [0, 3, 3, 3, 4, 3],
                "evidence": [0, 2, 3, 3, 4, 4],
                "ontology_versions": [0, 1, 1, 1, 1, 2],
            },
        ),
        measure(
            "M003",
            _correction,
            {
                "old_known_then": True,
                "correction_leaked_early": False,
                "correction_known_later": True,
                "original_visible_after": False,
                "corrected_claim_applies_on_jan_3": False,
            },
        ),
        measure(
            "M004",
            _retraction,
            {
                "visible_before_withdrawal": True,
                "visible_after_withdrawal": False,
                "historical_evidence_events": 4,
                "original_evidence_preserved": True,
            },
        ),
        measure(
            "M005",
            _independent,
            {
                "independent_visible": True,
                "original_source_and_evidence": True,
                "status": "reported",
            },
        ),
        measure(
            "M006",
            _replay,
            {
                "canonical_export_equal": True,
                "equivalent_snapshots": 18,
                "equal_event_backed_diff": True,
            },
        ),
        measure(
            "M007",
            _comparison,
            {
                "event_types_in_order": [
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
                ],
                "only_superseding_added": True,
                "only_original_removed": True,
                "changed_citation_sets": 2,
                "scoped_replacement": True,
                "every_transition_has_event_id": True,
            },
        ),
        measure(
            "M008",
            _independence,
            {
                "registered_versions": 2,
                "reviewed_status_separate": True,
                "one_explicit_disagreement": True,
                "recorded_versions_retained": True,
            },
        ),
        measure(
            "M009",
            _failure,
            {
                "diagnostics": ["unresolved_evidence"],
                "event_log_unchanged": True,
                "snapshot_unchanged": True,
            },
        ),
    ]
    report: dict[str, object] = {
        "configuration": "CORTEX library and garden inputs with five temporal transactions, a deterministic clock, and one failed probe",
        "versions": {
            "python": python_version(),
            "pydantic": version("pydantic"),
            "rdflib": version("rdflib"),
        },
        "fixture_sha256": {
            domain: {
                name: sha256(read_bounded(path / name, MAX_JSON_BYTES)).hexdigest()
                for name in ADAPTER_FILES
            }
            for domain, path in paths.items()
        },
        "event_export_sha256": {
            domain: sha256(run.store.export_log()).hexdigest() for domain, run in runs.items()
        },
        "final_state_sha256": {
            domain: run.store.query().fingerprint for domain, run in runs.items()
        },
        "fixture_setup_seconds": setup_seconds,
        "results": results,
        "limitations": [
            "Synthetic observations",
            "Local wall-clock measurements",
            "No source authenticity or downstream reasoning trial",
        ],
    }
    return report, all(item["passed"] for item in results)

"""Neutral, vocabulary-independent temporal scenarios over the two CORTEX adapters."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

from aion.contracts import canonical_json
from aion.contracts.knowledge import EntityReference, KnownValidity, SourceFingerprint
from aion.cortex.adapter import read_adapter
from aion.cortex.contracts import CortexOntology, EvidenceInput, IngestionBatch

from .contracts import (
    ChangeStatus,
    CorrectClaim,
    Operation,
    RecordClaim,
    RecordDisagreement,
    RecordEvidence,
    RegisterEntity,
    RegisterOntology,
    RetractClaim,
    SourceTimes,
    SupersedeClaim,
    TemporalClaim,
    TemporalQuery,
    TemporalTransaction,
)
from .store import TemporalStore
from .time import ExactInterval

ACTOR = "fixture:temporal-reviewer"
AT = datetime(2026, 1, 10, tzinfo=UTC)
START = datetime(2026, 1, 1, tzinfo=UTC)
END = datetime(2026, 2, 1, tzinfo=UTC)
FIRST_COMMIT = datetime(2026, 2, 10, 10, tzinfo=UTC)
SOURCE_TIMES = SourceTimes(
    published_at=datetime(2026, 1, 12, tzinfo=UTC),
    modified_at=datetime(2026, 1, 15, tzinfo=UTC),
    retrieved_at=datetime(2026, 1, 21, tzinfo=UTC),
)


@dataclass(slots=True)
class ScenarioClock:
    instant: datetime = FIRST_COMMIT
    sample: int = 0

    def __call__(self) -> datetime:
        self.sample += 1
        return self.instant + timedelta(seconds=self.sample - 1)

    def select(self, day: int) -> None:
        self.instant = FIRST_COMMIT + timedelta(days=day)
        self.sample = 0


@dataclass(frozen=True, slots=True)
class Scenario:
    domain: str
    ontology: CortexOntology
    batch: IngestionBatch
    initial: TemporalTransaction
    correction: TemporalTransaction
    review: TemporalTransaction
    supersession: TemporalTransaction
    retraction: TemporalTransaction
    original_id: str
    independent_id: str
    corrected_id: str
    superseding_id: str

    @property
    def version(self) -> str:
        return self.ontology.definition.version

    def transaction(self, name: str, *operations: Operation) -> TemporalTransaction:
        return TemporalTransaction(
            schema_version="3.0", request_id=f"{self.domain}:{name}", operations=operations
        )

    def query(self, sequence: int | None = None, *, valid: datetime | None = None) -> TemporalQuery:
        return TemporalQuery(schema_version="3.0", through_sequence=sequence, valid_at=valid)

    def store(self) -> tuple[TemporalStore, object, ScenarioClock]:
        clock = ScenarioClock()
        token = object()
        return TemporalStore(self.domain, write_token=token, clock=clock), token, clock


def _transaction(domain: str, stage: str, *ops: Operation) -> TemporalTransaction:
    return TemporalTransaction(schema_version="3.0", request_id=f"{domain}:{stage}", operations=ops)


def read_scenario(root: Path) -> Scenario:
    bundle = read_adapter(root)
    domain, version = bundle.manifest.domain_id, bundle.manifest.provenance.ontology_version
    ontology = bundle.registry.resolve(domain, version).ontology
    batch = IngestionBatch.from_json(bundle.records)
    source_claim, independent, _ = batch.claims
    first = source_claim.record
    original_source = batch.evidence[0]
    source_evidence_id = original_source.record.evidence_id

    def original_claim(entry: RecordClaim) -> RecordClaim:
        observation = entry.claim.observation
        updated = observation.model_copy(
            update={
                "record": observation.record.model_copy(
                    update={
                        "valid_time": KnownValidity(kind="known", start=START, end=END),
                    }
                ),
            }
        )
        return entry.model_copy(
            update={
                "claim": TemporalClaim(observation=updated, source_times=SOURCE_TIMES),
            }
        )

    initial = _transaction(
        domain,
        "initial",
        RegisterOntology(
            type="ontology_registered", ontology=ontology, reason="record synthetic ontology"
        ),
        *(
            RecordEvidence(
                type="evidence_recorded",
                ontology_version=version,
                evidence=entry,
                source_times=SOURCE_TIMES,
                reason="capture original source item",
            )
            for entry in batch.evidence
        ),
        *(
            RegisterEntity(
                type="entity_registered",
                ontology_version=version,
                entity=entry,
                reason="register synthetic entity",
            )
            for entry in batch.entities
        ),
        *(
            original_claim(
                RecordClaim(
                    type="claim_recorded",
                    ontology_version=version,
                    claim=TemporalClaim(observation=entry),
                    reason="record attributed assertion",
                )
            )
            for entry in batch.claims
        ),
    )

    def fresh_evidence(name: str, previous_id: str, published: datetime) -> RecordEvidence:
        content = f"Original synthetic bytes for {domain} source revision {name}"
        fingerprint = SourceFingerprint(
            snapshot_id=f"{domain}:revision:{name}",
            content_sha256=sha256(content.encode()).hexdigest(),
        )
        record = original_source.record.model_copy(
            update={
                "evidence_id": f"{domain}:evidence:{name}",
                "source_fingerprint": fingerprint,
                "excerpt": content,
            }
        )
        return RecordEvidence(
            type="evidence_revised",
            ontology_version=version,
            evidence=EvidenceInput(record=record, kind="observed", content=content),
            source_times=SourceTimes(
                published_at=published, retrieved_at=published + timedelta(hours=2)
            ),
            previous_id=previous_id,
            reason=f"preserve the source's {name} evidence revision",
        )

    extra_site = batch.entities[1]
    extra_id = f"{domain}:synthetic:new-location"
    location = RegisterEntity(
        type="entity_registered",
        ontology_version=version,
        entity=extra_site.model_copy(
            update={"record": extra_site.record.model_copy(update={"entity_id": extra_id})}
        ),
        reason="register corrected location",
    )
    correction_evidence = fresh_evidence(
        "correction", source_evidence_id, FIRST_COMMIT + timedelta(days=1)
    )
    corrected_id = f"{domain}:claim:corrected"

    def revised_claim(
        name: str, evidence: RecordEvidence, target: str, interval: ExactInterval
    ) -> RecordClaim:
        record = first.model_copy(
            update={
                "claim_id": name,
                "object": EntityReference(kind="entity", entity_id=target),
                "source_fingerprint": evidence.evidence.record.source_fingerprint,
                "evidence_ids": (evidence.evidence.record.evidence_id,),
                "valid_time": KnownValidity(kind="known", start=interval.start, end=interval.end),
            }
        )
        return RecordClaim(
            type="claim_recorded",
            ontology_version=version,
            claim=TemporalClaim(
                observation=source_claim.model_copy(update={"record": record}),
                source_times=evidence.source_times,
            ),
            reason="record later source assertion without replacing its predecessor's event",
        )

    correction = _transaction(
        domain,
        "correction",
        correction_evidence,
        location,
        revised_claim(
            corrected_id,
            correction_evidence,
            extra_id,
            ExactInterval(start=START + timedelta(days=4), end=END),
        ),
        CorrectClaim(
            type="claim_corrected",
            ontology_version=version,
            previous_id=first.claim_id,
            replacement_id=corrected_id,
            reason="source corrected an earlier applicable report",
        ),
    )
    review = _transaction(
        domain,
        "review",
        ChangeStatus(
            type="epistemic_status_changed",
            ontology_version=version,
            claim_id=corrected_id,
            status="disputed",
            reason="authorized fixture review",
        ),
        RecordDisagreement(
            type="disagreement_recorded",
            ontology_version=version,
            left_id=corrected_id,
            right_id=independent.record.claim_id,
            policy_id="fixture:single-location-comparison",
            reason="fixture policy marked these competing location values",
        ),
    )
    superseding_id = f"{domain}:claim:superseding"
    scope = ExactInterval(start=START + timedelta(days=15), end=START + timedelta(days=18))
    extra_evidence = fresh_evidence(
        "supersession",
        correction_evidence.evidence.record.evidence_id,
        FIRST_COMMIT + timedelta(days=3),
    )
    original_object = first.object
    if not isinstance(original_object, EntityReference):
        raise ValueError("temporal scenario requires an entity-valued fixture claim")
    supersession = _transaction(
        domain,
        "supersession",
        extra_evidence,
        revised_claim(superseding_id, extra_evidence, original_object.entity_id, scope),
        SupersedeClaim(
            type="claim_superseded",
            ontology_version=version,
            previous_id=corrected_id,
            replacement_id=superseding_id,
            scope=scope,
            reason="new source report replaces only the stated validity window",
        ),
    )
    next_version = ontology.definition.model_copy(
        update={"version": ontology.namespace + "temporal-v-next"}
    )
    retraction = _transaction(
        domain,
        "retraction",
        RetractClaim(
            type="claim_retracted",
            ontology_version=version,
            claim_id=corrected_id,
            reason="source withdrew its remaining corrected assertion",
        ),
        RegisterOntology(
            type="ontology_registered",
            ontology=ontology.model_copy(update={"definition": next_version}),
            reason="catalog a separate version without activating it",
        ),
    )
    return Scenario(
        domain,
        ontology,
        batch,
        initial,
        correction,
        review,
        supersession,
        retraction,
        first.claim_id,
        independent.record.claim_id,
        corrected_id,
        superseding_id,
    )


def record(store: TemporalStore, token: object, transaction: TemporalTransaction) -> None:
    store.commit(canonical_json(transaction), actor_id=ACTOR, write_token=token)

"""Opt-in V3 transaction, history, query and comparison contracts."""

from typing import Annotated, ClassVar, Literal, Self

from pydantic import Field, model_validator

from aion.contracts.base import SHA256, Model, RecordId, SemanticId, Text, Timestamp, WireModel
from aion.contracts.knowledge import EpistemicStatus
from aion.cortex.contracts import ClaimInput, CortexOntology, EntityInput, EvidenceInput
from aion.cortex.limits import MAX_REFERENCE_IDS, check_size

from .limits import MAX_COMMITS, MAX_LOG_BYTES, MAX_OPERATIONS, MAX_REQUEST_BYTES, MAX_VIEW_BYTES
from .time import ExactInterval, Validity, from_legacy, to_legacy

Sequence = Annotated[int, Field(ge=1)]
Cutoff = Annotated[int, Field(ge=0)]
RevisionKind = Literal["corrected", "superseded", "retracted"]
UnknownMode = Literal["exclude", "include", "only"]


class TemporalContract(WireModel):
    schema_version: Literal["3.0"]
    max_wire_bytes: ClassVar[int] = MAX_REQUEST_BYTES

    @classmethod
    def from_json(cls, data: str | bytes) -> Self:
        check_size(data, cls.max_wire_bytes)
        return super().from_json(data)


class SourceTimes(Model):
    published_at: Timestamp | None = None
    modified_at: Timestamp | None = None
    retrieved_at: Timestamp | None = None


class TemporalClaim(Model):
    observation: ClaimInput
    source_times: SourceTimes = Field(default_factory=SourceTimes)
    validity: Validity | None = None

    @model_validator(mode="after")
    def consistent_observation(self) -> Self:
        record = self.observation.record
        if self.validity is not None and to_legacy(self.validity) != record.valid_time:
            raise ValueError(
                "v3 validity must preserve the nested v1 representation where expressible"
            )
        if any(
            len(ids) > MAX_REFERENCE_IDS
            for ids in (
                record.evidence_ids,
                record.derivation_ids,
                record.contradiction_ids,
            )
        ):
            raise ValueError(f"claim reference lists are limited to {MAX_REFERENCE_IDS} IDs")
        return self

    def effective_validity(self) -> Validity:
        return (
            self.validity
            if self.validity is not None
            else from_legacy(self.observation.record.valid_time)
        )


class RegisterOntology(Model):
    type: Literal["ontology_registered"]
    ontology: CortexOntology
    reason: Text


class VersionedOperation(Model):
    ontology_version: SemanticId
    reason: Text


class RecordEvidence(VersionedOperation):
    type: Literal["evidence_recorded", "evidence_revised"]
    evidence: EvidenceInput
    source_times: SourceTimes = Field(default_factory=SourceTimes)
    previous_id: RecordId | None = None

    @model_validator(mode="after")
    def predecessor(self) -> Self:
        if (self.type == "evidence_revised") != (self.previous_id is not None):
            raise ValueError("an evidence revision requires exactly one previous evidence ID")
        return self


class RegisterEntity(VersionedOperation):
    type: Literal["entity_registered"]
    entity: EntityInput


class RecordClaim(VersionedOperation):
    type: Literal["claim_recorded"]
    claim: TemporalClaim


class CorrectClaim(VersionedOperation):
    type: Literal["claim_corrected"]
    previous_id: RecordId
    replacement_id: RecordId


class SupersedeClaim(VersionedOperation):
    type: Literal["claim_superseded"]
    previous_id: RecordId
    replacement_id: RecordId
    scope: ExactInterval


class RetractClaim(VersionedOperation):
    type: Literal["claim_retracted"]
    claim_id: RecordId


class ChangeStatus(VersionedOperation):
    type: Literal["epistemic_status_changed"]
    claim_id: RecordId
    status: Literal["accepted", "disputed"]


class RecordDisagreement(VersionedOperation):
    type: Literal["disagreement_recorded"]
    left_id: RecordId
    right_id: RecordId
    policy_id: RecordId


Operation = Annotated[
    RegisterOntology
    | RecordEvidence
    | RegisterEntity
    | RecordClaim
    | CorrectClaim
    | SupersedeClaim
    | RetractClaim
    | ChangeStatus
    | RecordDisagreement,
    Field(discriminator="type"),
]


class TemporalTransaction(TemporalContract):
    request_id: RecordId
    operations: Annotated[tuple[Operation, ...], Field(min_length=1, max_length=MAX_OPERATIONS)]


class KnowledgeEvent(Model):
    event_id: RecordId
    ordinal: Annotated[int, Field(ge=0)]
    ontology_version: SemanticId
    affected_ids: tuple[str, ...]
    evidence_ids: tuple[RecordId, ...] = ()
    previous_status: EpistemicStatus | None = None
    operation: Operation


class Commit(Model):
    request_id: RecordId
    actor_id: RecordId
    sequence: Sequence
    attempted_at: Timestamp
    committed_at: Timestamp
    events: Annotated[tuple[KnowledgeEvent, ...], Field(min_length=1, max_length=MAX_OPERATIONS)]


class EventLog(TemporalContract):
    max_wire_bytes: ClassVar[int] = MAX_LOG_BYTES
    domain_id: RecordId
    commits: Annotated[tuple[Commit, ...], Field(max_length=MAX_COMMITS)]
    content_sha256: SHA256


class TemporalQuery(TemporalContract):
    known_at: Timestamp | None = None
    through_sequence: Cutoff | None = None
    valid_at: Timestamp | None = None
    unknown_mode: UnknownMode = "exclude"
    ontology_version: SemanticId | None = None

    @model_validator(mode="after")
    def meaningful_filter(self) -> Self:
        if self.valid_at is None and self.unknown_mode != "exclude":
            raise ValueError("unknown_mode requires a valid_at filter")
        return self


class OntologyState(Model):
    ontology_version: SemanticId
    fingerprint: SHA256


class EntityState(Model):
    ontology_version: SemanticId
    entity: EntityInput


class EvidenceState(Model):
    ontology_version: SemanticId
    evidence: EvidenceInput
    source_times: SourceTimes
    previous_id: RecordId | None = None


class ClaimState(Model):
    ontology_version: SemanticId
    claim: TemporalClaim
    epistemic_status: EpistemicStatus
    # None denotes unknown boundaries. An empty tuple denotes an exhausted exact interval.
    remaining: tuple[ExactInterval, ...] | None


class DisagreementState(Model):
    ontology_version: SemanticId
    left_id: RecordId
    right_id: RecordId
    policy_id: RecordId
    event_id: RecordId


class KnowledgeSnapshot(TemporalContract):
    max_wire_bytes: ClassVar[int] = MAX_VIEW_BYTES
    domain_id: RecordId
    through_sequence: Cutoff
    query: TemporalQuery
    fingerprint: SHA256
    ontologies: tuple[OntologyState, ...]
    entities: tuple[EntityState, ...]
    evidence: tuple[EvidenceState, ...]
    claims: tuple[ClaimState, ...]
    disagreements: tuple[DisagreementState, ...]


class HistoryEntry(Model):
    sequence: Sequence
    committed_at: Timestamp
    actor_id: RecordId
    event: KnowledgeEvent


class EvidenceChange(Model):
    event_id: RecordId
    ontology_version: SemanticId
    previous_claim_id: RecordId
    replacement_claim_id: RecordId
    before: tuple[RecordId, ...]
    after: tuple[RecordId, ...]


class ClaimKey(Model):
    ontology_version: SemanticId
    claim_id: RecordId


class KnowledgeDiff(TemporalContract):
    max_wire_bytes: ClassVar[int] = MAX_VIEW_BYTES
    domain_id: RecordId
    before_sequence: Cutoff
    after_sequence: Cutoff
    before_fingerprint: SHA256
    after_fingerprint: SHA256
    added_visible: tuple[ClaimKey, ...]
    removed_visible: tuple[ClaimKey, ...]
    changes: tuple[HistoryEntry, ...]
    supporting_evidence_changes: tuple[EvidenceChange, ...]

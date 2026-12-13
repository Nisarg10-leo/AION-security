"""Opt-in PLASTICITY interchange models."""

from typing import Annotated, ClassVar, Literal, Self

from pydantic import Field, model_validator

from aion.contracts import ClaimRecord
from aion.contracts.base import SHA256, Model, RecordId, SemanticId, Text, Timestamp, WireModel
from aion.contracts.knowledge import ClaimObject, Datatype, SourceFingerprint, ValidTime
from aion.cortex.contracts import EntityInput
from aion.cortex.limits import check_size
from aion.mnemosyne.contracts import Cutoff, SourceTimes, TemporalClaim, TemporalQuery
from aion.mnemosyne.time import Validity, to_legacy
from aion.synapse.contracts import Fact, RulePin

OpLimit = 32
GapState = Literal[
    "NO_GAP",
    "MAPPING_ERROR",
    "MISSING_INFORMATION",
    "AMBIGUOUS",
    "UNSUPPORTED_ASSERTION",
    "SUSPECTED_SCHEMA_GAP",
    "SUPPORTED_SCHEMA_GAP",
]


class PlasticityContract(WireModel):
    schema_version: Literal["5.0"]
    max_wire_bytes: ClassVar[int] = 512 * 1024

    @classmethod
    def from_json(cls, data: str | bytes) -> Self:
        check_size(data, cls.max_wire_bytes)
        return super().from_json(data)


class Category(Model):
    kind: Literal["category"]
    entity_id: RecordId
    parent_type: SemanticId | None = None


class Binary(Model):
    kind: Literal["binary"]
    subject_id: RecordId
    object: ClaimObject


class Qualified(Model):
    kind: Literal["qualified"]
    subject_id: RecordId
    object: ClaimObject
    qualifier: ClaimObject


class Missing(Model):
    kind: Literal["missing"]
    field: Text


Requirement = Annotated[Category | Binary | Qualified | Missing, Field(discriminator="kind")]


class Observation(Model):
    observation_id: RecordId
    semantic_key: RecordId
    requirement: Requirement
    original_term: SemanticId | None = None
    original_description: Text | None = None
    source_id: RecordId
    source_record_id: RecordId
    source_fingerprint: SourceFingerprint
    source_times: SourceTimes = Field(default_factory=SourceTimes)
    recorded_at: Timestamp
    valid_time: ValidTime
    validity: Validity | None = None
    evidence_ids: Annotated[tuple[RecordId, ...], Field(max_length=24)]
    extraction_method: Text
    epistemic_status: Literal[
        "reported", "hypothetical", "derived", "retracted", "disputed", "accepted"
    ] = "reported"

    @model_validator(mode="after")
    def unique_evidence(self) -> Self:
        if self.validity is not None and to_legacy(self.validity) != self.valid_time:
            raise ValueError("explicit validity disagrees with the legacy validity projection")
        if len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise ValueError("observation evidence IDs must be unique")
        return self


class DevelopmentQuestion(Model):
    question_id: RecordId
    observation: Observation


class NegativeAssertion(Model):
    check_id: RecordId
    claim: ClaimRecord
    expected_code: Literal["invalid_domain_range", "max_cardinality"] = "invalid_domain_range"


class AdaptationRequest(PlasticityContract):
    observations: Annotated[tuple[Observation, ...], Field(min_length=1, max_length=32)]
    questions: Annotated[tuple[DevelopmentQuestion, ...], Field(max_length=32)] = ()
    negative_assertions: Annotated[tuple[NegativeAssertion, ...], Field(max_length=12)] = ()
    unsupported_conclusions: Annotated[tuple[Fact, ...], Field(max_length=24)] = ()

    @model_validator(mode="after")
    def unique_inputs(self) -> Self:
        ids = [item.observation_id for item in self.observations]
        ids.extend(item.observation.observation_id for item in self.questions)
        if len(ids) != len(set(ids)):
            raise ValueError("development question observations must have separate identities")
        for group in (
            [q.question_id for q in self.questions],
            [n.check_id for n in self.negative_assertions],
        ):
            if len(group) != len(set(group)):
                raise ValueError("development case IDs must be unique")
        return self


class ClassMapping(Model):
    kind: Literal["category"]
    type_id: SemanticId


class PredicateMapping(Model):
    kind: Literal["binary"]
    predicate_id: SemanticId


class QualifiedMapping(Model):
    kind: Literal["qualified"]
    type_id: SemanticId
    subject_role: SemanticId
    object_role: SemanticId
    qualifier_role: SemanticId


Representation = Annotated[
    ClassMapping | PredicateMapping | QualifiedMapping, Field(discriminator="kind")
]


class SemanticMapping(Model):
    semantic_key: RecordId
    representation: Representation


class GapAssessment(PlasticityContract):
    gap_id: RecordId
    base_version: SemanticId
    base_fingerprint: SHA256
    snapshot_fingerprint: SHA256
    observation: Observation
    mappings: tuple[Representation, ...] = ()
    failed_requirements: tuple[Text, ...] = ()
    competency_questions: tuple[RecordId, ...] = ()
    alternatives: tuple[Text, ...] = ()
    affected_ids: tuple[str, ...] = ()
    state: GapState
    next_action: Text


class AddClass(Model):
    op: Literal["add_class"]
    type_id: SemanticId


class AddSubclass(Model):
    op: Literal["add_subclass"]
    type_id: SemanticId
    parent: SemanticId


class AddObjectProperty(Model):
    op: Literal["add_object_property"]
    predicate_id: SemanticId
    domain: SemanticId
    range: SemanticId


class AddDatatypeProperty(Model):
    op: Literal["add_datatype_property"]
    predicate_id: SemanticId
    domain: SemanticId
    range: Datatype


class AddConstraint(Model):
    op: Literal["add_constraint"]
    class_id: SemanticId
    predicate_id: SemanticId
    minimum: Annotated[int, Field(ge=0, le=256)]
    maximum: Annotated[int, Field(ge=0, le=256)]


Operation = Annotated[
    AddClass | AddSubclass | AddObjectProperty | AddDatatypeProperty | AddConstraint,
    Field(discriminator="op"),
]


class Proposal(Model):
    operations: Annotated[tuple[Operation, ...], Field(max_length=OpLimit)]
    mappings: Annotated[tuple[SemanticMapping, ...], Field(max_length=32)] = ()


class CandidateSet(PlasticityContract):
    proposals: Annotated[tuple[Proposal, ...], Field(max_length=64)]
    incomplete: bool = False
    reason: Text | None = None


class Reinterpretation(Model):
    observation: Observation
    representation: Representation
    entity_ids: tuple[RecordId, ...]
    claim_ids: tuple[RecordId, ...]
    claims: tuple[TemporalClaim, ...]
    entities: tuple[EntityInput, ...]
    scope: Literal["experimental_only"] = "experimental_only"


class CandidateEvaluation(Model):
    candidate_id: RecordId
    proposal: Proposal
    candidate_fingerprint: SHA256 | None = None
    candidate_version: SemanticId | None = None
    gates_failed: tuple[Text, ...] = ()
    observation_ids: tuple[RecordId, ...] = ()
    competency_ids: tuple[RecordId, ...] = ()
    reinterpretations: tuple[Reinterpretation, ...] = ()
    preserved_assertions: int = 0
    preserved_negative_assertions: int = 0
    preserved_unsupported_conclusions: int = 0
    preserved_conclusions: int = 0
    unexpected_conclusions: int = 0
    lost_conclusions: int = 0
    proof_graph_preserved: bool = False
    added_definitions: tuple[Text, ...] = ()
    added_classes: int = 0
    added_properties: int = 0
    provenance_preserved: int = 0
    candidate_rule_pin: RulePin | None = None
    supplemental_rule_ids: tuple[RecordId, ...] = ()
    supplemental_pin: RulePin | None = None
    supplemental_new_conclusions: int = 0
    supplemental_status: Literal["NOT_REQUESTED", "COMPLETE", "INCOMPLETE"] = "NOT_REQUESTED"


class AdaptationReport(PlasticityContract):
    max_wire_bytes: ClassVar[int] = 16 * 1024 * 1024
    base_version: SemanticId
    base_fingerprint: SHA256
    snapshot_fingerprint: SHA256
    through_sequence: Cutoff
    query: TemporalQuery
    original_rule_pin: RulePin
    assessments: tuple[GapAssessment, ...]
    ranked: tuple[CandidateEvaluation, ...]
    recommendation: RecordId
    isolated: bool
    incomplete: bool
    redundant_candidates: int
    unresolved_observations: tuple[RecordId, ...]

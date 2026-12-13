"""V2 envelopes. Nested GENESIS record contracts retain their v1 wire format."""

from typing import Annotated, ClassVar, Literal, Self

from pydantic import Field, JsonValue, field_validator, model_validator

from aion.contracts import (
    ClaimRecord,
    DomainAdapterManifest,
    EntityRecord,
    EvidenceRecord,
    OntologyDefinition,
)
from aion.contracts.base import SHA256, Model, RecordId, ScalarText, SemanticId, Text, WireModel

from .limits import (
    MAX_BATCH_RECORDS,
    MAX_DECLARATIONS,
    MAX_JSON_BYTES,
    MAX_REFERENCE_IDS,
    check_size,
)

Verification = Literal["verified", "unverified", "failed", "not_applicable"]
Outcome = Literal["VALIDATED", "QUARANTINED", "REJECTED"]
Target = Literal["adapter", "ontology", "evidence", "entity", "claim", "batch"]
Rule = Literal[
    "contract", "identity", "version", "references", "semantics", "constraints", "evidence"
]
Code = Literal[
    "invalid_contract",
    "input_limit",
    "unauthorized",
    "file_error",
    "namespace_collision",
    "invalid_ontology",
    "ontology_version_mismatch",
    "identity_conflict",
    "disallowed_status",
    "closed_transaction_time",
    "source_fingerprint_conflict",
    "unknown_entity_type",
    "unknown_predicate",
    "invalid_domain_range",
    "missing_required_property",
    "unresolved_entity",
    "unresolved_claim",
    "unresolved_evidence",
    "unsupported_evidence",
    "digest_mismatch",
    "ambiguous_mapping",
    "suspected_representation_gap",
    "protected_constraint",
    "unsupported_construct",
    "max_cardinality",
    "disjoint_classes",
]


class CortexContract(WireModel):
    # Independent wire revision. All existing v1 top-level models are left untouched.
    schema_version: Literal["2.0"]
    max_wire_bytes: ClassVar[int] = MAX_JSON_BYTES

    @classmethod
    def from_json(cls, data: str | bytes) -> Self:
        check_size(data, cls.max_wire_bytes)
        return super().from_json(data)


class Subclass(Model):
    child: SemanticId
    parent: SemanticId


class Disjoint(Model):
    left: SemanticId
    right: SemanticId

    @model_validator(mode="after")
    def normalized(self) -> Self:
        if self.left >= self.right:
            raise ValueError("disjoint pairs require distinct IRIs in lexical order")
        return self


class Cardinality(Model):
    class_id: SemanticId
    predicate_id: SemanticId
    minimum: Annotated[int, Field(ge=0, le=MAX_BATCH_RECORDS)] | None = None
    maximum: Annotated[int, Field(ge=0, le=MAX_BATCH_RECORDS)] | None = None

    @model_validator(mode="after")
    def coherent_bounds(self) -> Self:
        if self.minimum is None and self.maximum is None:
            raise ValueError("cardinality needs minCount, maxCount or both")
        if self.minimum is not None and self.maximum is not None and self.minimum > self.maximum:
            raise ValueError("minimum exceeds maximum")
        return self


class CortexOntology(CortexContract):
    namespace: SemanticId
    definition: OntologyDefinition
    subclasses: Annotated[tuple[Subclass, ...], Field(max_length=MAX_DECLARATIONS)] = ()
    disjoint_classes: Annotated[tuple[Disjoint, ...], Field(max_length=MAX_DECLARATIONS)] = ()
    cardinalities: Annotated[tuple[Cardinality, ...], Field(max_length=MAX_DECLARATIONS)] = ()
    protected_ids: Annotated[tuple[SemanticId, ...], Field(max_length=MAX_DECLARATIONS)] = ()

    @field_validator("subclasses")
    @classmethod
    def sort_subclasses(cls, value: tuple[Subclass, ...]) -> tuple[Subclass, ...]:
        return tuple(sorted(value, key=lambda x: (x.child, x.parent)))

    @field_validator("disjoint_classes")
    @classmethod
    def sort_disjoint(cls, value: tuple[Disjoint, ...]) -> tuple[Disjoint, ...]:
        return tuple(sorted(value, key=lambda x: (x.left, x.right)))

    @field_validator("cardinalities")
    @classmethod
    def sort_cardinalities(cls, value: tuple[Cardinality, ...]) -> tuple[Cardinality, ...]:
        return tuple(sorted(value, key=lambda x: (x.class_id, x.predicate_id)))

    @field_validator("protected_ids")
    @classmethod
    def sort_protected(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted(value))


class AdapterManifest(CortexContract):
    domain_id: RecordId
    namespace: SemanticId
    provenance: DomainAdapterManifest
    protected_ids: Annotated[tuple[SemanticId, ...], Field(max_length=MAX_DECLARATIONS)] = ()
    required_cardinalities: Annotated[
        tuple[Cardinality, ...], Field(max_length=MAX_DECLARATIONS)
    ] = ()

    @model_validator(mode="after")
    def unique_required_paths(self) -> Self:
        keys = {(entry.class_id, entry.predicate_id) for entry in self.required_cardinalities}
        if len(keys) != len(self.required_cardinalities):
            raise ValueError("the manifest promises multiple cardinalities for one shape path")
        return self


class EvidenceInput(Model):
    record: EvidenceRecord
    kind: Literal["observed", "inference"] = "observed"
    content: ScalarText | None = None
    metadata: dict[str, JsonValue] = Field(default_factory=dict)


class EntityInput(Model):
    record: EntityRecord
    additional_types: Annotated[tuple[SemanticId, ...], Field(max_length=32)] = ()


class ClaimInput(Model):
    record: ClaimRecord
    metadata: dict[str, JsonValue] = Field(default_factory=dict)


class IngestionBatch(CortexContract):
    ontology_version: SemanticId
    evidence: Annotated[tuple[EvidenceInput, ...], Field(max_length=MAX_BATCH_RECORDS)] = ()
    entities: Annotated[tuple[EntityInput, ...], Field(max_length=MAX_BATCH_RECORDS)] = ()
    claims: Annotated[tuple[ClaimInput, ...], Field(max_length=MAX_BATCH_RECORDS)] = ()

    @model_validator(mode="after")
    def bounded_total(self) -> Self:
        count = len(self.evidence) + len(self.entities) + len(self.claims)
        if count < 1 or count > MAX_BATCH_RECORDS:
            raise ValueError(f"a batch requires 1–{MAX_BATCH_RECORDS} records")
        for item in self.claims:
            claim = item.record
            if any(
                len(ids) > MAX_REFERENCE_IDS
                for ids in (claim.evidence_ids, claim.derivation_ids, claim.contradiction_ids)
            ):
                raise ValueError(f"a claim allows up to {MAX_REFERENCE_IDS} IDs per reference list")
        return self


class EvidenceVerification(Model):
    evidence_id: RecordId
    reference: Verification
    integrity: Verification
    authenticity: Literal["unverified"] = "unverified"
    semantic_support: Literal["unverified"] = "unverified"


class CortexDiagnostic(Model):
    code: Code
    target: Target
    record_id: RecordId | None = None
    ontology_version: SemanticId | None = None
    evidence_ids: tuple[RecordId, ...] = ()
    concept_id: SemanticId | None = None
    path: tuple[str | int, ...] = ()
    message: Text
    severity: Literal["error", "warning"]
    handling: Text
    consider_extension: bool = False


class RuleResult(Model):
    rule: Rule
    target: Target
    record_id: RecordId | None = None
    status: Literal["passed", "failed", "not_evaluated"]
    reason: Text | None = None


class ClaimEvidenceDependencies(Model):
    claim_id: RecordId
    evidence_ids: tuple[RecordId, ...]


class ValidationDecision(CortexContract):
    max_wire_bytes: ClassVar[int] = 8 * 1024 * 1024
    outcome: Outcome
    domain_id: RecordId | None = None
    ontology_version: SemanticId | None = None
    ontology_fingerprint: SHA256 | None = None
    rules: tuple[RuleResult, ...] = ()
    diagnostics: tuple[CortexDiagnostic, ...] = ()
    evidence: tuple[EvidenceVerification, ...] = ()
    claim_evidence: tuple[ClaimEvidenceDependencies, ...] = ()
    diagnostics_truncated: bool = False

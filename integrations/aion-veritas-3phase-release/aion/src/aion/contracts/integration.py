"""Validation and subsystem exchange contracts."""

from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from .base import SHA256, Contract, Model, RecordId, SemanticId, Text

DiagnosticCode = Literal[
    "invalid_payload",
    "unknown_entity_type",
    "unknown_predicate",
    "missing_entity",
    "missing_evidence",
    "missing_claim",
    "wrong_concept_kind",
    "wrong_subject_type",
    "wrong_object_type",
    "wrong_object_kind",
    "wrong_datatype",
    "ontology_version_mismatch",
    "identity_conflict",
    "disallowed_claim_status",
    "closed_transaction_time",
    "unauthorized_mutation",
    "untrusted_mutation_status",
    "invalid_candidate_version",
    "invalid_candidate",
    "protected_invariant",
    "affected_concepts_mismatch",
    "candidate_regression",
]


class Diagnostic(Model):
    code: DiagnosticCode
    path: tuple[str | int, ...]
    message: Text
    concept_id: SemanticId | None = None


class ValidationResult(Contract):
    target: Literal["entity", "evidence", "claim", "mutation"]
    record_id: RecordId | None = None
    outcome: Literal["valid", "invalid", "representation_gap"]
    diagnostics: tuple[Diagnostic, ...] = ()

    @model_validator(mode="after")
    def consistent_outcome(self) -> Self:
        if (self.outcome == "valid") == bool(self.diagnostics):
            raise ValueError("only non-valid results carry diagnostics")
        gaps = {"unknown_entity_type", "unknown_predicate"}
        if self.outcome == "representation_gap" and any(
            item.code not in gaps or item.concept_id is None for item in self.diagnostics
        ):
            raise ValueError("representation gaps require an unknown concept identifier")
        return self


class DomainAdapterManifest(Contract):
    adapter_id: RecordId
    adapter_version: Text
    ontology_id: SemanticId
    ontology_version: SemanticId
    format: Literal["turtle"]
    ontology_sha256: SHA256
    synthetic: bool


class StructuredTask(Contract):
    task_id: RecordId
    ontology_version: SemanticId
    question: Text
    entity_ids: tuple[RecordId, ...]
    max_claims: Annotated[int, Field(gt=0)]
    context_token_budget: Annotated[int, Field(gt=0)]


class ReasoningResult(Contract):
    task_id: RecordId
    ontology_version: SemanticId
    outcome: Literal["answered", "abstained"]
    answer: Text | None = None
    claim_ids: tuple[RecordId, ...] = ()
    evidence_ids: tuple[RecordId, ...] = ()
    abstention_reason: Text | None = None

    @model_validator(mode="after")
    def coherent_result(self) -> Self:
        if self.outcome == "answered":
            if (
                not self.answer
                or not self.claim_ids
                or not self.evidence_ids
                or self.abstention_reason
            ):
                raise ValueError("answered tasks require an answer and claim/evidence citations")
        elif not self.abstention_reason or self.answer is not None:
            raise ValueError("abstained tasks require a reason and an empty answer")
        return self

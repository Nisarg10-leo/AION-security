"""Entities, source evidence, and epistemic and temporal claim fields."""

import re
from typing import Annotated, Literal, Self

from pydantic import Field, field_validator, model_validator

from .base import SHA256, Contract, Model, RecordId, ScalarText, SemanticId, Text, Timestamp

Datatype = Literal[
    "http://www.w3.org/2001/XMLSchema#string",
    "http://www.w3.org/2001/XMLSchema#boolean",
    "http://www.w3.org/2001/XMLSchema#integer",
]
DATATYPES = (
    "http://www.w3.org/2001/XMLSchema#string",
    "http://www.w3.org/2001/XMLSchema#boolean",
    "http://www.w3.org/2001/XMLSchema#integer",
)
EpistemicStatus = Literal[
    "reported", "accepted", "disputed", "retracted", "derived", "hypothetical"
]


class SourceFingerprint(Model):
    snapshot_id: RecordId | None = None
    content_sha256: SHA256 | None = None

    @model_validator(mode="after")
    def has_fingerprint(self) -> Self:
        if self.snapshot_id is None and self.content_sha256 is None:
            raise ValueError("source attribution requires a snapshot ID or content SHA-256")
        return self


class EntityRecord(Contract):
    entity_id: RecordId
    type_id: SemanticId
    label: Text | None = None


class EvidenceRecord(Contract):
    evidence_id: RecordId
    source_id: RecordId
    source_record_id: RecordId
    source_fingerprint: SourceFingerprint
    locator: Text | None = None
    excerpt: Text | None = None


class EntityReference(Model):
    kind: Literal["entity"]
    entity_id: RecordId


class TypedLiteral(Model):
    kind: Literal["literal"]
    datatype: Datatype
    value: ScalarText

    @model_validator(mode="after")
    def canonical_lexical_form(self) -> Self:
        if self.datatype == DATATYPES[1] and self.value not in {"true", "false"}:
            raise ValueError("boolean literals use true or false")
        if self.datatype == DATATYPES[2] and not re.fullmatch(r"0|-?[1-9][0-9]*", self.value):
            raise ValueError("integer literals use canonical base-ten notation")
        return self


ClaimObject = Annotated[EntityReference | TypedLiteral, Field(discriminator="kind")]


class UnknownValidity(Model):
    kind: Literal["unknown"]


class KnownValidity(Model):
    kind: Literal["known"]
    start: Timestamp | None
    end: Timestamp | None

    @model_validator(mode="after")
    def valid_interval(self) -> Self:
        if self.start is None and self.end is None:
            raise ValueError("known validity requires at least one boundary")
        if self.start is not None and self.end is not None and self.end <= self.start:
            raise ValueError("valid-time end must follow start")
        return self


ValidTime = Annotated[KnownValidity | UnknownValidity, Field(discriminator="kind")]


class TransactionTime(Model):
    recorded_at: Timestamp
    superseded_at: Timestamp | None = None

    @model_validator(mode="after")
    def valid_interval(self) -> Self:
        if self.superseded_at is not None and self.superseded_at <= self.recorded_at:
            raise ValueError("transaction-time end must follow start")
        return self


class ClaimRecord(Contract):
    claim_id: RecordId
    subject_id: RecordId
    predicate_id: SemanticId
    object: ClaimObject
    source_id: RecordId
    source_record_id: RecordId
    source_fingerprint: SourceFingerprint
    evidence_ids: Annotated[tuple[RecordId, ...], Field(min_length=1)]
    extraction_method: Text
    epistemic_status: EpistemicStatus
    valid_time: ValidTime
    transaction_time: TransactionTime
    ontology_version: SemanticId
    derivation_ids: tuple[RecordId, ...] = ()
    contradiction_ids: tuple[RecordId, ...] = ()

    @field_validator("evidence_ids", "derivation_ids", "contradiction_ids")
    @classmethod
    def unique_ids(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(values) != len(set(values)):
            raise ValueError("reference IDs must be unique within the list")
        return values

    @model_validator(mode="after")
    def consistent_references(self) -> Self:
        if self.epistemic_status == "derived" and not self.derivation_ids:
            raise ValueError("derived claims require premise claim IDs")
        if self.claim_id in self.derivation_ids or self.claim_id in self.contradiction_ids:
            raise ValueError("claims cannot reference themselves")
        return self

"""Portable ontology declarations and additive proposal contracts."""

from typing import Annotated, Literal, Self

from pydantic import Field, field_validator, model_validator

from .base import Contract, Model, RecordId, SemanticId, Text
from .knowledge import DATATYPES, Datatype

RESERVED_NAMESPACES = (
    "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
    "http://www.w3.org/2000/01/rdf-schema#",
    "http://www.w3.org/2001/XMLSchema#",
    "http://www.w3.org/2002/07/owl#",
    "http://www.w3.org/ns/shacl#",
)


class EntityType(Model):
    type_id: SemanticId


class ObjectPredicate(Model):
    kind: Literal["object"]
    predicate_id: SemanticId
    domain: SemanticId
    range: SemanticId


class LiteralPredicate(Model):
    kind: Literal["datatype"]
    predicate_id: SemanticId
    domain: SemanticId
    range: Datatype


Predicate = Annotated[ObjectPredicate | LiteralPredicate, Field(discriminator="kind")]


class OntologyDefinition(Contract):
    ontology_id: SemanticId
    version: SemanticId
    entity_types: Annotated[tuple[EntityType, ...], Field(min_length=1)]
    predicates: tuple[Predicate, ...]

    @field_validator("entity_types")
    @classmethod
    def order_types(cls, values: tuple[EntityType, ...]) -> tuple[EntityType, ...]:
        return tuple(sorted(values, key=lambda item: item.type_id))

    @field_validator("predicates")
    @classmethod
    def order_predicates(cls, values: tuple[Predicate, ...]) -> tuple[Predicate, ...]:
        return tuple(sorted(values, key=lambda item: item.predicate_id))

    @model_validator(mode="after")
    def coherent_vocabulary(self) -> Self:
        types = {item.type_id for item in self.entity_types}
        predicate_ids = {item.predicate_id for item in self.predicates}
        if len(types) != len(self.entity_types) or len(predicate_ids) != len(self.predicates):
            raise ValueError("semantic declarations must be unique")
        metadata_ids = {self.ontology_id, self.version}
        if (
            len(metadata_ids) != 2
            or types & predicate_ids
            or (types | predicate_ids) & metadata_ids
        ):
            raise ValueError("ontology, version, class and predicate identifiers must be distinct")
        if any(
            value.startswith(RESERVED_NAMESPACES) for value in types | predicate_ids | metadata_ids
        ):
            raise ValueError("the core vocabulary cannot be redeclared")
        for predicate in self.predicates:
            if predicate.domain not in types:
                raise ValueError(f"{predicate.predicate_id}: undeclared domain {predicate.domain}")
            if isinstance(predicate, ObjectPredicate) and predicate.range not in types:
                raise ValueError(f"{predicate.predicate_id}: undeclared range {predicate.range}")
            if isinstance(predicate, LiteralPredicate) and predicate.range not in DATATYPES:
                raise ValueError(
                    f"{predicate.predicate_id}: unsupported datatype {predicate.range}"
                )
        return self


class AddEntityType(Model):
    op: Literal["add_entity_type"]
    entity_type: EntityType


class AddPredicate(Model):
    op: Literal["add_predicate"]
    predicate: Predicate


MutationOperation = Annotated[AddEntityType | AddPredicate, Field(discriminator="op")]


class OntologyMutation(Contract):
    mutation_id: RecordId
    base_version: SemanticId
    proposed_version: SemanticId
    operations: Annotated[tuple[MutationOperation, ...], Field(min_length=1)]
    supporting_evidence_ids: Annotated[tuple[RecordId, ...], Field(min_length=1)]
    gap_explanation: Text
    affected_concepts: Annotated[tuple[SemanticId, ...], Field(min_length=1)]
    validation_status: Literal["pending", "valid", "invalid"]
    approval_status: Literal["pending", "approved", "rejected"]

    @field_validator("supporting_evidence_ids", "affected_concepts")
    @classmethod
    def unique_references(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(values)) != len(values):
            raise ValueError("references must be unique within the list")
        return values

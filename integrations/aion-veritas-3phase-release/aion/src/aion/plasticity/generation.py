"""Generic bounded compositional search over additive ontology operations."""

from dataclasses import dataclass
from hashlib import sha256
from typing import Protocol

from aion.contracts import canonical_json
from aion.contracts.knowledge import ClaimObject, EntityReference
from aion.cortex.registry import OntologyIndex

from .contracts import (
    AddClass,
    AddConstraint,
    AddDatatypeProperty,
    AddObjectProperty,
    AddSubclass,
    Binary,
    CandidateSet,
    Category,
    ClassMapping,
    GapAssessment,
    Operation,
    PredicateMapping,
    Proposal,
    Qualified,
    QualifiedMapping,
    SemanticMapping,
)


@dataclass(frozen=True, slots=True)
class SearchLimits:
    max_candidates: int = 32
    max_operations: int = 24
    max_depth: int = 2

    def __post_init__(self) -> None:
        if not (
            1 <= self.max_candidates <= 64
            and 1 <= self.max_operations <= 32
            and 1 <= self.max_depth <= 2
        ):
            raise ValueError("search limits exceed the supported contract")


@dataclass(frozen=True, slots=True)
class GenerationContext:
    ontology: OntologyIndex
    entity_types: tuple[tuple[str, tuple[str, ...]], ...]
    assessments: tuple[GapAssessment, ...]


class ProposalProvider(Protocol):
    def propose(self, context: GenerationContext) -> bytes: ...


def _iri(namespace: str, key: str, role: str, *signature: str) -> str:
    digest = sha256("\n".join((key, role, *signature)).encode()).hexdigest()
    return f"{namespace}plasticity/{role}/{digest}"


def normalized(proposal: Proposal) -> Proposal:
    return Proposal(
        operations=tuple(sorted(set(proposal.operations), key=canonical_json)),
        mappings=tuple(sorted(set(proposal.mappings), key=canonical_json)),
    )


def candidate_id(base_fingerprint: str, proposal: Proposal) -> str:
    if not proposal.operations:
        return "NO_CHANGE"
    payload = b"\n".join(
        (base_fingerprint.encode(), *(canonical_json(op) for op in normalized(proposal).operations))
    )
    return "candidate:" + sha256(payload).hexdigest()


def _property(
    namespace: str,
    key: str,
    role: str,
    subject: str,
    obj: ClaimObject,
    entities: dict[str, tuple[str, ...]],
    range_type: str | None = None,
) -> AddObjectProperty | AddDatatypeProperty:
    if isinstance(obj, EntityReference):
        range_id = range_type or entities[obj.entity_id][0]
        return AddObjectProperty(
            op="add_object_property",
            predicate_id=_iri(namespace, key, role, subject, range_id),
            domain=subject,
            range=range_id,
        )
    return AddDatatypeProperty(
        op="add_datatype_property",
        predicate_id=_iri(namespace, key, role, subject, obj.datatype),
        domain=subject,
        range=obj.datatype,
    )


def _options(gap: GapAssessment, context: GenerationContext) -> tuple[Proposal, ...]:
    observation = gap.observation
    key = observation.semantic_key
    req = observation.requirement
    ns = context.ontology.ontology.namespace
    types = dict(context.entity_types)
    if isinstance(req, Category):
        type_id = _iri(ns, key, "class", req.parent_type or "")
        new_class = (
            AddClass(op="add_class", type_id=type_id)
            if req.parent_type is None
            else AddSubclass(
                op="add_subclass",
                type_id=type_id,
                parent=req.parent_type,
            )
        )
        return (
            Proposal(
                operations=(new_class,),
                mappings=(
                    SemanticMapping(
                        semantic_key=key,
                        representation=ClassMapping(kind="category", type_id=type_id),
                    ),
                ),
            ),
        )
    if isinstance(req, Binary):
        leaf = types[req.subject_id][0]
        parents = sorted(context.ontology.ancestors[leaf] - {leaf})
        # One typed alternative uses the first ancestor under a fixed lexical order.
        subjects = [leaf, *parents[:1]]
        return tuple(
            Proposal(
                operations=(prop,),
                mappings=(
                    SemanticMapping(
                        semantic_key=key,
                        representation=PredicateMapping(
                            kind="binary", predicate_id=prop.predicate_id
                        ),
                    ),
                ),
            )
            for prop in (_property(ns, key, "relation", typ, req.object, types) for typ in subjects)
        )
    if isinstance(req, Qualified):
        subject = EntityReference(kind="entity", entity_id=req.subject_id)
        components = (subject, req.object, req.qualifier)
        signature = tuple(
            types[value.entity_id][0] if isinstance(value, EntityReference) else value.datatype
            for value in components
        )
        type_id = _iri(ns, key, "qualified", *signature)
        roles = tuple(
            _property(ns, key, role, type_id, value, types)
            for role, value in zip(("subject", "object", "qualifier"), components, strict=True)
        )
        mapping = QualifiedMapping(
            kind="qualified",
            type_id=type_id,
            subject_role=roles[0].predicate_id,
            object_role=roles[1].predicate_id,
            qualifier_role=roles[2].predicate_id,
        )
        maps = (SemanticMapping(semantic_key=key, representation=mapping),)
        minimal = (AddClass(op="add_class", type_id=type_id), *roles)
        guards = tuple(
            AddConstraint(
                op="add_constraint",
                class_id=type_id,
                predicate_id=prop.predicate_id,
                minimum=1,
                maximum=1,
            )
            for prop in roles
        )
        return Proposal(operations=minimal, mappings=maps), Proposal(
            operations=(*minimal, *guards), mappings=maps
        )
    return ()


@dataclass(frozen=True, slots=True)
class DeterministicProvider:
    limits: SearchLimits = SearchLimits()

    def propose(self, context: GenerationContext) -> bytes:
        choices: dict[str, set[Proposal]] = {}
        for gap in context.assessments:
            if gap.state == "SUPPORTED_SCHEMA_GAP":
                choices.setdefault(gap.observation.semantic_key, set()).update(
                    _options(gap, context)
                )
        states: tuple[Proposal, ...] = (Proposal(operations=()),)
        incomplete = False
        for key in sorted(choices):
            extensions = tuple(sorted(choices[key], key=canonical_json))
            produced = set(states)
            for prior in states:
                for option in extensions:
                    ops: tuple[Operation, ...] = tuple(
                        sorted(
                            set((*prior.operations, *option.operations)),
                            key=canonical_json,
                        )
                    )
                    depth = (
                        2
                        if any(
                            isinstance(m.representation, QualifiedMapping) for m in option.mappings
                        )
                        else 1
                    )
                    if len(ops) > self.limits.max_operations or depth > self.limits.max_depth:
                        incomplete = True
                        continue
                    produced.add(
                        normalized(
                            Proposal(operations=ops, mappings=(*prior.mappings, *option.mappings))
                        )
                    )
            ordered = sorted(produced, key=lambda p: (len(p.operations), canonical_json(p)))
            if len(ordered) > self.limits.max_candidates:
                incomplete = True
            states = tuple(ordered[: self.limits.max_candidates])
        return canonical_json(
            CandidateSet(
                schema_version="5.0",
                proposals=states,
                incomplete=incomplete,
                reason="candidate, operation or depth budget exhausted" if incomplete else None,
            )
        )

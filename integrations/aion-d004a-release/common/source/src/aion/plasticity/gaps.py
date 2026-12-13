"""Evidence-gated assessment and explicit semantic mapping reuse."""

from dataclasses import dataclass
from hashlib import sha256

from aion.contracts import canonical_json
from aion.contracts.knowledge import ClaimObject, EntityReference
from aion.cortex.provenance import source_key, verify
from aion.cortex.registry import OntologyIndex
from aion.mnemosyne.store import ReasoningSnapshot

from .contracts import (
    Binary,
    Category,
    ClassMapping,
    GapAssessment,
    GapState,
    Missing,
    Observation,
    PredicateMapping,
    Qualified,
    QualifiedMapping,
    Representation,
    SemanticMapping,
)


def review_key(observation: Observation) -> str:
    """Bind trusted review to the structured intent, not to a proposed operation."""
    return sha256(
        observation.semantic_key.encode() + b"\n" + canonical_json(observation.requirement)
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class AssessmentPolicy:
    mappings: tuple[SemanticMapping, ...] = ()
    reviewed: frozenset[str] = frozenset()
    corrected_terms: frozenset[str] = frozenset()


def types_for(captured: ReasoningSnapshot) -> dict[str, tuple[str, ...]]:
    return {
        item.entity.record.entity_id: (item.entity.record.type_id, *item.entity.additional_types)
        for item in captured.knowledge.entities
    }


def _object_fits(
    obj: ClaimObject, range_id: str, index: OntologyIndex, entities: dict[str, tuple[str, ...]]
) -> bool:
    return (
        range_id in index.types_of(entities.get(obj.entity_id, ()))
        if isinstance(obj, EntityReference)
        else obj.datatype == range_id
    )


def _binary_fits(
    subject_types: frozenset[str],
    obj: ClaimObject,
    predicate_id: str,
    index: OntologyIndex,
    entities: dict[str, tuple[str, ...]],
) -> bool:
    signature = index.predicates.get(predicate_id)
    return (
        signature is not None
        and signature.domain in subject_types
        and (signature.kind == "object") == isinstance(obj, EntityReference)
        and _object_fits(obj, signature.range, index, entities)
    )


def fits(
    observation: Observation,
    mapping: Representation,
    index: OntologyIndex,
    entities: dict[str, tuple[str, ...]],
) -> bool:
    requirement = observation.requirement
    if isinstance(requirement, Category) and isinstance(mapping, ClassMapping):
        ancestors = index.ancestors.get(mapping.type_id)
        return (
            ancestors is not None
            and (requirement.parent_type is None or requirement.parent_type in ancestors)
            and (
                requirement.entity_id not in entities
                or mapping.type_id in index.types_of(entities[requirement.entity_id])
            )
        )
    if isinstance(requirement, Binary) and isinstance(mapping, PredicateMapping):
        return _binary_fits(
            index.types_of(entities.get(requirement.subject_id, ())),
            requirement.object,
            mapping.predicate_id,
            index,
            entities,
        )
    if isinstance(requirement, Qualified) and isinstance(mapping, QualifiedMapping):
        role_values = (
            (
                mapping.subject_role,
                EntityReference(kind="entity", entity_id=requirement.subject_id),
            ),
            (mapping.object_role, requirement.object),
            (mapping.qualifier_role, requirement.qualifier),
        )
        return len({key for key, _ in role_values}) == 3 and all(
            _binary_fits(index.types_of((mapping.type_id,)), value, key, index, entities)
            for key, value in role_values
        )
    return False


def known_mappings(
    observation: Observation,
    index: OntologyIndex,
    policy: AssessmentPolicy,
) -> tuple[Representation, ...]:
    named = observation.original_term
    options = {
        entry.representation
        for entry in policy.mappings
        if entry.semantic_key == observation.semantic_key
    }
    if (
        isinstance(observation.requirement, Category)
        and named in index.ancestors
        and named is not None
    ):
        options.add(ClassMapping(kind="category", type_id=named))
    if (
        isinstance(observation.requirement, Binary)
        and named in index.predicates
        and named is not None
    ):
        options.add(PredicateMapping(kind="binary", predicate_id=named))
    return tuple(sorted(options, key=canonical_json))


def _requirements(observation: Observation) -> tuple[str, ...]:
    req = observation.requirement
    if isinstance(req, Category):
        return (req.entity_id,)
    if isinstance(req, (Binary, Qualified)):
        parts = (req.object, req.qualifier) if isinstance(req, Qualified) else (req.object,)
        return (
            req.subject_id,
            *(item.entity_id for item in parts if isinstance(item, EntityReference)),
        )
    return ()


def assess(
    observation: Observation,
    captured: ReasoningSnapshot,
    index: OntologyIndex,
    policy: AssessmentPolicy,
    questions: tuple[str, ...] = (),
) -> GapAssessment:
    snapshot = captured.knowledge
    entities = types_for(captured)
    choices = known_mappings(observation, index, policy)
    affected = tuple(
        sorted(
            set(
                (
                    *_requirements(observation),
                    *((observation.original_term,) if observation.original_term else ()),
                )
            )
        )
    )
    gap_id = (
        "gap:"
        + sha256(
            snapshot.fingerprint.encode()
            + b"\n"
            + snapshot.query.model_dump_json().encode()
            + b"\n"
            + index.fingerprint.encode()
            + b"\n"
            + canonical_json(observation)
        ).hexdigest()
    )

    def report(state: GapState, failure: str, action: str, *alternatives: str) -> GapAssessment:
        return GapAssessment(
            schema_version="5.0",
            gap_id=gap_id,
            base_version=index.ontology.definition.version,
            base_fingerprint=index.fingerprint,
            snapshot_fingerprint=snapshot.fingerprint,
            observation=observation,
            mappings=choices,
            failed_requirements=(failure,) if failure else (),
            competency_questions=questions,
            affected_ids=affected,
            alternatives=alternatives,
            state=state,
            next_action=action,
        )

    req = observation.requirement
    if observation.epistemic_status != "reported":
        return report(
            "UNSUPPORTED_ASSERTION",
            "only source reports enter adaptation",
            "review epistemic status",
        )
    inventory = {item.evidence.record.evidence_id: item.evidence for item in snapshot.evidence}
    if not observation.evidence_ids or any(
        value not in inventory for value in observation.evidence_ids
    ):
        return report(
            "MISSING_INFORMATION", "source evidence is absent at the cutoff", "resolve evidence"
        )
    references = [inventory[value] for value in observation.evidence_ids]
    if any(item.kind != "observed" or verify(item).integrity == "failed" for item in references):
        return report(
            "UNSUPPORTED_ASSERTION",
            "citations must be observed and integrity-consistent",
            "review sources",
        )
    fp = observation.source_fingerprint
    revision = (
        f"snapshot:{fp.snapshot_id}"
        if fp.snapshot_id is not None
        else f"sha256:{fp.content_sha256}"
    )
    origin = (observation.source_id, observation.source_record_id, revision)
    aligned = [item for item in references if source_key(item.record) == origin]
    if not aligned or any(
        fp.content_sha256 is not None
        and item.record.source_fingerprint.content_sha256 is not None
        and item.record.source_fingerprint.content_sha256 != fp.content_sha256
        for item in aligned
    ):
        return report(
            "UNSUPPORTED_ASSERTION",
            "citations do not support the stated source revision",
            "review source identity",
        )
    if not any(verify(item).integrity == "verified" for item in aligned):
        return report(
            "MISSING_INFORMATION",
            "aligned evidence has no verified source bytes",
            "supply source content and digest",
        )
    if isinstance(req, Missing):
        return report(
            "MISSING_INFORMATION", f"missing structured field {req.field}", "resolve source fields"
        )
    if isinstance(req, Category):
        if req.parent_type is not None and req.parent_type not in index.ancestors:
            return report(
                "MAPPING_ERROR", "category anchor is not a declared class", "resolve the anchor"
            )
    elif any(key not in entities for key in _requirements(observation)):
        return report(
            "MISSING_INFORMATION",
            "one or more participants are unresolved at the cutoff",
            "resolve entity IDs",
        )
    compatible = tuple(
        mapping for mapping in choices if fits(observation, mapping, index, entities)
    )
    if len(compatible) > 1:
        return report(
            "AMBIGUOUS", "multiple explicit representations are compatible", "review mappings"
        )
    if compatible and observation.original_term in policy.corrected_terms:
        return report(
            "MAPPING_ERROR",
            "catalog marks this term as an incorrect mapping",
            "apply the existing mapping",
        )
    if compatible:
        return report("NO_GAP", "", "reuse the existing representation")
    if choices or (
        observation.original_term in index.ancestors
        or observation.original_term in index.predicates
    ):
        return report(
            "MAPPING_ERROR",
            "existing term or mapping has an incompatible signature",
            "correct the assertion",
        )
    if isinstance(req, Category) and req.entity_id in entities:
        return report(
            "AMBIGUOUS", "an existing entity cannot be silently retyped", "request category review"
        )
    if review_key(observation) not in policy.reviewed:
        return report(
            "SUSPECTED_SCHEMA_GAP",
            "structured requirement lacks an adequate declared mapping",
            "review representation intent",
            "unknown terminology",
            "undeclared equivalence",
        )
    return report(
        "SUPPORTED_SCHEMA_GAP",
        "reviewed typed requirement lacks a matching representation",
        "generate isolated candidates",
        "an unregistered equivalent could exist outside the declared fragment",
    )

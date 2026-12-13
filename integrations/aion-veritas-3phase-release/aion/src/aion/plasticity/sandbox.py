"""Additive schema construction and provenance-preserving dry-run materialization."""

from dataclasses import dataclass
from hashlib import sha256

from aion.contracts import ClaimRecord, EntityRecord
from aion.contracts.knowledge import ClaimObject, EntityReference, TransactionTime
from aion.contracts.ontology import EntityType, LiteralPredicate, ObjectPredicate, Predicate
from aion.cortex.contracts import (
    Cardinality,
    ClaimInput,
    CortexOntology,
    EntityInput,
    Subclass,
    ValidationDecision,
)
from aion.cortex.pipeline import CorpusSnapshot, CortexPipeline
from aion.cortex.registry import OntologyIndex, OntologyRegistry, compare, index_ontology
from aion.mnemosyne.contracts import ClaimState, EntityState, OntologyState, TemporalClaim
from aion.mnemosyne.projection import temporal_maxima
from aion.mnemosyne.store import ReasoningSnapshot, fingerprint_snapshot, matches_query
from aion.mnemosyne.time import IntervalValidity, from_legacy

from .contracts import (
    AddClass,
    AddConstraint,
    AddDatatypeProperty,
    AddObjectProperty,
    AddSubclass,
    Binary,
    Category,
    ClassMapping,
    Observation,
    PredicateMapping,
    Proposal,
    Qualified,
    QualifiedMapping,
    Reinterpretation,
    Representation,
)
from .gaps import fits, types_for


class SandboxError(ValueError):
    """An experimental proposal or reinterpretation cannot be admitted."""


def apply(base: OntologyIndex, proposal: Proposal, candidate_id: str) -> OntologyIndex:
    if not proposal.operations:
        if proposal.mappings:
            raise SandboxError("no-change proposal cannot install mappings")
        return base
    ontology = base.ontology
    types = list(ontology.definition.entity_types)
    relations: list[Predicate] = list(ontology.definition.predicates)
    subclasses = list(ontology.subclasses)
    shapes = list(ontology.cardinalities)
    existing = {
        *base.ancestors,
        *base.predicates,
        ontology.definition.ontology_id,
        ontology.definition.version,
    }
    new_types: set[str] = set()
    new_predicates: set[str] = set()

    def reserve(value: str, bucket: set[str]) -> None:
        if value in existing or value in new_types or value in new_predicates:
            raise SandboxError(
                "additive operation reuses an existing or already generated identifier"
            )
        if not value.startswith(ontology.namespace):
            raise SandboxError("new semantic identifier is outside the ontology namespace")
        bucket.add(value)

    for op in proposal.operations:
        if isinstance(op, (AddClass, AddSubclass)):
            reserve(op.type_id, new_types)
            types.append(EntityType(type_id=op.type_id))
            if isinstance(op, AddSubclass):
                if op.parent not in base.ancestors:
                    raise SandboxError("additive subclass requires an existing parent")
                subclasses.append(Subclass(child=op.type_id, parent=op.parent))
        elif isinstance(op, (AddObjectProperty, AddDatatypeProperty)):
            reserve(op.predicate_id, new_predicates)
            if isinstance(op, AddObjectProperty):
                relations.append(
                    ObjectPredicate(
                        kind="object",
                        predicate_id=op.predicate_id,
                        domain=op.domain,
                        range=op.range,
                    )
                )
            else:
                relations.append(
                    LiteralPredicate(
                        kind="datatype",
                        predicate_id=op.predicate_id,
                        domain=op.domain,
                        range=op.range,
                    )
                )
    for op in proposal.operations:
        if isinstance(op, AddConstraint):
            if op.class_id not in new_types or op.predicate_id not in new_predicates:
                raise SandboxError(
                    "constraints must target a new class and new predicate; protected scopes are immutable"
                )
            shapes.append(
                Cardinality(
                    class_id=op.class_id,
                    predicate_id=op.predicate_id,
                    minimum=op.minimum,
                    maximum=op.maximum,
                )
            )

    seen = set()
    for mapping in proposal.mappings:
        if mapping.semantic_key in seen:
            raise SandboxError("proposal assigns multiple mappings to one semantic key")
        seen.add(mapping.semantic_key)
        value = mapping.representation
        if isinstance(value, ClassMapping):
            valid = value.type_id in new_types
        elif isinstance(value, PredicateMapping):
            valid = value.predicate_id in new_predicates
        else:
            valid = (
                value.type_id in new_types
                and {value.subject_role, value.object_role, value.qualifier_role} <= new_predicates
            )
        if not valid:
            raise SandboxError("a proposed mapping must use the candidate's new definitions")
    definition = ontology.definition.model_copy(
        update={
            "version": ontology.namespace + "plasticity/version/" + candidate_id.split(":", 1)[1],
            "entity_types": tuple(types),
            "predicates": tuple(relations),
        }
    )
    proposed = index_ontology(
        ontology.model_copy(
            update={
                "definition": definition,
                "subclasses": tuple(subclasses),
                "cardinalities": tuple(shapes),
            }
        )
    )
    delta = compare(base, proposed)
    if delta.removed or delta.changed or delta.protected_violations:
        raise SandboxError("candidate modifies existing or protected semantics")
    return proposed


@dataclass(frozen=True, slots=True)
class Rows:
    entities: tuple[EntityState, ...]
    claims: tuple[ClaimState, ...]
    record: Reinterpretation


def _id(observation: Observation, purpose: str) -> str:
    return "sandbox:" + sha256(f"{observation.observation_id}\n{purpose}".encode()).hexdigest()


def reinterpret(
    observation: Observation,
    mapping: Representation,
    index: OntologyIndex,
    captured: ReasoningSnapshot,
) -> Rows:
    if not fits(observation, mapping, index, types_for(captured)):
        raise SandboxError("mapping cannot preserve the typed requirement")
    req = observation.requirement
    version = index.ontology.definition.version

    def entity(entity_id: str, typ: str) -> EntityState:
        return EntityState(
            ontology_version=version,
            entity=EntityInput(
                record=EntityRecord(
                    schema_version="1.0",
                    entity_id=entity_id,
                    type_id=typ,
                )
            ),
        )

    def claim(role: str, predicate: str, subject: str, obj: ClaimObject) -> ClaimState:
        identifier = _id(observation, role)
        validity = observation.validity or from_legacy(observation.valid_time)
        interval = validity.exact() if isinstance(validity, IntervalValidity) else None
        return ClaimState(
            ontology_version=version,
            epistemic_status="reported",
            remaining=(interval,) if interval is not None else None,
            claim=TemporalClaim(
                source_times=observation.source_times,
                validity=observation.validity,
                observation=ClaimInput(
                    record=ClaimRecord(
                        schema_version="1.0",
                        claim_id=identifier,
                        subject_id=subject,
                        predicate_id=predicate,
                        object=obj,
                        source_id=observation.source_id,
                        source_record_id=observation.source_record_id,
                        source_fingerprint=observation.source_fingerprint,
                        evidence_ids=observation.evidence_ids,
                        extraction_method=observation.extraction_method,
                        epistemic_status="reported",
                        valid_time=observation.valid_time,
                        transaction_time=TransactionTime(recorded_at=observation.recorded_at),
                        ontology_version=version,
                    ),
                    metadata={"experimental_observation_id": observation.observation_id},
                ),
            ),
        )

    entities: tuple[EntityState, ...] = ()
    claims: tuple[ClaimState, ...] = ()
    entity_ids: tuple[str, ...] = ()
    if isinstance(req, Category) and isinstance(mapping, ClassMapping):
        entity_ids = (req.entity_id,)
        if req.entity_id not in types_for(captured):
            entities = (entity(req.entity_id, mapping.type_id),)
    elif isinstance(req, Binary) and isinstance(mapping, PredicateMapping):
        claims = (claim("binary", mapping.predicate_id, req.subject_id, req.object),)
    elif isinstance(req, Qualified) and isinstance(mapping, QualifiedMapping):
        node = _id(observation, "qualified-entity")
        entity_ids = (node,)
        entities = (entity(node, mapping.type_id),)
        claims = (
            claim(
                "subject",
                mapping.subject_role,
                node,
                EntityReference(kind="entity", entity_id=req.subject_id),
            ),
            claim("object", mapping.object_role, node, req.object),
            claim("qualifier", mapping.qualifier_role, node, req.qualifier),
        )
    return Rows(
        entities,
        claims,
        Reinterpretation(
            observation=observation,
            representation=mapping,
            entity_ids=entity_ids,
            claim_ids=tuple(item.claim.observation.record.claim_id for item in claims),
            claims=tuple(item.claim for item in claims),
            entities=tuple(item.entity for item in entities),
        ),
    )


def _scoped_claim(state: ClaimState, version: str) -> ClaimState:
    temporal = state.claim
    obs = temporal.observation
    return state.model_copy(
        update={
            "ontology_version": version,
            "claim": temporal.model_copy(
                update={
                    "observation": obs.model_copy(
                        update={
                            "record": obs.record.model_copy(update={"ontology_version": version})
                        }
                    )
                }
            ),
        }
    )


def projection(
    captured: ReasoningSnapshot, ontology: OntologyIndex, rows: tuple[Rows, ...] = ()
) -> ReasoningSnapshot:
    snapshot = captured.knowledge
    version = ontology.ontology.definition.version
    entities = {
        item.entity.record.entity_id: item.model_copy(update={"ontology_version": version})
        for item in snapshot.entities
    }
    evidence = tuple(
        item.model_copy(update={"ontology_version": version}) for item in snapshot.evidence
    )
    claims = {
        item.claim.observation.record.claim_id: _scoped_claim(item, version)
        for item in captured.all_claims
    }
    claim_events = dict(captured.claim_events)
    for row in rows:
        for entity_item in row.entities:
            entity_id = entity_item.entity.record.entity_id
            if entities.setdefault(entity_id, entity_item) != entity_item:
                raise SandboxError("reinterpretation would modify an existing entity")
        for claim_item in row.claims:
            claim_id = claim_item.claim.observation.record.claim_id
            if claim_id in claims:
                raise SandboxError("candidate assertion collides with an existing record")
            claims[claim_id] = claim_item
            claim_events[claim_id] = claim_id
    query = snapshot.query.model_copy(update={"ontology_version": version})
    scope = tuple(item for _, item in sorted(claims.items()))
    projected = fingerprint_snapshot(
        snapshot.model_copy(
            update={
                "ontologies": (
                    OntologyState(ontology_version=version, fingerprint=ontology.fingerprint),
                ),
                "query": query,
                "entities": tuple(item for _, item in sorted(entities.items())),
                "evidence": evidence,
                "claims": tuple(item for item in scope if matches_query(item, query)),
                "disagreements": tuple(
                    item.model_copy(update={"ontology_version": version})
                    for item in snapshot.disagreements
                ),
            }
        )
    )
    return ReasoningSnapshot(
        projected, ontology.ontology, tuple(sorted(claim_events.items())), scope
    )


def validate(
    captured: ReasoningSnapshot,
    required: frozenset[str] = frozenset(),
    negative: ClaimRecord | None = None,
) -> ValidationDecision:
    snapshot = captured.knowledge
    version = captured.ontology.definition.version
    registry = OntologyRegistry()
    registry.register(snapshot.domain_id, captured.ontology)
    pipeline = CortexPipeline(registry, snapshot.domain_id, version, write_token=object())
    entire = tuple(item.claim.observation for item in captured.all_claims)
    visible = tuple(item for item in captured.all_claims if item.remaining != ())
    ids = {item.claim.observation.record.claim_id for item in visible}
    if negative is not None:
        if negative.claim_id in {item.record.claim_id for item in entire}:
            raise SandboxError("negative development assertion collides with admitted knowledge")
        record = negative.model_copy(update={"ontology_version": version})
        entire = (*entire, ClaimInput(record=record))
        ids.add(negative.claim_id)
        validity = from_legacy(record.valid_time)
        span = validity.exact() if isinstance(validity, IntervalValidity) else None
        visible = (
            *visible,
            ClaimState(
                ontology_version=version,
                epistemic_status=record.epistemic_status,
                remaining=(span,) if span is not None else None,
                claim=TemporalClaim(observation=ClaimInput(record=record)),
            ),
        )
    return pipeline.validate_projection(
        CorpusSnapshot(
            tuple(row.evidence for row in snapshot.evidence),
            tuple(row.entity for row in snapshot.entities),
            entire,
        ),
        visible_claim_ids=frozenset(ids),
        required_entity_ids=required,
        temporal_maxima=temporal_maxima(visible),
    )


def admit(
    base: ReasoningSnapshot,
    ontology: OntologyIndex,
    rows: tuple[Rows, ...],
) -> ReasoningSnapshot:
    projected = projection(base, ontology, rows)
    required = frozenset(item.entity.record.entity_id for row in rows for item in row.entities)
    decision = validate(projected, required)
    if decision.outcome != "VALIDATED":
        reasons = ", ".join(sorted({item.code for item in decision.diagnostics}))
        raise SandboxError(f"CORTEX {decision.outcome.lower()}: {reasons}")
    return projected


def added_counts(ontology: CortexOntology, base: CortexOntology) -> tuple[int, int]:
    return (
        len(ontology.definition.entity_types) - len(base.definition.entity_types),
        len(ontology.definition.predicates) - len(base.definition.predicates),
    )

"""Neutral development observations distinct from generated schema operations."""

from dataclasses import dataclass
from pathlib import Path

from aion.contracts import canonical_json
from aion.contracts.base import WireModel
from aion.contracts.knowledge import EntityReference, TypedLiteral
from aion.cortex.registry import index_ontology
from aion.mnemosyne.contracts import (
    RecordClaim,
    RegisterOntology,
    TemporalQuery,
    TemporalTransaction,
)
from aion.mnemosyne.fixtures import ScenarioClock, record
from aion.mnemosyne.store import TemporalStore
from aion.synapse.contracts import Fact, RulePin, RuleSet
from aion.synapse.fixtures import build_fixture
from aion.synapse.registry import RuleRegistry

from .contracts import (
    AdaptationRequest,
    Binary,
    Category,
    DevelopmentQuestion,
    NegativeAssertion,
    Observation,
    PredicateMapping,
    Qualified,
    Requirement,
    SemanticMapping,
)
from .gaps import AssessmentPolicy, review_key


@dataclass(frozen=True, slots=True)
class Fixture:
    store: TemporalStore
    token: object
    clock: ScenarioClock
    query: TemporalQuery
    rules: RuleRegistry
    pin: RulePin
    request: AdaptationRequest
    policy: AssessmentPolicy

    def subset(self, *keys: str) -> AdaptationRequest:
        return self.request.model_copy(
            update={
                "observations": tuple(
                    item for item in self.request.observations if item.semantic_key in keys
                ),
                "questions": tuple(
                    item for item in self.request.questions if item.observation.semantic_key in keys
                ),
            }
        )


def _rename[T: WireModel](model: T, cls: type[T], namespace: str, domain: str) -> T:
    pairs = (
        (namespace, "https://synthetic.example/translated/"),
        (f"synthetic:{domain}:", "synthetic:translated:"),
        (f"{domain}:", "translated:"),
    )
    import json

    def transform(value: object) -> object:
        if isinstance(value, str):
            if value == domain:
                return "translated"
            for old, new in pairs:
                if value.startswith(old):
                    return new + value[len(old) :]
        if isinstance(value, list):
            return [transform(item) for item in value]
        if isinstance(value, dict):
            return {key: transform(item) for key, item in value.items()}
        return value

    return cls.from_json(json.dumps(transform(model.model_dump(mode="json"))))


def load(path: Path, *, rename: bool = False) -> Fixture:
    seed = build_fixture(path)
    initial = seed.initial
    program = seed.program
    if rename:
        initial = _rename(initial, TemporalTransaction, seed.prefix, seed.scenario.domain)
        program = _rename(program, RuleSet, seed.prefix, seed.scenario.domain)
    ontology = next(
        item.ontology for item in initial.operations if isinstance(item, RegisterOntology)
    )
    index = index_ontology(ontology)
    program = program.model_copy(update={"ontology_fingerprint": index.fingerprint})
    clock = ScenarioClock()
    authority = object()
    store = TemporalStore(program.domain_id, write_token=authority, clock=clock)
    record(store, authority, initial)
    query = seed.query(1).model_copy(update={"ontology_version": ontology.definition.version})
    rule_authority = object()
    registry = RuleRegistry(approval_token=rule_authority)
    pin = registry.register(canonical_json(program), ontology, approval_token=rule_authority)
    reports = tuple(item.claim for item in initial.operations if isinstance(item, RecordClaim))
    first, second, literal = reports[:3]
    source = first.observation.record
    alternative = second.observation.record
    initial_value = source.object
    qualifier = alternative.object if rename else literal.observation.record.object
    if not isinstance(initial_value, EntityReference) or not isinstance(
        literal.observation.record.object, TypedLiteral
    ):
        raise ValueError("fixture needs object and literal observations")

    def obs(
        identifier: str,
        key: str,
        requirement: Requirement,
        *,
        source_term: str | None = None,
    ) -> Observation:
        return Observation(
            observation_id=identifier,
            semantic_key=key,
            requirement=requirement,
            original_term=source_term,
            original_description="synthetic structured source observation",
            source_id=source.source_id,
            source_record_id=source.source_record_id,
            source_fingerprint=source.source_fingerprint,
            source_times=first.source_times,
            recorded_at=source.transaction_time.recorded_at,
            valid_time=source.valid_time,
            evidence_ids=source.evidence_ids,
            extraction_method=source.extraction_method,
        )

    category = obs(
        "obs-category", "category", Category(kind="category", entity_id="fixture:emerging-type")
    )
    subcategory = obs(
        "obs-subcategory",
        "subcategory",
        Category(
            kind="category",
            entity_id="fixture:new-subtype",
            parent_type=index.predicates[source.predicate_id].range,
        ),
    )
    relationship = obs(
        "obs-relation",
        "relation",
        Binary(kind="binary", subject_id=source.subject_id, object=initial_value),
    )
    datatype = obs(
        "obs-datatype",
        "datatype",
        Binary(
            kind="binary",
            subject_id=source.subject_id,
            object=literal.observation.record.object,
        ),
    )
    reified = obs(
        "obs-qualified",
        "qualified",
        Qualified(
            kind="qualified",
            subject_id=source.subject_id,
            object=initial_value,
            qualifier=qualifier,
        ),
    )
    adequate = obs(
        "obs-alias", "alias", relationship.requirement, source_term=ontology.namespace + "synonym"
    )
    typo = obs(
        "obs-typo", "typo", relationship.requirement, source_term=ontology.namespace + "misspelled"
    )
    suspected = obs(
        "obs-label",
        "label",
        relationship.requirement,
        source_term=ontology.namespace + "unreviewed",
    )
    invalid = obs(
        "obs-invalid",
        "invalid",
        Binary(
            kind="binary",
            subject_id=source.subject_id,
            object=EntityReference(
                kind="entity",
                entity_id=source.subject_id,
            ),
        ),
        source_term=source.predicate_id,
    )
    missing = obs("obs-missing", "missing", relationship.requirement).model_copy(
        update={"evidence_ids": ("absent:evidence",)}
    )
    inferred = obs("obs-inferred", "inferred", relationship.requirement).model_copy(
        update={"epistemic_status": "derived"}
    )
    malformed = obs(
        "obs-participant",
        "participant",
        Binary(kind="binary", subject_id="absent:subject", object=initial_value),
    )

    alternate_relation = relationship.requirement.model_copy(update={"object": alternative.object})
    alternate_context = reified.requirement.model_copy(update={"object": alternative.object})
    case_relation = DevelopmentQuestion(
        question_id="dev-other-participant",
        observation=obs(
            "dev-new-relation",
            "relation",
            alternate_relation,
        ),
    )
    case_qualifier = DevelopmentQuestion(
        question_id="dev-other-qualified",
        observation=obs(
            "dev-new-qualified",
            "qualified",
            alternate_context,
        ),
    )
    assert isinstance(invalid.requirement, Binary)
    negative = source.model_copy(
        update={"claim_id": "control:wrong-domain-range", "object": invalid.requirement.object}
    )
    request = AdaptationRequest(
        schema_version="5.0",
        observations=(
            category,
            subcategory,
            relationship,
            datatype,
            reified,
            adequate,
            typo,
            suspected,
            invalid,
            missing,
            inferred,
            malformed,
        ),
        questions=(case_relation, case_qualifier),
        negative_assertions=(NegativeAssertion(check_id="control:invalid", claim=negative),),
        unsupported_conclusions=(
            Fact(
                predicate_id=ontology.namespace + "followup",
                subject_id=source.subject_id,
                object=EntityReference(kind="entity", entity_id=source.subject_id),
            ),
        ),
    )
    approved = frozenset(
        review_key(item) for item in (category, subcategory, relationship, datatype, reified)
    )
    representation = PredicateMapping(kind="binary", predicate_id=source.predicate_id)
    policy = AssessmentPolicy(
        mappings=(
            SemanticMapping(semantic_key="alias", representation=representation),
            SemanticMapping(semantic_key="typo", representation=representation),
        ),
        reviewed=approved,
        corrected_terms=frozenset({ontology.namespace + "misspelled"}),
    )
    return Fixture(store, authority, clock, query, registry, pin, request, policy)

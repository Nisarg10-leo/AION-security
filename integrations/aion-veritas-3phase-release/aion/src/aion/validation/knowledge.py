"""Pure ontology and reference checks, independent of persistence."""

from collections.abc import Mapping
from types import MappingProxyType

from aion.contracts import ClaimRecord, EntityRecord, OntologyDefinition, ValidationResult
from aion.contracts.integration import Diagnostic
from aion.contracts.knowledge import EntityReference, TypedLiteral
from aion.contracts.ontology import LiteralPredicate, ObjectPredicate, Predicate
from aion.store import KnowledgeView

from .results import issue, result


class SemanticValidator:
    def __init__(self, ontology: OntologyDefinition) -> None:
        self._ontology = ontology
        self._types = frozenset(item.type_id for item in ontology.entity_types)
        self._predicates: Mapping[str, Predicate] = MappingProxyType(
            {item.predicate_id: item for item in ontology.predicates}
        )
        self._metadata = frozenset({ontology.ontology_id, ontology.version})

    @property
    def ontology(self) -> OntologyDefinition:
        return self._ontology

    def entity(self, entity: EntityRecord) -> ValidationResult:
        type_id = entity.type_id
        if type_id in self._types:
            return result("entity", entity.entity_id)
        if type_id in self._predicates or type_id in self._metadata:
            problem = issue(
                "wrong_concept_kind",
                "identifier is declared outside the class vocabulary",
                "type_id",
            )
        else:
            problem = issue(
                "unknown_entity_type", "class is undeclared", "type_id", concept_id=type_id
            )
        return result("entity", entity.entity_id, problem)

    def claim(
        self, claim: ClaimRecord, view: KnowledgeView, *, require_version: bool = True
    ) -> ValidationResult:
        diagnostics: list[Diagnostic] = []
        if require_version and claim.ontology_version != self._ontology.version:
            diagnostics.append(
                issue(
                    "ontology_version_mismatch",
                    "claim targets a different ontology version",
                    "ontology_version",
                )
            )

        subject = view.get_entity(claim.subject_id)
        if subject is None:
            diagnostics.append(
                issue("missing_entity", "subject has no entity record", "subject_id")
            )

        claim_object = claim.object
        target = None
        if isinstance(claim_object, EntityReference):
            target = view.get_entity(claim_object.entity_id)
            if target is None:
                diagnostics.append(
                    issue("missing_entity", "object has no entity record", "object", "entity_id")
                )

        for index, evidence_id in enumerate(claim.evidence_ids):
            if view.get_evidence(evidence_id) is None:
                diagnostics.append(
                    issue(
                        "missing_evidence",
                        f"evidence {evidence_id} does not resolve",
                        "evidence_ids",
                        index,
                    )
                )

        for field in ("derivation_ids", "contradiction_ids"):
            for index, related_id in enumerate(getattr(claim, field)):
                if view.get_claim(related_id) is None:
                    diagnostics.append(
                        issue("missing_claim", f"claim {related_id} does not resolve", field, index)
                    )

        predicate_id = claim.predicate_id
        predicate = self._predicates.get(predicate_id)
        if predicate is None:
            if predicate_id in self._types or predicate_id in self._metadata:
                diagnostics.append(
                    issue(
                        "wrong_concept_kind",
                        "identifier is declared outside the predicate vocabulary",
                        "predicate_id",
                    )
                )
            else:
                diagnostics.append(
                    issue(
                        "unknown_predicate",
                        "predicate is undeclared",
                        "predicate_id",
                        concept_id=predicate_id,
                    )
                )
        else:
            if subject is not None and subject.type_id != predicate.domain:
                diagnostics.append(
                    issue(
                        "wrong_subject_type",
                        f"subject must have type {predicate.domain}",
                        "subject_id",
                    )
                )
            diagnostics.extend(_check_range(predicate, claim_object, target))
        return result("claim", claim.claim_id, *diagnostics)


def _check_range(
    predicate: Predicate, claim_object: EntityReference | TypedLiteral, target: EntityRecord | None
) -> list[Diagnostic]:
    if isinstance(predicate, ObjectPredicate):
        if isinstance(claim_object, TypedLiteral):
            return [
                issue("wrong_object_kind", "predicate requires an entity object", "object", "kind")
            ]
        if target is not None and target.type_id != predicate.range:
            return [
                issue(
                    "wrong_object_type",
                    f"object must have type {predicate.range}",
                    "object",
                    "entity_id",
                )
            ]
    if isinstance(predicate, LiteralPredicate):
        if isinstance(claim_object, EntityReference):
            return [
                issue("wrong_object_kind", "predicate requires a typed literal", "object", "kind")
            ]
        if claim_object.datatype != predicate.range:
            return [
                issue(
                    "wrong_datatype",
                    f"literal must have datatype {predicate.range}",
                    "object",
                    "datatype",
                )
            ]
    return []

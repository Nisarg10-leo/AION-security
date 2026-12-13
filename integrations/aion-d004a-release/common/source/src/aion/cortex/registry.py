"""Versioned, read-only ontology indexes and protected definition comparison."""

from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
from threading import Lock
from types import MappingProxyType

from pydantic import TypeAdapter

from aion.contracts import canonical_json
from aion.contracts.base import RecordId
from aion.contracts.ontology import Predicate

from .contracts import Cardinality, CortexOntology, Disjoint, Subclass
from .limits import MAX_DECLARATIONS, MAX_JSON_BYTES, MAX_REGISTERED_SNAPSHOTS, check_size
from .ontology import ProfileError

_DOMAIN_ID = TypeAdapter(RecordId)


@dataclass(frozen=True, slots=True)
class OntologyIndex:
    ontology: CortexOntology
    fingerprint: str
    ancestors: Mapping[str, frozenset[str]]
    predicates: Mapping[str, Predicate]

    def types_of(self, class_ids: tuple[str, ...]) -> frozenset[str]:
        return frozenset(
            ancestor for item in class_ids for ancestor in self.ancestors.get(item, ())
        )

    def constraints_for(self, class_ids: frozenset[str]) -> tuple[Cardinality, ...]:
        return tuple(rule for rule in self.ontology.cardinalities if rule.class_id in class_ids)

    def disjoint_for(self, class_ids: frozenset[str]) -> tuple[Disjoint, ...]:
        return tuple(
            pair
            for pair in self.ontology.disjoint_classes
            if pair.left in class_ids and pair.right in class_ids
        )


def index_ontology(supplied: CortexOntology) -> OntologyIndex:
    ontology = CortexOntology.model_validate(supplied)
    classes = {item.type_id for item in ontology.definition.entity_types}
    predicates = {item.predicate_id: item for item in ontology.definition.predicates}
    declarations = classes | set(predicates)
    if len(declarations) > MAX_DECLARATIONS:
        raise ProfileError(
            "input_limit", f"ontology exceeds {MAX_DECLARATIONS} class and predicate declarations"
        )
    identifiers = declarations | {ontology.definition.ontology_id, ontology.definition.version}
    if not ontology.namespace.endswith(("/", "#", ":")) or not all(
        item != ontology.namespace and item.startswith(ontology.namespace) for item in identifiers
    ):
        raise ProfileError(
            "namespace_collision", "all declarations and version must use the declared namespace"
        )
    protected = set(ontology.protected_ids)
    if protected - declarations or len(protected) != len(ontology.protected_ids):
        raise ProfileError(
            "invalid_ontology", "protected IDs must uniquely reference declared concepts"
        )

    parents: dict[str, set[str]] = {item: set() for item in classes}
    for edge in ontology.subclasses:
        if (
            edge.child not in classes
            or edge.parent not in classes
            or edge.parent in parents[edge.child]
        ):
            raise ProfileError(
                "invalid_ontology", "subclass edges must uniquely reference declared classes"
            )
        parents[edge.child].add(edge.parent)
    ancestors: dict[str, frozenset[str]] = {}
    waiting: set[str] = set()

    def visit(class_id: str) -> frozenset[str]:
        if class_id in waiting:
            raise ProfileError("invalid_ontology", f"circular class hierarchy at {class_id}")
        if class_id not in ancestors:
            waiting.add(class_id)
            inherited = {
                ancestor for parent in sorted(parents[class_id]) for ancestor in visit(parent)
            }
            ancestors[class_id] = frozenset({class_id, *inherited})
            waiting.remove(class_id)
        return ancestors[class_id]

    for class_id in sorted(classes):
        visit(class_id)
    normalized = canonical_json(ontology)
    check_size(normalized, MAX_JSON_BYTES)
    fingerprint = sha256(normalized).hexdigest()
    index = OntologyIndex(
        ontology, fingerprint, MappingProxyType(ancestors), MappingProxyType(predicates)
    )
    pairs: set[tuple[str, str]] = set()
    for pair in ontology.disjoint_classes:
        key = (pair.left, pair.right)
        if pair.left not in classes or pair.right not in classes or key in pairs:
            raise ProfileError(
                "invalid_ontology", "disjoint pairs must uniquely reference declared classes"
            )
        pairs.add(key)
    paths: set[tuple[str, str]] = set()
    for constraint in ontology.cardinalities:
        key = (constraint.class_id, constraint.predicate_id)
        declaration = predicates.get(constraint.predicate_id)
        if (
            key in paths
            or constraint.class_id not in classes
            or declaration is None
            or declaration.domain not in ancestors[constraint.class_id]
        ):
            raise ProfileError(
                "invalid_ontology",
                "SHACL constraints require a unique path in the target class domain",
            )
        paths.add(key)
    for class_id, lineage in ancestors.items():
        if index.disjoint_for(lineage):
            raise ProfileError(
                "invalid_ontology", f"class {class_id} inherits mutually disjoint classes"
            )
        bounds: dict[str, tuple[int, int]] = {}
        for constraint in index.constraints_for(lineage):
            lower, upper = bounds.get(constraint.predicate_id, (0, MAX_DECLARATIONS + 1))
            if constraint.minimum is not None:
                lower = max(lower, constraint.minimum)
            if constraint.maximum is not None:
                upper = min(upper, constraint.maximum)
            if lower > upper:
                raise ProfileError(
                    "invalid_ontology", f"class {class_id} has incompatible inherited cardinalities"
                )
            bounds[constraint.predicate_id] = (lower, upper)
    return index


@dataclass(frozen=True, slots=True)
class SnapshotDiff:
    added: tuple[str, ...]
    removed: tuple[str, ...]
    changed: tuple[str, ...]
    protected_violations: tuple[str, ...]


def _definitions(
    index: OntologyIndex,
) -> dict[str, str | Predicate | Subclass | Disjoint | Cardinality]:
    data: dict[str, str | Predicate | Subclass | Disjoint | Cardinality] = {
        f"class {item}": item for item in index.ancestors
    }
    data.update({f"predicate {key}": value for key, value in index.predicates.items()})
    data.update(
        {f"subclass {item.child} {item.parent}": item for item in index.ontology.subclasses}
    )
    data.update(
        {f"disjoint {item.left} {item.right}": item for item in index.ontology.disjoint_classes}
    )
    data.update(
        {
            f"cardinality {item.class_id} {item.predicate_id}": item
            for item in index.ontology.cardinalities
        }
    )
    data.update({f"protected {item}": item for item in index.ontology.protected_ids})
    return data


def _protected_signature(index: OntologyIndex, key: str) -> tuple[object, ...]:
    if key in index.predicates:
        declaration = index.predicates[key]
        participant_types = index.types_of((declaration.domain, declaration.range))
        return (
            declaration,
            participant_types,
            tuple(rule for rule in index.ontology.cardinalities if rule.predicate_id == key),
            tuple(
                pair
                for pair in index.ontology.disjoint_classes
                if pair.left in participant_types or pair.right in participant_types
            ),
        )
    lineage = index.types_of((key,))
    return (
        lineage,
        tuple(rule for rule in index.ontology.cardinalities if rule.class_id in lineage),
        tuple(
            pair
            for pair in index.ontology.disjoint_classes
            if pair.left in lineage or pair.right in lineage
        ),
    )


def compare(base: OntologyIndex, candidate: OntologyIndex) -> SnapshotDiff:
    before, after = _definitions(base), _definitions(candidate)
    protected = tuple(
        key
        for key in base.ontology.protected_ids
        if key not in candidate.ontology.protected_ids
        or _protected_signature(base, key) != _protected_signature(candidate, key)
    )
    return SnapshotDiff(
        tuple(sorted(after.keys() - before.keys())),
        tuple(sorted(before.keys() - after.keys())),
        tuple(sorted(key for key in before.keys() & after.keys() if before[key] != after[key])),
        protected,
    )


class OntologyRegistry:
    """Trusted composition catalog. Registration never activates a snapshot."""

    def __init__(self) -> None:
        self._snapshots: dict[tuple[str, str], OntologyIndex] = {}
        self._lock = Lock()

    def register(self, domain_id: str, ontology: CortexOntology) -> OntologyIndex:
        _DOMAIN_ID.validate_python(domain_id, strict=True)
        index = index_ontology(ontology)
        key = (domain_id, index.ontology.definition.version)
        namespace = index.ontology.namespace
        with self._lock:
            prior = self._snapshots.get(key)
            if prior is not None:
                if prior.fingerprint != index.fingerprint:
                    raise ProfileError(
                        "identity_conflict", "domain/version already has a different fingerprint"
                    )
                return prior
            for (owner, _), known in self._snapshots.items():
                other = known.ontology.namespace
                if owner == domain_id:
                    if (
                        namespace != other
                        or known.ontology.definition.ontology_id != ontology.definition.ontology_id
                    ):
                        raise ProfileError(
                            "namespace_collision",
                            "a domain must retain its namespace and ontology IRI",
                        )
                    if compare(known, index).protected_violations:
                        raise ProfileError(
                            "protected_constraint", "registration changes a protected definition"
                        )
                elif namespace.startswith(other) or other.startswith(namespace):
                    raise ProfileError("namespace_collision", f"namespace overlaps domain {owner}")
            if len(self._snapshots) >= MAX_REGISTERED_SNAPSHOTS:
                raise ProfileError("input_limit", "ontology catalog exceeds its snapshot budget")
            self._snapshots[key] = index
        return index

    def resolve(self, domain_id: str, version: str) -> OntologyIndex:
        with self._lock:
            index = self._snapshots.get((domain_id, version))
            if index is None:
                raise ProfileError(
                    "ontology_version_mismatch", "domain and ontology version are unregistered"
                )
            return index

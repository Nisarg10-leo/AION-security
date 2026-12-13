"""Separate local semantic oracle for development qualified-record witnesses."""

from hashlib import sha256
from pathlib import Path

from aion.contracts import DomainAdapterManifest
from aion.contracts.knowledge import ClaimObject, EntityReference
from aion.cortex.contracts import AdapterManifest
from aion.cortex.limits import MAX_TURTLE_BYTES, read_bounded
from aion.cortex.ontology import load_ontology
from aion.cortex.registry import OntologyIndex, index_ontology

_NS = "https://reference.example/aion/qualifier/"


def load_reference(path: Path) -> tuple[OntologyIndex, str]:
    raw = read_bounded(path, MAX_TURTLE_BYTES)
    digest = sha256(raw).hexdigest()
    manifest = AdapterManifest(
        schema_version="2.0",
        domain_id="development-reference",
        namespace=_NS,
        provenance=DomainAdapterManifest(
            schema_version="1.0",
            adapter_id="development-reference",
            adapter_version="1",
            ontology_id=_NS + "ontology",
            ontology_version=_NS + "v1",
            format="turtle",
            ontology_sha256=digest,
            synthetic=True,
        ),
    )
    return index_ontology(load_ontology(raw, manifest)), digest


def accepts(index: OntologyIndex, bindings: tuple[tuple[str, ClaimObject], ...]) -> bool:
    """Check a witness translated to independent role names, without comparing generated IRIs."""
    suffixes = ("entity", "integer", "boolean", "string")
    for suffix in suffixes:
        role = f"{suffix}Qualifier"
        class_id = _NS + "By" + suffix.capitalize()
        constraints = index.constraints_for(index.types_of((class_id,)))
        if {constraint.predicate_id for constraint in constraints} != {
            _NS + item for item in ("subject", "object", role)
        }:
            continue
        if any(
            not (
                constraint.minimum is not None
                and constraint.maximum is not None
                and constraint.minimum
                <= sum(_NS + key == constraint.predicate_id for key, _ in bindings)
                <= constraint.maximum
            )
            for constraint in constraints
        ):
            continue
        if len(bindings) != len(constraints):
            continue
        if all(
            (
                index.predicates[_NS + key].kind == "object"
                if isinstance(value, EntityReference)
                else index.predicates[_NS + key].range == value.datatype
            )
            for key, value in bindings
        ):
            return True
    return False

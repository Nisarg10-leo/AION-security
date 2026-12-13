"""Bounded portable Turtle and SHACL profile, with exact graph consumption."""

from hashlib import sha256

from rdflib import OWL, RDF, RDFS, SH, XSD, BNode, Graph, Literal, URIRef
from rdflib.exceptions import ParserError

from aion.semantic.turtle import LOCAL_BASE, OntologyLoadError, _read_profile

from .contracts import AdapterManifest, Cardinality, Code, CortexOntology, Disjoint, Subclass
from .limits import MAX_TRIPLES, MAX_TURTLE_BYTES, LimitExceeded, check_size


class ProfileError(ValueError):
    def __init__(self, code: Code, message: str) -> None:
        self.code = code
        super().__init__(message)


def load_ontology(data: bytes, manifest: AdapterManifest) -> CortexOntology:
    """Use the local Turtle parser and a declarative SHACL Core subset."""
    check_size(data, MAX_TURTLE_BYTES)
    supplied = manifest.provenance
    if sha256(data).hexdigest() != supplied.ontology_sha256:
        raise ProfileError("digest_mismatch", "ontology.ttl does not match the manifest SHA-256")
    try:
        graph = Graph().parse(data=data.decode("utf-8"), format="turtle", publicID=LOCAL_BASE)
        if len(graph) > MAX_TRIPLES:
            raise LimitExceeded(f"Turtle exceeds {MAX_TRIPLES} RDF triples")
        ontology = _read(graph, manifest)
    except (ProfileError, LimitExceeded):
        raise
    except (OntologyLoadError, ParserError, SyntaxError, ValueError, RecursionError) as error:
        raise ProfileError("invalid_ontology", str(error)) from error
    if (
        ontology.definition.version != supplied.ontology_version
        or ontology.definition.ontology_id != supplied.ontology_id
    ):
        raise ProfileError(
            "ontology_version_mismatch", "ontology IRI or version differs from the manifest"
        )
    actual = {(item.class_id, item.predicate_id): item for item in ontology.cardinalities}
    for promised in manifest.required_cardinalities:
        if actual.get((promised.class_id, promised.predicate_id)) != promised:
            raise ProfileError(
                "invalid_ontology",
                f"missing or different declared constraint for {promised.class_id} and {promised.predicate_id}",
            )
    return ontology


def _iri(value: object, field: str) -> str:
    if not isinstance(value, URIRef) or str(value).startswith(LOCAL_BASE):
        raise ProfileError("invalid_ontology", f"{field} requires a resolvable IRI")
    return str(value)


def _one(values: list[object], field: str) -> object:
    if len(values) != 1:
        raise ProfileError("invalid_ontology", f"{field} requires exactly one value")
    return values[0]


def _count(values: list[object], field: str) -> int | None:
    if not values:
        return None
    node = _one(values, field)
    if not isinstance(node, Literal) or node.datatype != XSD.integer or type(node.value) is not int:
        raise ProfileError("unsupported_construct", f"{field} requires an xsd:integer literal")
    return node.value


def _read(graph: Graph, manifest: AdapterManifest) -> CortexOntology:
    declaration_graph = Graph()
    shape_triples = Graph()
    subclasses: list[Subclass] = []
    disjoint: set[tuple[str, str]] = set()
    for subject, predicate, value in sorted(
        graph, key=lambda item: (str(item[1]), str(item[2]), str(item[0]))
    ):
        if predicate == RDFS.subClassOf:
            subclasses.append(
                Subclass(
                    child=_iri(subject, "rdfs:subClassOf"), parent=_iri(value, "rdfs:subClassOf")
                )
            )
        elif predicate == OWL.disjointWith:
            a, b = sorted((_iri(subject, "owl:disjointWith"), _iri(value, "owl:disjointWith")))
            disjoint.add((a, b))
        elif str(predicate).startswith(str(SH)) or (
            predicate == RDF.type and value == SH.NodeShape
        ):
            shape_triples.add((subject, predicate, value))
        elif predicate in {RDFS.domain, RDFS.range, OWL.versionIRI} or (
            predicate == RDF.type
            and value in {OWL.Ontology, OWL.Class, OWL.ObjectProperty, OWL.DatatypeProperty}
        ):
            declaration_graph.add((subject, predicate, value))
        else:
            raise ProfileError(
                "unsupported_construct",
                f"Turtle term {value if predicate == RDF.type and isinstance(value, URIRef) else predicate} is outside the CORTEX profile",
            )
    return CortexOntology(
        schema_version="2.0",
        namespace=manifest.namespace,
        definition=_read_profile(declaration_graph),
        subclasses=tuple(subclasses),
        disjoint_classes=tuple(Disjoint(left=a, right=b) for a, b in disjoint),
        cardinalities=_shapes(shape_triples),
        protected_ids=manifest.protected_ids,
    )


def _shapes(graph: Graph) -> tuple[Cardinality, ...]:
    consumed = Graph()
    constraints: list[Cardinality] = []
    assigned: set[BNode | URIRef] = set()
    for node in graph.subjects(RDF.type, SH.NodeShape):
        if not isinstance(node, (URIRef, BNode)):
            raise ProfileError("invalid_ontology", "SHACL node shape must be named or blank")
        target = _one(list(graph.objects(node, SH.targetClass)), "sh:targetClass")
        target_id = _iri(target, "sh:targetClass")
        consumed.add((node, RDF.type, SH.NodeShape))
        for triple in graph.triples((node, SH.targetClass, None)):
            consumed.add(triple)
        properties = list(graph.objects(node, SH.property))
        if not properties:
            raise ProfileError("invalid_ontology", "sh:NodeShape requires a sh:property")
        for prop in properties:
            if not isinstance(prop, (BNode, URIRef)) or prop == node or prop in assigned:
                raise ProfileError(
                    "unsupported_construct", "use one separate property shape per declaration"
                )
            assigned.add(prop)
            path = _one(list(graph.objects(prop, SH.path)), "sh:path")
            predicate_id = _iri(path, "sh:path")
            constraints.append(
                Cardinality(
                    class_id=target_id,
                    predicate_id=predicate_id,
                    minimum=_count(list(graph.objects(prop, SH.minCount)), "sh:minCount"),
                    maximum=_count(list(graph.objects(prop, SH.maxCount)), "sh:maxCount"),
                )
            )
            consumed.add((node, SH.property, prop))
            for predicate in (SH.path, SH.minCount, SH.maxCount):
                for triple in graph.triples((prop, predicate, None)):
                    consumed.add(triple)
    if any(triple not in consumed for triple in graph):
        raise ProfileError("unsupported_construct", "unsupported or unattached SHACL terms")
    return tuple(constraints)

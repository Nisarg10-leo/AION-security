"""Load the closed GENESIS OWL/RDFS profile from local Turtle bytes."""

from hashlib import sha256

from rdflib import OWL, RDF, RDFS, Graph, URIRef
from rdflib.exceptions import ParserError

from aion.contracts import DomainAdapterManifest, OntologyDefinition
from aion.contracts.ontology import EntityType, LiteralPredicate, ObjectPredicate, Predicate

LOCAL_BASE = "https://aion.invalid/.genesis-unbased/"


class OntologyLoadError(ValueError):
    """A Turtle document or manifest falls outside the supported profile."""


def _one_iri(values: list[object], field: str) -> URIRef:
    if len(values) != 1 or not isinstance(values[0], URIRef):
        raise OntologyLoadError(f"expected one IRI for {field}")
    result = values[0]
    if str(result).startswith(LOCAL_BASE):
        raise OntologyLoadError(f"unresolved relative IRI for {field}")
    return result


def load_turtle(data: bytes, manifest: DomainAdapterManifest | None = None) -> OntologyDefinition:
    """Parse bytes as Turtle without loading imports or accepting external locations."""
    if manifest is not None and sha256(data).hexdigest() != manifest.ontology_sha256:
        raise OntologyLoadError("ontology bytes do not match the manifest digest")
    try:
        graph = Graph().parse(data=data.decode("utf-8"), format="turtle", publicID=LOCAL_BASE)
        definition = _read_profile(graph)
    except OntologyLoadError:
        raise
    except (ParserError, SyntaxError, ValueError, RecursionError) as error:
        raise OntologyLoadError(str(error)) from error
    if manifest is not None and (
        definition.ontology_id != manifest.ontology_id
        or definition.version != manifest.ontology_version
    ):
        raise OntologyLoadError("ontology identity or version does not match the manifest")
    return definition


def _read_profile(graph: Graph) -> OntologyDefinition:
    ontology_id = _one_iri(list(graph.subjects(RDF.type, OWL.Ontology)), "owl:Ontology")
    version = _one_iri(list(graph.objects(ontology_id, OWL.versionIRI)), "owl:versionIRI")
    expected = Graph()
    expected.add((ontology_id, RDF.type, OWL.Ontology))
    expected.add((ontology_id, OWL.versionIRI, version))

    types = []
    for node in graph.subjects(RDF.type, OWL.Class):
        class_id = _one_iri([node], "class")
        types.append(EntityType(type_id=str(class_id)))
        expected.add((class_id, RDF.type, OWL.Class))

    predicates: list[Predicate] = []
    for declaration in (OWL.ObjectProperty, OWL.DatatypeProperty):
        for node in graph.subjects(RDF.type, declaration):
            predicate_id = _one_iri([node], "predicate")
            domain = _one_iri(list(graph.objects(predicate_id, RDFS.domain)), "rdfs:domain")
            range_id = _one_iri(list(graph.objects(predicate_id, RDFS.range)), "rdfs:range")
            fields = {
                "predicate_id": str(predicate_id),
                "domain": str(domain),
                "range": str(range_id),
            }
            if declaration == OWL.ObjectProperty:
                predicates.append(ObjectPredicate(kind="object", **fields))
            else:
                predicates.append(LiteralPredicate.model_validate({"kind": "datatype", **fields}))
            expected.add((predicate_id, RDF.type, declaration))
            expected.add((predicate_id, RDFS.domain, domain))
            expected.add((predicate_id, RDFS.range, range_id))

    if any(triple not in expected for triple in graph):
        raise OntologyLoadError("Turtle contains a triple outside the GENESIS ontology profile")
    return OntologyDefinition(
        schema_version="1.0",
        ontology_id=str(ontology_id),
        version=str(version),
        entity_types=tuple(types),
        predicates=tuple(predicates),
    )

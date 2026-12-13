from pathlib import Path

import pytest
from rdflib import RDF, SH, URIRef

from aion.contracts import DomainAdapterManifest, canonical_json
from aion.semantic.shapes import relationship_shapes
from aion.semantic.turtle import OntologyLoadError, load_turtle

ROOT = Path(__file__).resolve().parents[2] / "domains" / "fixtures" / "library"
TTL = (ROOT / "ontology.ttl").read_bytes()


@pytest.mark.parametrize(
    "unexpected_triple",
    [
        b"ex:ontology owl:imports <https://example.test/untrusted> .",
        b"ex:Book rdfs:subClassOf ex:Branch .",
        b"ex:heldAt rdfs:range ex:Book .",
        b"ex:Extra a owl:ObjectProperty ; rdfs:domain ex:Book ; rdfs:range ex:Missing .",
        b"ex:Book a owl:ObjectProperty ; rdfs:domain ex:Book ; rdfs:range ex:Branch .",
        b"<relative> a owl:Class .",
        b"xsd:integer a owl:Class .",
        b"[ a owl:Class ] .",
        b"ex:Broken [",
        b"\xff",
    ],
)
def test_turtle_rejects_out_of_profile_or_malformed_definitions(unexpected_triple):
    with pytest.raises(OntologyLoadError):
        load_turtle(TTL + b"\n" + unexpected_triple)


def test_manifest_checks_digest_and_identity():
    manifest = DomainAdapterManifest.from_json((ROOT / "manifest.json").read_bytes())
    assert load_turtle(TTL, manifest).version == manifest.ontology_version
    with pytest.raises(OntologyLoadError, match="digest"):
        load_turtle(TTL + b"# changed", manifest)
    wrong_version = manifest.model_copy(update={"ontology_version": "urn:fixture:wrong"})
    with pytest.raises(OntologyLoadError, match="identity"):
        load_turtle(TTL, wrong_version)


def test_turtle_statement_order_has_no_effect_on_canonical_declarations():
    lines = TTL.splitlines()
    assert canonical_json(load_turtle(TTL)) == canonical_json(
        load_turtle(b"\n".join(lines[:6] + list(reversed(lines[6:]))))
    )


def test_shacl_projection_matches_known_predicate_shapes(system):
    active, _, _, _ = system
    graph = relationship_shapes(active)
    assert len(list(graph.subjects(RDF.type, SH.NodeShape))) == len(active.predicates)
    for predicate in active.predicates:
        iri = URIRef(predicate.predicate_id)
        node = graph.value(predicate=SH.targetSubjectsOf, object=iri, any=False)
        shape = graph.value(node, SH.property, any=False)
        assert node is not None and shape is not None
        assert (node, SH["class"], URIRef(predicate.domain)) in graph
        assert (shape, SH.path, iri) in graph
        constraint = SH["class"] if predicate.kind == "object" else SH.datatype
        assert (shape, constraint, URIRef(predicate.range)) in graph
        assert (shape, SH.nodeKind, SH.IRI if predicate.kind == "object" else SH.Literal) in graph

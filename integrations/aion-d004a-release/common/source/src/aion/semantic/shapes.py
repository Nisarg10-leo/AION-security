"""Project predicate type constraints to portable SHACL Core shapes."""

from rdflib import RDF, SH, BNode, Graph, URIRef

from aion.contracts import OntologyDefinition
from aion.contracts.ontology import ObjectPredicate


def relationship_shapes(ontology: OntologyDefinition) -> Graph:
    """Produce shapes for a known-predicate RDF projection of claims."""
    graph = Graph()
    graph.bind("sh", SH)
    for declaration in ontology.predicates:
        predicate = URIRef(declaration.predicate_id)
        node_shape, property_shape = BNode(), BNode()
        graph.add((node_shape, RDF.type, SH.NodeShape))
        graph.add((node_shape, SH.targetSubjectsOf, predicate))
        graph.add((node_shape, SH["class"], URIRef(declaration.domain)))
        graph.add((node_shape, SH.property, property_shape))
        graph.add((property_shape, SH.path, predicate))
        if isinstance(declaration, ObjectPredicate):
            graph.add((property_shape, SH.nodeKind, SH.IRI))
            graph.add((property_shape, SH["class"], URIRef(declaration.range)))
        else:
            graph.add((property_shape, SH.nodeKind, SH.Literal))
            graph.add((property_shape, SH.datatype, URIRef(declaration.range)))
    return graph

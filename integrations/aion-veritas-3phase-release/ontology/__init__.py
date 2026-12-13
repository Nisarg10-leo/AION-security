"""Application-level RDF and SHACL views over bounded inventory records."""

from functools import lru_cache
from urllib.parse import quote

from pyshacl import validate
from rdflib import RDF, Graph, Literal, Namespace, URIRef

from phase1.ingest_repo import ROOT

A = Namespace("urn:aion:veritas-demo:")


def resource(kind, key):
    return URIRef(f"{A}{kind}/{quote(key, safe='')}")


def inventory_graph(report):
    g = Graph()
    snapshot = resource("snapshot", report["snapshot_sha256"])
    g.add((snapshot, RDF.type, A.Snapshot))
    g.add((snapshot, A.sha256, Literal(report["snapshot_sha256"])))
    for identifier in report["advisories"]:
        node = resource("advisory", identifier)
        g.add((node, RDF.type, A.Advisory))
        g.add((node, A.identifier, Literal(identifier)))
        g.add((node, A.fromSnapshot, snapshot))
    for name in report["packages"]:
        g.add((resource("package", name), RDF.type, A.Package))
    topo = report["topology"]
    for c in topo["controls"]:
        g.add((resource("control", c["id"]), RDF.type, A.Control))
    ingress = resource("service", topo["ingress"])
    g.add((ingress, RDF.type, A.Service))
    g.add((ingress, A.identifier, Literal(topo["ingress"])))
    for service in topo["services"]:
        node = resource("service", service["id"])
        g.add((node, RDF.type, A.Service))
        g.add((node, A.identifier, Literal(service["id"])))
        for package in service["packages"]:
            g.add((node, A.usesPackage, resource("package", package)))
        for control in service["controls"]:
            g.add((node, A.reliesOn, resource("control", control)))
        asset = resource("asset", service["asset"])
        role = resource("role", service["iam_role"])
        g.add((asset, RDF.type, A.Asset))
        g.add((role, RDF.type, A.IAMRole))
        g.add((node, A.protectsAsset, asset))
        g.add((node, A.usesRole, role))
    for left, right in topo["can_reach"]:
        g.add((resource("service", left), A.canReach, resource("service", right)))
    return g


@lru_cache(maxsize=1)
def _shapes():
    return Graph().parse(ROOT / "ontology/shapes.shacl.ttl", format="turtle")


def conforms(g):
    ok, _, _ = validate(
        g, shacl_graph=_shapes(), inference="none", options={"do_owl_imports": False}
    )
    return bool(ok)

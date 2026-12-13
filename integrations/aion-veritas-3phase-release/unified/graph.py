"""Read-only application graph port and explicit local projection refresh."""

import os
from hashlib import sha256
from time import perf_counter_ns

from aion.contracts import canonical_json
from aion.domains.nexus.demo import point
from aion.domains.sentinel.projection import Projection
from neo4j import GraphDatabase
from neo4j.exceptions import DriverError, Neo4jError
from veritas_graph.nexus_reader import NexusReader

from .service import SENTINEL, elapsed, load

LOCAL_BOLT = "bolt://127.0.0.1:17687"
ERRORS = (DriverError, Neo4jError, ValueError, OSError)
PROJECT_LABELS = (
    "supported-condition",
    "admitted",
    "source-withdrawn",
    "last-withdrawal",
    "standby",
    "standby-withdrawn",
    "shared-control-withdrawn",
)

REPOSITORY_NODE_TYPES = {
    "Repository": "AionRepoRepository",
    "Assessment": "AionRepoAssessment",
    "ManifestSnapshot": "AionRepoManifestSnapshot",
    "DependencyOccurrence": "AionRepoDependencyOccurrence",
    "Dependency": "AionRepoDependency",
    "AdvisoryQuery": "AionRepoAdvisoryQuery",
    "Advisory": "AionRepoAdvisory",
    "AdvisoryRevision": "AionRepoAdvisoryRevision",
    "Evidence": "AionRepoEvidence",
    "CryptographicAsset": "AionRepoCryptographicAsset",
    "SourceFileSnapshot": "AionRepoSourceFileSnapshot",
    "SourceReviewSignal": "AionRepoSourceReviewSignal",
}
REPOSITORY_RELATIONS = {
    "assessesRepository": ("Assessment", "AION_ASSESSES_REPOSITORY", "Repository"),
    "containsManifest": ("Repository", "AION_CONTAINS_MANIFEST", "ManifestSnapshot"),
    "assessesManifest": ("Assessment", "AION_ASSESSES_MANIFEST", "ManifestSnapshot"),
    "identifiesOccurrence": ("ManifestSnapshot", "AION_IDENTIFIES_OCCURRENCE", "DependencyOccurrence"),
    "resolvesTo": ("DependencyOccurrence", "AION_RESOLVES_TO", "Dependency"),
    "dependsOnOccurrence": ("DependencyOccurrence", "AION_DEPENDS_ON_OCCURRENCE", "DependencyOccurrence"),
    "containsDependency": ("Repository", "AION_CONTAINS_DEPENDENCY", "Dependency"),
    "assessesDependency": ("Assessment", "AION_ASSESSES_DEPENDENCY", "Dependency"),
    "evaluatedBy": ("Dependency", "AION_EVALUATED_BY", "AdvisoryQuery"),
    "returnsAdvisory": ("AdvisoryQuery", "AION_RETURNS_ADVISORY", "AdvisoryRevision"),
    "revisionOf": ("AdvisoryRevision", "AION_REVISION_OF", "Advisory"),
    "supportedBy": ("AdvisoryRevision", "AION_SUPPORTED_BY", "Evidence"),
    "inventoriesCryptographicAsset": ("ManifestSnapshot", "AION_INVENTORIES_CRYPTO_ASSET", "CryptographicAsset"),
    "usesCryptographicAsset": ("CryptographicAsset", "AION_USES_CRYPTO_ASSET", "CryptographicAsset"),
    "containsSourceFile": ("Repository", "AION_CONTAINS_SOURCE_FILE", "SourceFileSnapshot"),
    "assessesSourceFile": ("Assessment", "AION_ASSESSES_SOURCE_FILE", "SourceFileSnapshot"),
    "flagsSourceSignal": ("SourceFileSnapshot", "AION_FLAGS_SOURCE_SIGNAL", "SourceReviewSignal"),
}


def persist_repository_assessment(knowledge_graph):
    """Persist one scoped graph in Neo4j and return the nodes and edges read back."""
    assessment_id = knowledge_graph["assessment_id"]
    nodes = knowledge_graph["nodes"]
    edges = knowledge_graph["edges"]
    by_id = {row["id"]: row for row in nodes}
    if len(by_id) != len(nodes):
        raise ValueError("Repository graph contains duplicate node IDs.")
    for edge in edges:
        source, target = by_id.get(edge["source"]), by_id.get(edge["target"])
        rule = REPOSITORY_RELATIONS.get(edge["relation"])
        if not rule or not source or not target or (source["type"], target["type"]) != (rule[0], rule[2]):
            raise ValueError("Repository graph violates its ontology relationship contract.")

    constraints = (
        "CREATE CONSTRAINT aion_repo_assessment_id IF NOT EXISTS FOR (n:AionRepoAssessment) REQUIRE n.id IS UNIQUE",
        "CREATE CONSTRAINT aion_repo_repository_id IF NOT EXISTS FOR (n:AionRepoRepository) REQUIRE n.id IS UNIQUE",
        "CREATE CONSTRAINT aion_repo_manifest_snapshot_id IF NOT EXISTS FOR (n:AionRepoManifestSnapshot) REQUIRE n.id IS UNIQUE",
        "CREATE CONSTRAINT aion_repo_dependency_occurrence_id IF NOT EXISTS FOR (n:AionRepoDependencyOccurrence) REQUIRE n.id IS UNIQUE",
        "CREATE CONSTRAINT aion_repo_dependency_id IF NOT EXISTS FOR (n:AionRepoDependency) REQUIRE n.id IS UNIQUE",
        "CREATE CONSTRAINT aion_repo_advisory_query_id IF NOT EXISTS FOR (n:AionRepoAdvisoryQuery) REQUIRE n.id IS UNIQUE",
        "CREATE CONSTRAINT aion_repo_advisory_id IF NOT EXISTS FOR (n:AionRepoAdvisory) REQUIRE n.id IS UNIQUE",
        "CREATE CONSTRAINT aion_repo_advisory_revision_id IF NOT EXISTS FOR (n:AionRepoAdvisoryRevision) REQUIRE n.id IS UNIQUE",
        "CREATE CONSTRAINT aion_repo_evidence_id IF NOT EXISTS FOR (n:AionRepoEvidence) REQUIRE n.id IS UNIQUE",
        "CREATE CONSTRAINT aion_repo_crypto_asset_id IF NOT EXISTS FOR (n:AionRepoCryptographicAsset) REQUIRE n.id IS UNIQUE",
        "CREATE CONSTRAINT aion_repo_source_file_id IF NOT EXISTS FOR (n:AionRepoSourceFileSnapshot) REQUIRE n.id IS UNIQUE",
        "CREATE CONSTRAINT aion_repo_source_signal_id IF NOT EXISTS FOR (n:AionRepoSourceReviewSignal) REQUIRE n.id IS UNIQUE",
    )

    def write(tx):
        groups = {}
        for row in nodes:
            label = REPOSITORY_NODE_TYPES[row["type"]]
            properties = dict(row["properties"])
            properties.update({"id": row["id"], "kind": row["type"], "display_label": row["label"]})
            groups.setdefault(label, []).append({"id": row["id"], "properties": properties})
        for label, rows in groups.items():
            tx.run(
                f"UNWIND $rows AS row MERGE (n:{label} {{id:row.id}}) SET n += row.properties",
                rows=rows,
            ).consume()
        relationship_rows = {}
        for edge in edges:
            source_type, rel_type, target_type = REPOSITORY_RELATIONS[edge["relation"]]
            relationship_rows.setdefault((source_type, rel_type, target_type), []).append({
                "source": edge["source"], "target": edge["target"], "properties": edge["properties"]
            })
        for (source_type, rel_type, target_type), rows in relationship_rows.items():
            source_label, target_label = REPOSITORY_NODE_TYPES[source_type], REPOSITORY_NODE_TYPES[target_type]
            tx.run(
                f"UNWIND $rows AS row MATCH (s:{source_label} {{id:row.source}}) MATCH (t:{target_label} {{id:row.target}}) "
                f"MERGE (s)-[r:{rel_type} {{assessment_id:row.properties.assessment_id}}]->(t) SET r += row.properties",
                rows=rows,
            ).consume()

    read_query = """
    MATCH (a:AionRepoAssessment {assessment_id:$assessment_id})
    OPTIONAL MATCH (n)-[r]->(m)
    WHERE r.assessment_id=$assessment_id
    WITH a, collect(DISTINCT n) + collect(DISTINCT m) AS connected, collect(DISTINCT r) AS relations
    RETURN a, connected, relations
    """
    with local_driver() as driver, driver.session(database="neo4j") as session:
        for statement in constraints:
            session.run(statement).consume()
        session.execute_write(write)
        record = session.execute_read(
            lambda tx: tx.run(read_query, assessment_id=assessment_id).single(strict=True)
        )
    graph_nodes, seen_node_ids = [], set()
    for node in [record["a"], *record["connected"]]:
        if node is None:
            continue
        props = dict(node.items())
        node_id = props.get("id")
        if node_id in seen_node_ids:
            continue
        seen_node_ids.add(node_id)
        kind = props.get("kind")
        graph_nodes.append({"id": node_id, "type": kind, "label": props.get("display_label", node_id), "properties": {k: v for k, v in props.items() if k not in {"id", "kind", "display_label"}}})
    graph_edges = []
    for rel in record["relations"]:
        if rel is None:
            continue
        graph_edges.append({"source": rel.start_node["id"], "target": rel.end_node["id"], "relation": rel.get("relation"), "properties": dict(rel.items())})
    return {
        "schema": knowledge_graph["schema"],
        "ontology": knowledge_graph["ontology"],
        "ontology_sha256": knowledge_graph["ontology_sha256"],
        "backend": "Neo4j",
        "assessment_id": assessment_id,
        "nodes": graph_nodes,
        "edges": graph_edges,
        "counts": {"nodes": len(graph_nodes), "edges": len(graph_edges)},
    }

COUNTS = """
MATCH (s:AionSentinelScope {key:$scope})
OPTIONAL MATCH (n:AionSentinelRecord {scope:$scope})
OPTIONAL MATCH (n)-[r:AION_SENTINEL_REL {scope:$scope}]->(target:AionSentinelRecord)
RETURN s.ledger AS ledger, s.reasoning AS reasoning, s.wire_sha256 AS wire_sha256,
       count(DISTINCT n) AS nodes, count(DISTINCT r) AS edges,
       count(DISTINCT CASE WHEN target.scope <> $scope THEN r END) AS foreign_edges
"""
NODES = """
MATCH (n:AionSentinelRecord {scope:$scope})
RETURN n.record_id AS record_id, n.key AS key, n.kind AS kind, n.state AS state
ORDER BY n.kind, n.record_id LIMIT $limit
"""
EDGES = """
MATCH (n:AionSentinelRecord {scope:$scope})-[r:AION_SENTINEL_REL {scope:$scope}]->(target:AionSentinelRecord {scope:$scope})
WHERE $record IS NULL OR n.record_id=$record OR target.record_id=$record
RETURN n.record_id AS source, r.relation AS relation, target.record_id AS target
ORDER BY relation, source, target LIMIT $limit
"""


def local_driver():
    uri = os.environ.get("NEO4J_URI", LOCAL_BOLT)
    if uri != LOCAL_BOLT or not os.environ.get("NEO4J_PASSWORD"):
        raise ValueError("Local Neo4j connection is not configured.")
    return GraphDatabase.driver(
        uri,
        auth=(os.environ.get("NEO4J_USER", "neo4j"), os.environ["NEO4J_PASSWORD"]),
        connection_timeout=1.0,
        connection_acquisition_timeout=2.0,
        max_transaction_retry_time=0.0,
    )


def projection(label):
    if label not in PROJECT_LABELS:
        raise ValueError("No accepted projection at this selection.")
    original = Projection.from_json((SENTINEL / "neo4j" / f"{label}.json").read_bytes())
    if any(n.record_id.startswith("sentinel:candidate:") for n in original.nodes):
        raise ValueError("Candidate record is outside the authoritative graph.")
    return original


def projections():
    return {label: projection(label) for label in PROJECT_LABELS}


def same_scope(runtime, row):
    scope = point(runtime.cutoffs[row.cutoff_label])
    authority = runtime.session
    frame = authority.frame(scope)
    original = authority.original(scope)
    return (
        row.context == frame.context
        and row.ledger_snapshot_fingerprint == original.knowledge.fingerprint
    )


def wire_digest(row):
    return sha256(canonical_json(row)).hexdigest()


def inspect(label, *, runtime, record=None):
    start = perf_counter_ns()
    try:
        row = projection(label)
        if not same_scope(runtime, row):
            raise ValueError("Projection snapshot is incompatible with active Core.")
        with local_driver() as driver, driver.session(database="neo4j") as session:

            def select(tx):
                args = {"scope": row.scope_key}
                counts = tx.run(COUNTS, **args).single(strict=True).data()
                expected = {
                    "ledger": row.ledger_snapshot_fingerprint,
                    "reasoning": row.context.snapshot_fingerprint,
                    "wire_sha256": wire_digest(row),
                    "nodes": len(row.nodes),
                    "edges": len(row.edges),
                    "foreign_edges": 0,
                }
                if counts != expected:
                    raise ValueError(
                        "Neo4j projection differs from the accepted scope."
                    )
                nodes = tx.run(NODES, **args, limit=150).data()
                edges = tx.run(EDGES, **args, record=record, limit=200).data()
                return {
                    "scope": row.scope_key,
                    "counts": counts,
                    "nodes": nodes,
                    "edges": edges,
                }

            begin = perf_counter_ns()
            result = session.execute_read(select)
            graph_ms = elapsed(begin)
        return {
            "graph_status": "LIVE_NEO4J",
            "cutoff": row.context.scope.through_sequence,
            "graph_ms": graph_ms,
            "end_to_end_ms": elapsed(start),
            **result,
        }
    except ERRORS:
        return {
            "graph_status": "GRAPH_UNAVAILABLE",
            "message": "Select a loaded snapshot or use Core proof inspection.",
            "end_to_end_ms": elapsed(start),
        }


def legacy_nexus(scenario_path, combined, scope_label):
    """Call upstream Person 3 readers over their own original D004-B history."""
    manifest = load(scenario_path / f"nexus-{scope_label}/scope-manifest.json")
    with local_driver() as driver:
        reader = NexusReader(driver)
        scope = manifest["scope"]
        guardrail = manifest["result"]["guardrail_id"]
        return {
            "scope": scope,
            "assessment": reader.combined_assessment(scope, combined),
            "provenance": reader.combined_provenance(scope, combined),
            "guardrail": reader.guardrail_dependencies(scope, guardrail)
            if guardrail
            else [],
            "history": reader.historical_states(combined, 3, 13),
        }


def insert_projection(tx, row):
    scope = row.scope_key
    digest = wire_digest(row)
    old = tx.run(
        "MATCH (s:AionSentinelScope {key:$scope}) RETURN s.wire_sha256 AS digest",
        scope=scope,
    ).single()
    if old:
        if old["digest"] != digest:
            raise ValueError("Existing projection scope has a different payload.")
        return
    tx.run(
        "CREATE (:AionSentinelScope {key:$scope, ledger:$ledger, reasoning:$reasoning, wire_sha256:$digest})",
        scope=scope,
        ledger=row.ledger_snapshot_fingerprint,
        reasoning=row.context.snapshot_fingerprint,
        digest=digest,
    ).consume()
    tx.run(
        "UNWIND $rows AS row CREATE (n:AionSentinelRecord {scope:$scope}) SET n += row",
        scope=scope,
        rows=[item.model_dump(mode="json") for item in row.nodes],
    ).consume()
    tx.run(
        """UNWIND $rows AS row
        MATCH (n:AionSentinelRecord {scope:$scope,key:row.source})
        MATCH (m:AionSentinelRecord {scope:$scope,key:row.target})
        CREATE (n)-[:AION_SENTINEL_REL {scope:$scope,relation:row.relation}]->(m)""",
        scope=scope,
        rows=[item.model_dump(mode="json") for item in row.edges],
    ).consume()


def refresh(runtime):
    """Append independently named accepted scopes to this local demo DB."""
    manifest = []
    with local_driver() as driver, driver.session(database="neo4j") as session:
        for label, row in projections().items():
            if not same_scope(runtime, row):
                raise ValueError(f"Incompatible Core projection {label}")
            scope = row.scope_key
            session.execute_write(insert_projection, row)
            actual = inspect(label, runtime=runtime)
            if actual["graph_status"] != "LIVE_NEO4J":
                raise RuntimeError(f"Neo4j scope parity failed at {label}")
            manifest.append({"cutoff": label, "scope": scope, **actual["counts"]})
    return manifest

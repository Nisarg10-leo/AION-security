"""Explicitly refresh a hash-scoped, SHACL-validated local inventory projection."""

import hashlib
import json
from pathlib import Path

from neo4j.exceptions import DriverError, Neo4jError

from ontology import conforms, inventory_graph
from phase1.ingest_repo import ROOT
from phase1.scan_sbom import scan
from unified.graph import local_driver

GRAPH_ERRORS = (DriverError, Neo4jError, OSError, ValueError)


def scope_id(report):
    return hashlib.sha256(
        json.dumps(report, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _insert(tx, report, scope):
    topo = report["topology"]
    services = [
        *topo["services"],
        {
            "id": topo["ingress"],
            "packages": [],
            "controls": [],
            "asset": "",
            "iam_role": "",
        },
    ]
    tx.run(
        "MERGE (i:VeritasInventory {id:$scope}) SET i.scenario=$scenario, i.snapshot=$snapshot",
        scope=scope,
        scenario=topo["scenario"],
        snapshot=report["snapshot_sha256"],
    ).consume()
    tx.run(
        """UNWIND $rows AS row
        MATCH (i:VeritasInventory {id:$scope})
        MERGE (s:Service {id:$scope + ':' + row.id})
        SET s.local_id=row.id, s.scope=$scope, s.asset=row.asset, s.iam_role=row.iam_role
        MERGE (i)-[:INCLUDES]->(s)""",
        scope=scope,
        rows=services,
    ).consume()
    tx.run(
        """UNWIND $rows AS row
        MATCH (s:Service {id:$scope+':'+row.service})
        MERGE (p:Package {name:row.package})
        MERGE (s)-[r:USES {scope:$scope}]->(p)
        SET r.versions=row.versions""",
        scope=scope,
        rows=[
            {"service": s["id"], "package": p, "versions": report["packages"][p]}
            for s in services
            for p in s["packages"]
        ],
    ).consume()
    tx.run(
        """UNWIND $rows AS row
        MATCH (s:Service {id:$scope+':'+row[0]}),(t:Service {id:$scope+':'+row[1]})
        MERGE (s)-[:CAN_REACH {scope:$scope}]->(t)""",
        scope=scope,
        rows=topo["can_reach"],
    ).consume()
    tx.run(
        """UNWIND $rows AS row
        MATCH (s:Service {id:$scope+':'+row.service})
        MERGE (c:SecurityControl {id:$scope+':'+row.id})
        SET c.status=row.status,c.local_id=row.id
        MERGE (s)-[:HAS_CONTROL {scope:$scope}]->(c)""",
        scope=scope,
        rows=[
            {**c, "service": s["id"]}
            for s in services
            for c in topo["controls"]
            if c["id"] in s["controls"]
        ],
    ).consume()
    matched = {m["advisory"] for m in report["matches"]}
    tx.run(
        """UNWIND $rows AS row
        MATCH (i:VeritasInventory {id:$scope})
        MERGE (v:Vulnerability {id:row.id})
        MERGE (r:AdvisoryRevision {id:$scope+':'+row.id})
        SET r.status=row.status,r.source_sha256=$snapshot
        MERGE (i)-[:CITES]->(r)
        MERGE (r)-[:REFERS_TO]->(v)""",
        scope=scope,
        snapshot=report["snapshot_sha256"],
        rows=[
            {
                "id": name,
                "status": "INVENTORY_MATCH" if name in matched else "REFERENCE_ONLY",
            }
            for name in report["advisories"]
        ],
    ).consume()
    tx.run(
        """UNWIND $rows AS row
        MATCH (p:Package {name:row.package})
        MATCH (r:AdvisoryRevision {id:$scope+':'+row.advisory})
        MERGE (p)-[:MATCHES_ADVISORY {scope:$scope,version:row.version}]->(r)""",
        scope=scope,
        rows=report["matches"],
    ).consume()


def _read(tx, scope):
    instance = tx.run(
        "MATCH (i:VeritasInventory {id:$scope}) RETURN i.scenario AS scenario,i.snapshot AS snapshot",
        scope=scope,
    ).single()
    if instance is None:
        return {"state": "NOT_LOADED", "scope": scope}
    services = tx.run(
        """MATCH (:VeritasInventory {id:$scope})-[:INCLUDES]->(s:Service)
        OPTIONAL MATCH (s)-[r:USES {scope:$scope}]->(p:Package)
        RETURN s.local_id AS service,s.asset AS asset,
        collect(CASE WHEN p IS NOT NULL THEN {package:p.name, versions:r.versions} END) AS packages
        ORDER BY service LIMIT 100""",
        scope=scope,
    ).data()
    matches = tx.run(
        """MATCH (p:Package)-[m:MATCHES_ADVISORY {scope:$scope}]->(r:AdvisoryRevision)-[:REFERS_TO]->(v:Vulnerability)
        RETURN p.name AS package,m.version AS version,v.id AS advisory
        ORDER BY package,version,advisory LIMIT 250""",
        scope=scope,
    ).data()
    return {
        "matches": matches,
        "state": "LIVE_NEO4J",
        "scope": scope,
        "inventory": services,
        **instance.data(),
    }


def view(report):
    scope = scope_id(report)
    try:
        with local_driver() as driver, driver.session(database="neo4j") as session:
            return session.execute_read(_read, scope)
    except GRAPH_ERRORS:
        return {"state": "GRAPH_UNAVAILABLE", "scope": scope}


def refresh(report):
    if not conforms(inventory_graph(report)):
        raise ValueError("Inventory failed SHACL validation")
    scope = scope_id(report)
    path = ROOT / "graph/schema.cypher"
    ddl = "\n".join(
        line for line in path.read_text().splitlines() if not line.startswith("//")
    )
    with local_driver() as driver, driver.session(database="neo4j") as session:
        for command in ddl.split(";"):
            if command.strip():
                session.run(command).consume()
        session.execute_write(_insert, report, scope)
        result = session.execute_read(_read, scope)
        if len(result.get("inventory", ())) != len(report["topology"]["services"]) + 1:
            raise RuntimeError("Neo4j projection failed service-count parity")
        expected_matches = {
            (r["package"], r["version"], r["advisory"]) for r in report["matches"]
        }
        loaded_matches = {
            (r["package"], r["version"], r["advisory"]) for r in result["matches"]
        }
        if loaded_matches != expected_matches:
            raise RuntimeError(
                "Neo4j projection differs from the pinned package/advisory matches"
            )
        return result


def main():
    import argparse

    from phase1.ingest_repo import DEMO

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEMO / "requirements.txt")
    parser.add_argument("--topology", type=Path, default=DEMO / "topology.json")
    args = parser.parse_args()
    print(
        json.dumps(
            refresh(scan(args.manifest, args.topology)), indent=2, sort_keys=True
        )
    )


if __name__ == "__main__":
    main()

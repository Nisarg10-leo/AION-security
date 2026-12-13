"""Load one validated, immutable Person 3 scope into the local Neo4j projection."""
from __future__ import annotations
import argparse, json, os, re, shutil, sys, time
from pathlib import Path
from neo4j import GraphDatabase

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from veritas_graph.reference import validate_export, sha256_file

def env_config():
    env=dict(os.environ); path=ROOT/".env"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k,v=line.split("=",1);env.setdefault(k.strip(),v.strip().strip('"').strip("'"))
    if not env.get("NEO4J_PASSWORD"):raise RuntimeError("Set NEO4J_PASSWORD in .env or environment")
    return env

def statements(text):
    # The pinned generator emits plain statements separated by semicolons, with
    # full-line comments only. No user-provided Cypher is accepted here.
    clean="\n".join(line for line in text.splitlines() if not line.lstrip().startswith("//"))
    chunks=[x.strip() for x in clean.split(";") if x.strip()]
    if not chunks or any(re.search(r"\b(DROP|DELETE|DETACH)\b",x,re.I) for x in chunks):
        raise ValueError("generated loader is empty or contains destructive Cypher")
    return chunks

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("export",type=Path,help="one official graph-export directory")
    ap.add_argument("--import-dir",type=Path,help="Neo4j server local import directory")
    ap.add_argument("--database",default="neo4j")
    a=ap.parse_args(); export=a.export.resolve()
    pins=ROOT/"integration/lead-package/common/PINS.json"
    verified=validate_export(export,pins)
    env=env_config(); uri=env.get("NEO4J_URI","bolt://127.0.0.1:7687")
    if a.import_dir: import_dir=a.import_dir.resolve()
    else:
        home=Path(os.environ.get("LOCALAPPDATA",Path.home()))/"AION/neo4j/neo4j-community-5.26.35"
        import_dir=home/"import"
    import_dir.mkdir(parents=True,exist_ok=True)
    # Unique filenames allow safe additive loads without colliding with another scope.
    scope=verified["scope"]; prefix="aion_"+scope[:12]
    node_name=prefix+"_nodes.csv";edge_name=prefix+"_edges.csv"
    node_target=import_dir/node_name;edge_target=import_dir/edge_name
    if node_target.exists() or edge_target.exists():raise RuntimeError(f"refusing to overwrite existing import files for {scope}")
    shutil.copyfile(export/"nodes.csv",node_target);shutil.copyfile(export/"edges.csv",edge_target)
    cypher=(export/"load.cypher").read_text(encoding="utf-8")
    cypher=cypher.replace("file:///nodes.csv",f"file:///{node_name}").replace("file:///edges.csv",f"file:///{edge_name}")
    queries=statements(cypher)
    started=time.perf_counter();driver=GraphDatabase.driver(uri,auth=(env.get("NEO4J_USER","neo4j"),env["NEO4J_PASSWORD"]))
    try:
        driver.verify_connectivity()
        with driver.session(database=a.database) as session:
            metadata=session.run("CALL dbms.components() YIELD name, versions, edition RETURN name, versions, edition").single().data()
            for query in queries:session.run(query).consume()
            # PROFILE showed exact typed-label queries were falling back to
            # label scans. These bounded lookup indexes are keyed by observed
            # workload fields and do not change projection semantics.
            for query in statements((ROOT/"graph/person3_profile_indexes.cypher").read_text(encoding="utf-8")):
                session.run(query).consume()
            counts=session.run("MATCH (n:AionNode {scope:$scope}) OPTIONAL MATCH (n)-[e:AION_EDGE {scope:$scope}]->() RETURN count(DISTINCT n) AS nodes, count(DISTINCT e) AS edges",scope=scope).single().data()
            bad=session.run("MATCH (n:AionNode {scope:$scope})-[e:AION_EDGE {scope:$scope}]->(m:AionNode) WHERE n.scope<>m.scope RETURN count(e) AS count",scope=scope).single()["count"]
            if counts["nodes"]!=verified["node_count"] or counts["edges"]!=verified["edge_count"] or bad:
                raise RuntimeError(f"post-load validation failed: actual={counts}; expected nodes/edges={verified['node_count']}/{verified['edge_count']}; cross-scope edges={bad}")
            existing=session.run("MATCH (n:AionNode {scope:$scope}) RETURN count(n) AS nodes",scope=scope).single()["nodes"]
    finally:
        driver.close();node_target.unlink(missing_ok=True);edge_target.unlink(missing_ok=True)
    report={"load_version":"person3-local-loader/v1","scope":scope,"scenario":verified["scenario"],"scope_sequence":verified["sequence"],"valid_at":verified["valid_at"],"ontology_fingerprint":verified["ontology_fingerprint"],"rule_pin":verified["rule_pin"],"snapshot_fingerprint":verified["snapshot_fingerprint"],"source_commit":verified["source_commit"],"source_export_sha256":verified["files_sha256"],"neo4j":metadata,"database":a.database,"import_directory":str(import_dir),"loaded_nodes":counts["nodes"],"loaded_edges":counts["edges"],"cross_scope_edges":bad,"duration_seconds":round(time.perf_counter()-started,3)}
    print(json.dumps(report,indent=2))
if __name__=="__main__":main()

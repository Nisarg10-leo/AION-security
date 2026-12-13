"""Execute the lead-supplied read-only Person 3 workloads and save PROFILE evidence."""
from __future__ import annotations
import argparse, hashlib, json, os, platform, random, statistics, sys, time
from datetime import datetime, timezone
from pathlib import Path
from neo4j import GraphDatabase

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from veritas_graph.reference import parse_workloads, validate_export
from veritas_graph.benchmark import profile_tree, percentile

def env_config():
    env=dict(os.environ); path=ROOT/".env"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k,v=line.split("=",1);env.setdefault(k.strip(),v.strip().strip('"').strip("'"))
    if not env.get("NEO4J_PASSWORD"):raise RuntimeError("Set NEO4J_PASSWORD in .env or environment")
    return env

def digest(rows):
    payload=json.dumps(rows,sort_keys=True,separators=(",",":"),default=str,ensure_ascii=False).encode()
    return hashlib.sha256(payload).hexdigest()

def query_params(qid,p,scopes):
    if qid=="Q1":return {"scope":scopes["veritas-3"],"repository":p["repository"]}
    if qid=="Q2":return {"scope":scopes["veritas-3"],"claim":p["claim"]}
    if qid in ("Q3","Q7"):return {"scope":scopes["veritas-3"] if qid=="Q3" else scopes["prevent-5"],"asset":p["asset"]}
    if qid in ("Q4","Q6"):return {"scope":scopes["veritas-3"],"previousScope":scopes["veritas-2"],"decision":p["decision"]}
    if qid=="Q5":return {"scope":scopes["veritas-3"],"event":p["event"]}
    if qid=="Q8":return {"scope":scopes["prevent-5"],"change":p["change"]}
    raise ValueError(f"unknown workload {qid}")

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--iterations",type=int,default=20);ap.add_argument("--warmups",type=int,default=3)
    ap.add_argument("--seed",type=int,default=73021);ap.add_argument("--output",type=Path,default=ROOT/"integration/results/person3-workloads.json")
    a=ap.parse_args()
    if a.iterations<1 or a.warmups<1:ap.error("iterations and warmups must be positive")
    package=ROOT/"integration/lead-package";params=json.loads((package/"person-3/workload-parameters.json").read_text(encoding="utf-8"))
    scopes=params["scopes"]
    exports={key:validate_export(ROOT/"integration/exports"/name,package/"common/PINS.json") for key,name in (("veritas-2","veritas-2"),("veritas-3","veritas-3"),("prevent-5","prevent-5"))}
    workloads=parse_workloads(package/"person-3/workloads.cypher")
    env=env_config();driver=GraphDatabase.driver(env.get("NEO4J_URI","bolt://127.0.0.1:7687"),auth=(env.get("NEO4J_USER","neo4j"),env["NEO4J_PASSWORD"]))
    samples={w.query_id:{"title":w.title,"query":w.cypher,"params":query_params(w.query_id,params,scopes),"measurements":[]} for w in workloads}
    try:
        driver.verify_connectivity()
        with driver.session(database=env.get("NEO4J_DATABASE","neo4j")) as session:
            components=session.run("CALL dbms.components() YIELD name, versions, edition RETURN name, versions, edition").single().data()
            database=session._config.database or env.get("NEO4J_DATABASE","neo4j")
            scope_counts={}
            for key,scope in scopes.items():
                counts=session.run("MATCH (n:AionNode {scope:$scope}) OPTIONAL MATCH (n)-[e:AION_EDGE {scope:$scope}]->() RETURN count(DISTINCT n) AS nodes, count(DISTINCT e) AS edges",scope=scope).single().data()
                if counts["nodes"]!=exports[key]["node_count"] or counts["edges"]!=exports[key]["edge_count"]:raise RuntimeError(f"loaded scope mismatch for {key}: {counts}")
                scope_counts[key]={"scope":scope,"nodes":counts["nodes"],"edges":counts["edges"],"source_commit":exports[key]["source_commit"],"ontology_fingerprint":exports[key]["ontology_fingerprint"],"rule_pin":exports[key]["rule_pin"],"snapshot_fingerprint":exports[key]["snapshot_fingerprint"]}
            # Cache-warm each query before randomized measured rounds.
            for qid,s in samples.items():
                for _ in range(a.warmups):session.run(s["query"],**s["params"]).consume()
            rng=random.Random(a.seed);ids=list(samples)
            for _ in range(a.iterations):
                order=ids[:];rng.shuffle(order)
                for qid in order:
                    s=samples[qid];start=time.perf_counter();result=session.run(s["query"],**s["params"])
                    rows=[record.data() for record in result];summary=result.consume();elapsed=(time.perf_counter()-start)*1000
                    s["measurements"].append({"client_end_to_end_ms":elapsed,"server_available_after_ms":summary.result_available_after,"server_consumed_after_ms":summary.result_consumed_after,"row_count":len(rows),"output_sha256":digest(rows)})
                    s["output_rows"]=rows
            for qid,s in samples.items():
                summary=session.run("PROFILE "+s["query"],**s["params"]).consume()
                s["profile"]={"plan":profile_tree(summary.profile),"server_available_after_ms":summary.result_available_after,"server_consumed_after_ms":summary.result_consumed_after}
    finally:driver.close()
    per_query=[];all_latencies=[]
    for qid,s in samples.items():
        lat=[m["client_end_to_end_ms"] for m in s["measurements"]];all_latencies.extend(lat)
        per_query.append({"query_id":qid,"title":s["title"],"parameters":s["params"],"iteration_count":len(lat),"output_row_count":len(s["output_rows"]),"output_sha256":digest(s["output_rows"]),"output_rows":s["output_rows"],"client_latency_ms":{"median":statistics.median(lat),"p95_nearest_rank":percentile(lat,.95),"samples":lat},"server_available_after_ms":[m["server_available_after_ms"] for m in s["measurements"]],"server_consumed_after_ms":[m["server_consumed_after_ms"] for m in s["measurements"]],"profile":s["profile"]})
    report={"runner_version":"person3-official-workload-runner/v1","run_utc":datetime.now(timezone.utc).isoformat(),"python_version":platform.python_version(),"platform":platform.platform(),"workload_file_sha256":hashlib.sha256((package/"person-3/workloads.cypher").read_bytes()).hexdigest(),"parameter_file_sha256":hashlib.sha256((package/"person-3/workload-parameters.json").read_bytes()).hexdigest(),"pinned_source_commit":exports["veritas-3"]["source_commit"],"neo4j":components,"database":database,"scopes":scope_counts,"method":{"warmups_per_query":a.warmups,"measured_iterations_per_query":a.iterations,"query_order":"deterministic shuffled rounds","seed":a.seed,"concurrency":1,"timing":"client includes full result consumption; server available/consumed timings recorded; PROFILE is separate"},"query_count":len(per_query),"sample_count":sum(len(s["measurements"]) for s in samples.values()),"latency_summary_ms":{"median":statistics.median(all_latencies),"p95_nearest_rank":percentile(all_latencies,.95)},"queries":per_query}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,indent=2,default=str),encoding="utf-8");print(json.dumps(report,indent=2,default=str))
if __name__=="__main__":main()

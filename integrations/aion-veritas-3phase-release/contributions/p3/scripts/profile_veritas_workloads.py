"""Run pinned, parameterized Neo4j workload samples and capture PROFILE plans."""
from __future__ import annotations
import argparse,json,os,platform,random,statistics,sys,time
from datetime import datetime,timezone
from pathlib import Path
from neo4j import GraphDatabase
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from veritas_graph.benchmark import load_manifest,profile_tree,percentile,WorkloadError
from veritas_graph.reader import QDIR

def env_config():
    env=dict(os.environ);p=ROOT/".env"
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k,v=line.split("=",1);env.setdefault(k.strip(),v.strip().strip('"').strip("'"))
    if not env.get("NEO4J_PASSWORD"):raise RuntimeError("Set NEO4J_PASSWORD in .env or environment")
    return env

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("manifest",type=Path,help="Versioned workload JSON with fixture and ontology fingerprints")
    ap.add_argument("--output",type=Path,default=ROOT/"docs/veritas-profile-results.json")
    ap.add_argument("--iterations",type=int,default=20);ap.add_argument("--warmups",type=int,default=3)
    ap.add_argument("--seed",type=int,default=73021);ap.add_argument("--enable-veritas-prevent",action="store_true",help="explicitly enable phase 2 after approved extension contracts are installed")
    a=ap.parse_args()
    if a.iterations<1 or a.warmups<1:ap.error("iterations and warmups must both be positive")
    try:manifest,manifest_hash=load_manifest(a.manifest)
    except (OSError,WorkloadError) as exc:raise SystemExit(str(exc))
    if any(c["phase"]=="veritas_prevent" for c in manifest["workloads"]) and not a.enable_veritas_prevent:
        raise SystemExit("phase-2 decision/PREVENT samples are disabled until their approved contracts are installed; pass --enable-veritas-prevent only after integration")
    env=env_config();driver=GraphDatabase.driver(env.get("NEO4J_URI","bolt://127.0.0.1:7687"),auth=(env.get("NEO4J_USER","neo4j"),env["NEO4J_PASSWORD"]))
    cases=manifest["workloads"];rows_by_sample={};measurements={c["sample_id"]:[] for c in cases};profiles={}
    try:
        driver.verify_connectivity()
        with driver.session() as session:
            dbmeta=session.run("CALL dbms.components() YIELD name, versions, edition RETURN name, versions, edition").single().data()
            dbmeta["database_name"]=session.run("RETURN currentDatabase() AS name").single()["name"]
            queries={}
            for c in cases:
                query_name=c["operation"]
                if query_name not in queries:queries[query_name]=(QDIR/(query_name+".cypher")).read_text(encoding="utf-8")
                queries[query_name] # validates the fixed query exists before running
            # Warm each fixture sample once per warmup round, then deterministically shuffle
            # order on each measured round to reduce ordering/cache bias.
            for sample in cases:
                params=dict(sample["params"])
                if sample["operation"]=="modeled_exposures":params["asset_key"]="entity:"+params["asset_id"]
                for _ in range(a.warmups):session.run(queries[sample["operation"]],**params).consume()
            rng=random.Random(a.seed)
            for iteration in range(a.iterations):
                order=list(cases);rng.shuffle(order)
                for sample in order:
                    params=dict(sample["params"])
                    if sample["operation"]=="modeled_exposures":params["asset_key"]="entity:"+params["asset_id"]
                    start=time.perf_counter();result=session.run(queries[sample["operation"]],**params);record_count=0
                    for _ in result:record_count+=1
                    summary=result.consume();elapsed=(time.perf_counter()-start)*1000
                measurements[sample["sample_id"]].append({"client_end_to_end_ms":elapsed,"server_available_after_ms":summary.result_available_after,"server_consumed_after_ms":summary.result_consumed_after,"result_rows":record_count})
            # One actual PROFILE per workload sample; operators are emitted in the result.
            for sample in cases:
                params=dict(sample["params"])
                if sample["operation"]=="modeled_exposures":params["asset_key"]="entity:"+params["asset_id"]
                prof=session.run("PROFILE "+queries[sample["operation"]],**params);summary=prof.consume()
                profiles[sample["sample_id"]]={"profile":profile_tree(summary.profile),"server_available_after_ms":summary.result_available_after,"server_consumed_after_ms":summary.result_consumed_after}
    finally:driver.close()
    sample_results=[]
    for c in cases:
        ms=measurements[c["sample_id"]];lat=[m["client_end_to_end_ms"] for m in ms]
        counts=[m["result_rows"] for m in ms];expected=c.get("expected_row_count")
        sample_results.append({"sample_id":c["sample_id"],"phase":c["phase"],"operation":c["operation"],"iteration_count":len(ms),"expected_row_count":expected,"result_row_count_per_iteration":counts,"expected_row_count_matches":None if expected is None else all(n==expected for n in counts),"client_end_to_end_ms":{"mean":statistics.mean(lat),"median":statistics.median(lat),"p95_nearest_rank":percentile(lat,.95),"samples":lat},"server_available_after_ms":[m["server_available_after_ms"] for m in ms],"server_consumed_after_ms":[m["server_consumed_after_ms"] for m in ms],**profiles[c["sample_id"]]})
    by_op={}
    for result in sample_results:by_op.setdefault(result["operation"],[]).extend(result["client_end_to_end_ms"]["samples"])
    output={"runner_version":"veritas-profile-runner/v0","run_utc":datetime.now(timezone.utc).isoformat(),"python_version":platform.python_version(),"platform":platform.platform(),"manifest_sha256":manifest_hash,"dataset":manifest["dataset"],"ontology_pins":manifest["ontology_pins"],"contract_pins":manifest["contract_pins"],"neo4j":dbmeta,"method":{"warmup_runs_per_sample":a.warmups,"measured_iterations_per_sample":a.iterations,"order":"deterministic shuffled round-robin","seed":a.seed,"concurrency":1,"timing":"client wall time includes result consumption; server timings reported separately; PROFILE is one additional execution per sample"},"sample_count":len(cases),"measurement_count":sum(map(len,measurements.values())),"operation_summary":{k:{"measurement_count":len(v),"mean_ms":statistics.mean(v),"median_ms":statistics.median(v),"p95_nearest_rank_ms":percentile(v,.95)} for k,v in by_op.items()},"samples":sample_results}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(output,indent=2),encoding="utf-8");print(json.dumps(output,indent=2))
    if any(r["expected_row_count_matches"] is False for r in sample_results):raise SystemExit("one or more expected row counts did not match; profile artifact was saved")
if __name__=="__main__":main()

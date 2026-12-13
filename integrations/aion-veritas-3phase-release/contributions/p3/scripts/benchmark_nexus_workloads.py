"""Benchmark the four D004-B NEXUS reads with the established P3 protocol."""
from __future__ import annotations
import argparse,hashlib,json,os,platform,random,statistics,sys,time
from datetime import datetime,timezone
from pathlib import Path
from neo4j import GraphDatabase
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from veritas_graph.benchmark import percentile,profile_tree
from veritas_graph.nexus_reader import NexusReader,QUERY_DIR

def env_config():
 e=dict(os.environ);p=ROOT/".env"
 if p.exists():
  for line in p.read_text(encoding="utf-8").splitlines():
   if "=" in line and not line.lstrip().startswith("#"):
    k,v=line.split("=",1);e.setdefault(k.strip(),v.strip().strip('"').strip("'"))
 if not e.get("NEO4J_PASSWORD"):raise RuntimeError("Set NEO4J_PASSWORD in .env or environment")
 return e
def digest(rows):return hashlib.sha256(json.dumps(rows,sort_keys=True,separators=(",",":"),ensure_ascii=False,default=str).encode()).hexdigest()
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("--iterations",type=int,default=20);ap.add_argument("--warmups",type=int,default=3);ap.add_argument("--seed",type=int,default=73021);ap.add_argument("--output",type=Path,default=ROOT/"integration/results/nexus-workloads.json");a=ap.parse_args()
 if a.iterations<1 or a.warmups<1:ap.error("iterations and warmups must be positive")
 summary=json.loads((ROOT/"integration/exports/nexus-export-summary.json").read_text(encoding="utf-8"));scopes={x["context"]["scope"]["through_sequence"]:x["scope"] for x in summary["scopes"]}
 if sorted(scopes)!=list(range(3,14)):raise SystemExit("expected all eleven NEXUS accepted cutoffs 3..13")
 demo=json.loads((ROOT/"integration/results/nexus-demo.json").read_text(encoding="utf-8"));expected=demo["trajectory"]
 source=json.loads((ROOT/"integration/lead-package-d004b/domains/cybersecurity/nexus/results.json").read_text(encoding="utf-8"));guard_id=source["guardrail_versions"][0]["guardrail_id"]
 combined="synthetic:veritas:nexus-combined-main"
 cases={
  "combined_assessment":{"method":"combined_assessment","args":(scopes[5],combined)},
  "combined_provenance":{"method":"combined_provenance","args":(scopes[5],combined)},
  "guardrail_dependencies":{"method":"guardrail_dependencies","args":(scopes[12],guard_id)},
  "historical_states":{"method":"historical_states","args":(combined,3,13)},
 }
 env=env_config();driver=GraphDatabase.driver(env.get("NEO4J_URI","bolt://127.0.0.1:7687"),auth=(env.get("NEO4J_USER","neo4j"),env["NEO4J_PASSWORD"]));reader=NexusReader(driver,env.get("NEO4J_DATABASE","neo4j"))
 def execute(name,case):return getattr(reader,case["method"])(*case["args"])
 times={k:[] for k in cases};last={};profiles={}
 try:
  driver.verify_connectivity()
  with driver.session(database=env.get("NEO4J_DATABASE","neo4j")) as s:
   neo=s.run("CALL dbms.components() YIELD name,versions,edition RETURN name,versions,edition").single().data()
   counts={}
   for seq,scope in scopes.items():
    row=s.run("MATCH (n:AionNode {scope:$scope}) OPTIONAL MATCH (n)-[r]->(m:AionNode {scope:$scope}) RETURN count(DISTINCT n) AS nodes,count(DISTINCT r) AS edges",scope=scope).single().data()
    expected_scope=next(x for x in summary["scopes"] if x["context"]["scope"]["through_sequence"]==seq)
    if (row["nodes"],row["edges"])!=(expected_scope["nodes"],expected_scope["edges"]):raise RuntimeError(f"NEXUS scope count mismatch at sequence {seq}")
    counts[str(seq)]={"scope":scope,"nodes":row["nodes"],"edges":row["edges"]}
  for name,c in cases.items():
   for _ in range(a.warmups):execute(name,c)
  rng=random.Random(a.seed);names=list(cases)
  for _ in range(a.iterations):
   order=names[:];rng.shuffle(order)
   for name in order:
    start=time.perf_counter();rows=execute(name,cases[name]);elapsed=(time.perf_counter()-start)*1000;times[name].append(elapsed);last[name]=rows
  with driver.session(database=env.get("NEO4J_DATABASE","neo4j")) as s:
   for name,c in cases.items():
    params={"limit":100}
    if name in {"combined_assessment","combined_provenance"}:params.update(scope=c["args"][0],combined_id=c["args"][1])
    elif name=="guardrail_dependencies":params.update(scope=c["args"][0],guardrail_id=c["args"][1])
    else:params.update(combined_id=c["args"][0],from_sequence=c["args"][1],to_sequence=c["args"][2])
    profiles[name]=profile_tree(s.run("PROFILE "+QUERY_DIR.joinpath(name+".cypher").read_text(encoding="utf-8"),**params).consume().profile)
 finally:driver.close()
 if not last["combined_assessment"] or not last["combined_provenance"] or not last["guardrail_dependencies"]:raise RuntimeError("NEXUS workload returned an empty required fixture result")
 provenance=last["combined_provenance"][0]
 if not provenance["requirement_ids"] or not provenance["supporting_derivation_ids"] or not provenance["evidence_ids"]:raise RuntimeError("combined proof provenance is incomplete")
 if last["guardrail_dependencies"][0]["status"]!="ACTIVE":raise RuntimeError("expected active cutoff-12 guardrail dependencies")
 if {str(x["recorded_sequence"]):x["core_status"] for x in last["historical_states"]}!=expected:raise RuntimeError("NEXUS historical states differ from independent development expectations")
 details=[]
 for name,rows in last.items():
  slim=[]
  for row in rows:
   slim.append({k:v for k,v in row.items() if k not in {"assessment_result","ontology_record","core_result"}})
  lat=times[name];details.append({"workload":name,"parameters":cases[name]["args"],"iteration_count":len(lat),"row_count":len(rows),"output_sha256":digest(rows),"result_rows":slim,"client_latency_ms":{"median":statistics.median(lat),"p95_nearest_rank":percentile(lat,.95),"samples":lat},"profile":profiles[name]})
 all_times=[x for batch in times.values() for x in batch]
 result={"benchmark_version":"d004b-nexus-workloads/v1","run_utc":datetime.now(timezone.utc).isoformat(),"python_version":platform.python_version(),"platform":platform.platform(),"neo4j":neo,"database":env.get("NEO4J_DATABASE","neo4j"),"source_commit":json.loads((ROOT/"integration/lead-package-d004b/RELEASE.json").read_text())["nexus_commit"],"ontology_fingerprint":"704a2b141fc4ceeb3ae6b83c311f54700e320ba0e1d8e032a81da9c2b9e74afc","rule_fingerprint":"b4c1d079b30048523954042d361352a901279e3e971cd026accc2ce69bd29035","scopes":counts,"method":{"warmups_per_workload":a.warmups,"iterations_per_workload":a.iterations,"sample_count":len(all_times),"profile_count":len(cases),"order":"deterministic shuffled rounds","seed":a.seed,"concurrency":1,"timing":"client wall time includes result consumption; PROFILE is separate"},"latency_summary_ms":{"median":statistics.median(all_times),"p95_nearest_rank":percentile(all_times,.95)},"workloads":details,"no_new_indexes":True}
 a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2,default=str),encoding="utf-8");print(json.dumps({k:v for k,v in result.items() if k!="scopes"},indent=2,default=str))
if __name__=="__main__":main()

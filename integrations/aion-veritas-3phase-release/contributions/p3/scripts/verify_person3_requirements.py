"""Exercise the four requested APIs, schema, profiles, and loaded pinned scopes."""
from __future__ import annotations
import argparse,json,os,platform,random,statistics,sys,time
from datetime import datetime,timezone
from pathlib import Path
from neo4j import GraphDatabase
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from veritas_graph.benchmark import profile_tree,percentile
from veritas_graph.person3_reader import Person3Reader,QUERY_DIR

def env_config():
    env=dict(os.environ);p=ROOT/".env"
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k,v=line.split("=",1);env.setdefault(k.strip(),v.strip().strip('"').strip("'"))
    if not env.get("NEO4J_PASSWORD"):raise RuntimeError("Set NEO4J_PASSWORD in .env or environment")
    return env

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("--iterations",type=int,default=20);ap.add_argument("--warmups",type=int,default=3);ap.add_argument("--output",type=Path,default=ROOT/"integration/results/requirements-verification.json");a=ap.parse_args()
    if a.iterations<1 or a.warmups<1:ap.error("iterations and warmups must be positive")
    pkg=ROOT/"integration/lead-package";p=json.loads((pkg/"person-3/workload-parameters.json").read_text(encoding="utf-8"));sc=p["scopes"]
    cases={
      "relevant_exposures":(sc["veritas-3"],p["asset"]),
      "assessment_evidence":(sc["veritas-3"],"synthetic:veritas:assessment-checkout"),
      "decisions_for_evidence":(sc["veritas-3"],"synthetic:d001:evidence-a1"),
      "decision_states":(sc["veritas-3"],p["decision"],sc["veritas-2"]),
    }
    env=env_config();driver=GraphDatabase.driver(env.get("NEO4J_URI","bolt://127.0.0.1:7687"),auth=(env.get("NEO4J_USER","neo4j"),env["NEO4J_PASSWORD"]))
    reader=Person3Reader(driver,env.get("NEO4J_DATABASE","neo4j"));checks={};results=[]
    try:
        driver.verify_connectivity()
        with driver.session(database=env.get("NEO4J_DATABASE","neo4j")) as session:
            server=session.run("CALL dbms.components() YIELD name,versions,edition RETURN name,versions,edition").single().data()
            c=session.run("SHOW CONSTRAINTS YIELD name,type,labelsOrTypes,properties RETURN name,type,labelsOrTypes,properties").data()
            checks["scoped_node_key_uniqueness"]=any(x["type"]=="UNIQUENESS" and x["labelsOrTypes"]==["AionNode"] and x["properties"]==["scope","node_key"] for x in c)
            idx=session.run("SHOW INDEXES YIELD name,state,labelsOrTypes,properties RETURN name,state,labelsOrTypes,properties").data()
            indexed_labels={"RdfBusinessAsset","AionAssessment","AionAssertion","AionEvidence","AionDecision"}
            ready={x["labelsOrTypes"][0] for x in idx if x["state"]=="ONLINE" and x["labelsOrTypes"] and x["properties"]==["scope","id"]}
            checks["workload_scope_id_indexes"] = indexed_labels.issubset(ready)
            count_rows=[]
            for name,scope in sc.items():
                n=session.run("MATCH (x:AionNode {scope:$scope}) RETURN count(x) AS n",scope=scope).single()["n"]
                count_rows.append({"scope_name":name,"scope":scope,"nodes":n})
            checks["all_three_scopes_loaded"]=len(count_rows)==3 and all(x["nodes"]>0 for x in count_rows)
        # Use only the public, bounded read API. Profile each exact fixed query
        # separately from the timed reads.
        def call(name,args):
            if name=="relevant_exposures":return reader.relevant_exposures(*args)
            if name=="assessment_evidence":return reader.assessment_evidence(*args)
            if name=="decisions_for_evidence":return reader.decisions_for_evidence(*args)
            return reader.decision_states(*args)
        measurements={k:[] for k in cases};rows_by={}
        for name,args in cases.items():
            for _ in range(a.warmups):call(name,args)
        rng=random.Random(144051)
        for _ in range(a.iterations):
            order=list(cases);rng.shuffle(order)
            for name in order:
                start=time.perf_counter();rows=call(name,cases[name]);elapsed=(time.perf_counter()-start)*1000
                measurements[name].append(elapsed);rows_by[name]=rows
        plans={}
        with driver.session(database=env.get("NEO4J_DATABASE","neo4j")) as session:
            for name,args in cases.items():
                q=QUERY_DIR.joinpath(name+".cypher").read_text(encoding="utf-8")
                if name in ("relevant_exposures","assessment_evidence","decisions_for_evidence"):
                    keys=("scope","asset_id" if name=="relevant_exposures" else "assessment_id" if name=="assessment_evidence" else "evidence_id")
                    bound=dict(zip(keys,args))
                else:bound=dict(scope=args[0],decision_id=args[1],historical_scope=args[2])
                bound["limit"]=100
                summary=session.run("PROFILE "+q,**bound).consume();plans[name]=profile_tree(summary.profile)
        checks["exposure_query_returns_modeled_status"]=bool(rows_by["relevant_exposures"]) and all("core_status" in x for x in rows_by["relevant_exposures"])
        checks["assessment_evidence_traversal_returns_citations"]=bool(rows_by["assessment_evidence"]) and all(x.get("evidence_id") for x in rows_by["assessment_evidence"])
        checks["evidence_dependency_finds_decisions"]=bool(rows_by["decisions_for_evidence"]) and all(x.get("decision_id") for x in rows_by["decisions_for_evidence"])
        st=rows_by["decision_states"]
        checks["historical_and_current_decision_states"]=bool(st and st[0].get("historical_status") and st[0].get("current_status"))
        checks["profile_captured_for_each_api"]=all(isinstance(plans[k],dict) and plans[k].get("operator") for k in cases)
        official=json.loads((ROOT/"integration/results/person3-workloads.json").read_text(encoding="utf-8"))
        checks["official_eight_workloads_160_samples_and_profiles"]=official.get("sample_count")==160 and len(official.get("queries",[]))==8 and all(q.get("profile",{}).get("plan") for q in official["queries"])
        query_details=[]
        for name in cases:
            times=measurements[name];r=rows_by[name]
            # Keep API result identifiers/statuses; avoid duplicating full evidence payloads.
            slim=[]
            for row in r:
                slim.append({k:v for k,v in row.items() if k not in {"provenance","current_proof","historical_proof"}})
            def operators(n):return [n.get("operator")]+sum((operators(x) for x in n.get("children",[])),[])
            ops=operators(plans[name])
            query_details.append({"query":name,"parameters":cases[name],"iterations":len(times),"returned_rows":len(r),"identifiers_and_statuses":slim,"client_ms":{"median":statistics.median(times),"p95_nearest_rank":percentile(times,.95),"samples":times},"profile_operators":ops,"profile":plans[name]})
        out={"verification_version":"person3-requirements/v1","created_at_utc":datetime.now(timezone.utc).isoformat(),"python":platform.python_version(),"neo4j":server,"checks":checks,"passed":sum(bool(v) for v in checks.values()),"check_count":len(checks),"all_passed":all(checks.values()),"scope_node_counts":count_rows,"method":{"warmups_per_query":a.warmups,"iterations_per_query":a.iterations,"samples":sum(len(v) for v in measurements.values()),"single_client":True,"profiles_per_query":len(cases)},"queries":query_details,"projection_refresh":{"mode":"rebuild immutable scope from accepted Core ledger and add it with the validated loader","automatic_event_subscription":False}}
        a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(out,indent=2,default=str),encoding="utf-8");print(json.dumps({k:v for k,v in out.items() if k not in {"queries"}},indent=2,default=str))
        if not out["all_passed"]:raise SystemExit("one or more requirement checks failed")
    finally:driver.close()
if __name__=="__main__":main()

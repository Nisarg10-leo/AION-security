from __future__ import annotations
import argparse,json,os
import sys
import hashlib
from pathlib import Path
from neo4j import GraphDatabase
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from veritas_graph import Neo4jProjector
def connect():
    env=dict(os.environ)
    p=ROOT/".env"
    if p.exists():
        for line in p.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k,v=line.split("=",1);env.setdefault(k.strip(),v.strip().strip('"'))
    password=env.get("NEO4J_PASSWORD")
    if not password: raise SystemExit("Set NEO4J_PASSWORD in .env or environment.")
    return GraphDatabase.driver(env.get("NEO4J_URI","bolt://127.0.0.1:7687"),auth=(env.get("NEO4J_USER","neo4j"),password))
def main():
    ap=argparse.ArgumentParser(description="Provisional local VERITAS projection adapter")
    sub=ap.add_subparsers(dest="cmd",required=True);sub.add_parser("init")
    check=sub.add_parser("validate",help="Validate one provisional accepted Core projection batch without writing it")
    check.add_argument("batch",type=Path)
    load=sub.add_parser("load");load.add_argument("batch",type=Path)
    args=ap.parse_args()
    if args.cmd=="validate":
        from veritas_graph.projector import validate_batch,ContractError
        try:
            raw=args.batch.read_bytes();batch=json.loads(raw);validate_batch(batch)
        except (OSError,json.JSONDecodeError,ContractError) as exc:raise SystemExit(f"batch rejected: {exc}")
        print(json.dumps({"valid":True,"validation_profile":"provisional-v0","sha256":hashlib.sha256(raw).hexdigest(),"counts":{k:len(batch.get(k,[])) for k in ("entities","evidence","claims","decisions","derivations")}},indent=2));return
    with connect() as driver:
        projector=Neo4jProjector(driver)
        if args.cmd=="init":projector.initialize();print("VERITAS projection constraints/indexes initialized")
        else:print(json.dumps(projector.apply_accepted_batch(json.loads(args.batch.read_text())).__dict__,default=str))
if __name__=="__main__":main()

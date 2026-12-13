"""Validate and add one immutable NEXUS scope to the D004-A Neo4j projection."""
from __future__ import annotations
import argparse,csv,json,os,re,shutil,sys,time
from pathlib import Path
from neo4j import GraphDatabase
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from veritas_graph.reference import sha256_file

class LoadError(ValueError):pass
def statements(text):
 clean="\n".join(x for x in text.splitlines() if not x.lstrip().startswith("//"));chunks=[x.strip() for x in clean.split(";") if x.strip()]
 if not chunks or any(re.search(r"\b(DROP|DELETE|DETACH)\b",x,re.I) for x in chunks):raise LoadError("empty or destructive generated loader")
 return chunks
def env_config():
 env=dict(os.environ);p=ROOT/".env"
 if p.exists():
  for line in p.read_text(encoding="utf-8").splitlines():
   if "=" in line and not line.lstrip().startswith("#"):
    k,v=line.split("=",1);env.setdefault(k.strip(),v.strip().strip('"').strip("'"))
 if not env.get("NEO4J_PASSWORD"):raise LoadError("Set NEO4J_PASSWORD in .env or environment")
 return env
def validate(export:Path,release_path:Path):
 try:
  manifest=json.loads((export/"scope-manifest.json").read_text(encoding="utf-8"));mapping=json.loads((export/"ontology-map.json").read_text(encoding="utf-8"));release=json.loads(release_path.read_text(encoding="utf-8"))
 except (OSError,json.JSONDecodeError) as e:raise LoadError(f"cannot read export pins: {e}") from e
 scope=manifest.get("scope");context=manifest.get("context",{})
 if not isinstance(scope,str) or not re.fullmatch(r"[0-9a-f]{64}",scope):raise LoadError("invalid scope hash")
 if manifest.get("scenario")!="nexus" or manifest.get("source_commit")!=release.get("nexus_commit"):raise LoadError("scenario or source commit differs from NEXUS release")
 if mapping.get("fingerprint")!=context.get("ontology_fingerprint") or mapping.get("version")!=context.get("ontology_version"):raise LoadError("ontology map differs from scope pins")
 if context.get("ontology_version")!="https://aion.example/cybersecurity/nexus-v1":raise LoadError("unexpected NEXUS ontology version")
 if context.get("rule_pin",{}).get("fingerprint")!="b4c1d079b30048523954042d361352a901279e3e971cd026accc2ce69bd29035":raise LoadError("rule pin differs from approved D004-B package")
 try:csv.field_size_limit(20_000_000)
 except OverflowError:csv.field_size_limit(2_147_483_647)
 with (export/"nodes.csv").open(encoding="utf-8",newline="") as f:
  reader=csv.DictReader(f);need={"scope","key","label","id","status","sequence","json"}
  if not need.issubset(reader.fieldnames or []):raise LoadError("nodes.csv missing required columns")
  nodes=list(reader)
 with (export/"edges.csv").open(encoding="utf-8",newline="") as f:
  reader=csv.DictReader(f);need={"scope","key","from_key","to_key","rel_type","predicate","assertion_id","role"}
  if not need.issubset(reader.fieldnames or []):raise LoadError("edges.csv missing required columns")
  edges=list(reader)
 if len(nodes)!=manifest.get("nodes") or len(edges)!=manifest.get("edges"):raise LoadError("row count differs from scope manifest")
 allowed=set(mapping.get("classes",{}).values())|{"AionScope","AionAssertion","AionEvidence","AionCommit","AionEvent","AionConclusion","AionDerivation","AionDecision","AionAssessment","AionDecisionChange","AionGuardrail","AionGate","AionNexusResult","AionNexusChange","AionNexusProofReference"}
 keys=set()
 for row in nodes:
  if row["scope"]!=scope or row["key"] in keys or not row["key"].startswith(row["label"]+":"):raise LoadError("node scope, key uniqueness, or typed label key failed")
  if row["label"] not in allowed:raise LoadError(f"unmapped node label: {row['label']}")
  keys.add(row["key"])
  try:json.loads(row["json"])
  except json.JSONDecodeError as e:raise LoadError(f"invalid canonical detail JSON at {row['key']}") from e
 edge_keys=set()
 for row in edges:
  if row["scope"]!=scope or row["key"] in edge_keys:raise LoadError("edge scope or key uniqueness failed")
  if row["from_key"] not in keys or row["to_key"] not in keys:raise LoadError("edge references missing scoped endpoint")
  if row["rel_type"] not in {"AION_EDGE","AION_LINK"}:raise LoadError("unsupported projection relationship")
  edge_keys.add(row["key"])
 return manifest,mapping,{"nodes":len(nodes),"edges":len(edges),"files_sha256":{n:sha256_file(export/n) for n in ("nodes.csv","edges.csv","load.cypher","scope-manifest.json","ontology-map.json")}}
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("export",type=Path);ap.add_argument("--release",type=Path,default=ROOT/"integration/lead-package-d004b/RELEASE.json");ap.add_argument("--import-dir",type=Path);ap.add_argument("--database",default="neo4j");a=ap.parse_args()
 export=a.export.resolve();manifest,mapping,verified=validate(export,a.release.resolve());env=env_config()
 if a.import_dir:imp=a.import_dir.resolve()
 else:imp=Path(os.environ.get("LOCALAPPDATA",Path.home()))/"AION/neo4j/neo4j-community-5.26.35/import"
 imp.mkdir(parents=True,exist_ok=True);scope=manifest["scope"];prefix="aion_nexus_"+scope[:12];node=imp/(prefix+"_nodes.csv");edge=imp/(prefix+"_edges.csv")
 if node.exists() or edge.exists():raise LoadError("refusing to overwrite temporary CSV names")
 shutil.copyfile(export/"nodes.csv",node);shutil.copyfile(export/"edges.csv",edge)
 cypher=(export/"load.cypher").read_text(encoding="utf-8").replace("file:///nodes.csv",f"file:///{node.name}").replace("file:///edges.csv",f"file:///{edge.name}")
 driver=GraphDatabase.driver(env.get("NEO4J_URI","bolt://127.0.0.1:7687"),auth=(env.get("NEO4J_USER","neo4j"),env["NEO4J_PASSWORD"]));start=time.perf_counter()
 try:
  driver.verify_connectivity()
  with driver.session(database=a.database) as s:
   metadata=s.run("CALL dbms.components() YIELD name,versions,edition RETURN name,versions,edition").single().data()
   for q in statements(cypher):s.run(q).consume()
   count=s.run("MATCH (n:AionNode {scope:$s}) OPTIONAL MATCH (n)-[r]->(m:AionNode {scope:$s}) RETURN count(DISTINCT n) AS nodes,count(DISTINCT r) AS edges",s=scope).single().data()
   foreign=s.run("MATCH (n:AionNode {scope:$s})-[r]->(m:AionNode) WHERE m.scope<>$s RETURN count(r) AS n",s=scope).single()["n"]
   if count["nodes"]!=verified["nodes"] or count["edges"]!=verified["edges"] or foreign:raise LoadError(f"post-load parity failed: actual={count}; expected={verified}; foreign_edges={foreign}")
 finally:
  driver.close();node.unlink(missing_ok=True);edge.unlink(missing_ok=True)
 report={"loader_version":"d004b-nexus-loader/v1","scope":scope,"sequence":manifest["context"]["scope"]["through_sequence"],"result":manifest["result"],"expected_counts":verified,"actual_counts":count,"cross_scope_edges":foreign,"neo4j":metadata,"database":a.database,"duration_seconds":round(time.perf_counter()-start,3)}
 print(json.dumps(report,indent=2))
if __name__=="__main__":main()

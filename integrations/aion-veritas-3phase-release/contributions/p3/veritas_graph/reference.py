"""Readers for the lead-supplied, versioned Person 3 graph export."""
from __future__ import annotations
import csv, hashlib, json, re
from dataclasses import dataclass
from pathlib import Path

META_LABELS={"AionScope","AionAssertion","AionEvidence","AionCommit","AionEvent","AionConclusion","AionDerivation","AionDecision","AionAssessment","AionDecisionChange","AionGuardrail","AionGate"}
READ_ONLY_FORBIDDEN=re.compile(r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|LOAD|INSERT)\b",re.I)

class ReferenceError(ValueError):pass

@dataclass(frozen=True)
class Workload:
    query_id:str
    title:str
    cypher:str

def sha256_file(path:Path)->str:return hashlib.sha256(path.read_bytes()).hexdigest()

def validate_export(export:Path, pins_path:Path)->dict:
    # detail_json can include full synthetic evidence payloads larger than the
    # csv module's conservative default limit.
    try:csv.field_size_limit(20_000_000)
    except OverflowError:csv.field_size_limit(2_147_483_647)
    try:
        manifest=json.loads((export/"scope-manifest.json").read_text(encoding="utf-8"))
        pins=json.loads(pins_path.read_text(encoding="utf-8"))
        ontology=json.loads((export/"ontology-map.json").read_text(encoding="utf-8"))
    except (OSError,json.JSONDecodeError) as exc:raise ReferenceError(f"cannot read scoped export metadata: {exc}") from exc
    scope=manifest.get("scope");scenario=manifest.get("scenario");ctx=manifest.get("context",{})
    if not isinstance(scope,str) or not re.fullmatch(r"[0-9a-f]{64}",scope):raise ReferenceError("scope must be a lower-case SHA-256")
    if manifest.get("source_commit")!=pins.get("source_commit"):raise ReferenceError("graph export source commit differs from pinned release")
    pin_name="d001" if scenario=="d001" else "veritas"
    official=pins.get(pin_name,{})
    if ctx.get("ontology_fingerprint")!=official.get("ontology_fingerprint") or ctx.get("ontology_version")!=official.get("ontology_version"):
        raise ReferenceError(f"scope ontology pin does not match authoritative {pin_name} pin")
    if ontology.get("fingerprint")!=official.get("ontology_fingerprint") or ontology.get("version")!=official.get("ontology_version"):
        raise ReferenceError("export ontology map does not match authoritative package pins")
    classes=ontology.get("classes")
    if not isinstance(classes,dict) or not classes:raise ReferenceError("ontology export contains no mapped classes")
    node_path,edge_path=export/"nodes.csv",export/"edges.csv"
    with node_path.open(encoding="utf-8",newline="") as f:
        reader=csv.DictReader(f);required={"scope","key","label","id","status","datatype","value","predicate","sequence","json"}
        if not required.issubset(set(reader.fieldnames or [])):raise ReferenceError("nodes.csv header does not match the Person 3 export")
        nodes=list(reader)
    with edge_path.open(encoding="utf-8",newline="") as f:
        reader=csv.DictReader(f);required={"scope","key","from_key","to_key","predicate","assertion_id"}
        if not required.issubset(set(reader.fieldnames or [])):raise ReferenceError("edges.csv header does not match the Person 3 export")
        edges=list(reader)
    if len(nodes)!=manifest.get("nodes") or len(edges)!=manifest.get("edges"):raise ReferenceError("CSV row counts do not match scope manifest")
    node_keys=set();labels={"AionNode",*META_LABELS,*classes.values()}
    for row in nodes:
        if row["scope"]!=scope:raise ReferenceError("node scope differs from manifest")
        if not row["key"] or row["key"] in node_keys:raise ReferenceError("node key is empty or duplicated")
        node_keys.add(row["key"])
        if row["label"] not in labels:raise ReferenceError(f"node label is not mapped by pinned ontology/export: {row['label']}")
        if not row["key"].startswith(row["label"]+":"):raise ReferenceError("node key is not namespaced by its record label")
        try:json.loads(row["json"])
        except json.JSONDecodeError as exc:raise ReferenceError(f"malformed canonical node detail JSON at {row['key']}") from exc
    edge_keys=set()
    for row in edges:
        if row["scope"]!=scope:raise ReferenceError("edge scope differs from manifest")
        if row["key"] in edge_keys:raise ReferenceError("edge digest is duplicated")
        edge_keys.add(row["key"])
        if row["from_key"] not in node_keys or row["to_key"] not in node_keys:raise ReferenceError("edge has an endpoint missing from nodes.csv")
    return {"scope":scope,"scenario":scenario,"sequence":ctx.get("scope",{}).get("through_sequence"),"valid_at":ctx.get("scope",{}).get("valid_at"),"ontology_fingerprint":official["ontology_fingerprint"],"rule_pin":ctx.get("rule_pin"),"snapshot_fingerprint":ctx.get("snapshot_fingerprint"),"source_commit":manifest["source_commit"],"node_count":len(nodes),"edge_count":len(edges),"files_sha256":{n:sha256_file(export/n) for n in ("nodes.csv","edges.csv","ontology-map.json","load.cypher","scope-manifest.json")}}

def parse_workloads(path:Path)->list[Workload]:
    text=path.read_text(encoding="utf-8")
    matches=list(re.finditer(r"(?m)^//\s*(Q\d+)\.\s*(.+?)\s*$",text))
    if not matches:raise ReferenceError("no numbered workload sections found")
    results=[]
    for i,m in enumerate(matches):
        section=text[m.end():(matches[i+1].start() if i+1<len(matches) else len(text))]
        lines=[line for line in section.splitlines() if not line.lstrip().startswith("//")]
        query="\n".join(lines).strip()
        query=re.sub(r"^PROFILE\s+","",query,flags=re.I).strip()
        if query.endswith(";"):query=query[:-1].rstrip()
        if not query or not re.search(r"\bMATCH\b",query,re.I) or not re.search(r"\bRETURN\b",query,re.I):raise ReferenceError(f"{m.group(1)} is not a complete read query")
        if READ_ONLY_FORBIDDEN.search(query):raise ReferenceError(f"{m.group(1)} is not read-only")
        results.append(Workload(m.group(1),m.group(2),query))
    if [q.query_id for q in results]!=[f"Q{i}" for i in range(1,9)]:raise ReferenceError("expected the eight fixed Person 3 workload queries Q1-Q8")
    return results

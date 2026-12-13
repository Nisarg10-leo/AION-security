"""Append-only projection adapter. Core owns validation and decisions."""
from __future__ import annotations
import hashlib, json
from dataclasses import dataclass
from typing import Any

class ContractError(ValueError): pass

def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def _digest(value: Any) -> str:
    return hashlib.sha256(_json(value).encode()).hexdigest()

def validate_batch(batch: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(batch,dict): raise ContractError("projection batch must be a JSON object")
    if batch.get("api_version") != "aion-veritas-graph-projection/v0":
        raise ContractError("unsupported api_version; this provisional adapter is not a Core contract")
    event = batch.get("core_event")
    if not isinstance(event, dict) or event.get("status") != "accepted":
        raise ContractError("only accepted Core events may update this projection")
    if not isinstance(event.get("id"),str) or not event["id"].strip() or not isinstance(event.get("sequence"), int) or isinstance(event["sequence"],bool) or event["sequence"] < 0:
        raise ContractError("core_event requires stable id and non-negative integer sequence")
    if not isinstance(event.get("digest"),str) or not event["digest"].strip():
        raise ContractError("core_event digest is required")
    pins = batch.get("ontology_pins")
    if not isinstance(pins, dict) or not pins or not all(isinstance(k,str) and k and isinstance(v,str) and v for k,v in pins.items()):
        raise ContractError("ontology_pins must carry caller-supplied ontology identifiers")
    if batch.get("decisions"):
        raise ContractError("decision assurance/PREVENT projection is deferred until phase-2 contracts are approved")
    for name in ("entities", "evidence", "claims", "decisions", "derivations"):
        rows = batch.get(name, [])
        if not isinstance(rows, list): raise ContractError(f"{name} must be a list")
        seen = set()
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("id"),str) or not row["id"].strip(): raise ContractError(f"{name} row requires stable string ID")
            if row["id"] in seen: raise ContractError(f"duplicate {name} id: {row['id']}")
            seen.add(row["id"])
    evidence_ids = {r["id"] for r in batch.get("evidence", [])}
    for claim in batch.get("claims", []):
        if not isinstance(claim.get("class_id"),str) or not claim["class_id"] or not isinstance(claim.get("predicate_id"),str) or not claim["predicate_id"]:
            raise ContractError("claims require ontology class_id and predicate_id copied from authoritative ontology")
        if not isinstance(claim.get("evidence_ids"), list) or not all(isinstance(e,str) and e for e in claim["evidence_ids"]): raise ContractError("claims require ordered string evidence_ids")
        if len(set(claim["evidence_ids"]))!=len(claim["evidence_ids"]): raise ContractError("claim evidence_ids must not contain duplicates")
        if any(e not in evidence_ids for e in claim["evidence_ids"]): raise ContractError("claim references evidence absent from this batch")
        if claim.get("core_status") != "accepted": raise ContractError("only Core-accepted claims may be projected")
        if not isinstance(claim.get("modeled_edges", []), list): raise ContractError("modeled_edges must be a list")
        for edge in claim.get("modeled_edges", []):
            if not isinstance(edge,dict): raise ContractError("each modeled edge must be an object")
            if not isinstance(edge.get("subject_id"),str) or not isinstance(edge.get("object_id"),str): raise ContractError("modeled edge endpoints must be stable string IDs")
            if edge.get("subject_id") not in {r["id"] for r in batch.get("entities", [])} or edge.get("object_id") not in {r["id"] for r in batch.get("entities", [])}:
                raise ContractError("modeled edge endpoints must reference entities in this batch")
    return batch

def _node(kind: str, row: dict, seq: int, ontology: dict) -> dict:
    props = {''.join([part[:1].upper()+part[1:] if i else part for i,part in enumerate(k.split('_'))]): v for k, v in row.items() if k not in {"id", "evidence_ids", "dependency_ids", "derivation_ids", "modeled_edges"}}
    source_id = row.get("revision_id", row["id"]) if kind in {"claim_revision", "decision_revision"} else row["id"]
    props.update(id=f"{kind}:{source_id}", kind=kind, sourceId=source_id, txSequence=seq,
                 ontologyPinsJson=_json(ontology), recordDigest=_digest(row))
    if kind == "claim_revision": props["claimId"] = row.get("claim_id", row["id"])
    if kind == "decision_revision": props["decisionId"] = row.get("decision_id", row["id"])
    return props

@dataclass(frozen=True)
class ProjectionReceipt:
    event_id: str
    sequence: int
    digest: str
    counts: dict[str, int]

class Neo4jProjector:
    """Provisional mapping. Supply only authenticated, accepted Core outcomes."""
    def __init__(self, driver): self.driver = driver
    def initialize(self):
        from pathlib import Path
        content = "\n".join(line for line in Path(__file__).resolve().parents[1].joinpath("graph/veritas_schema.cypher").read_text().splitlines() if not line.lstrip().startswith("//"))
        statements = [x.strip() for x in content.split(";") if x.strip()]
        with self.driver.session() as s:
            # Remove an index from an earlier prototype; PREVENT indexes await the approved schema.
            s.run("DROP INDEX veritas_decision_scope_lookup IF EXISTS").consume()
            for q in statements: s.run(q).consume()
    def apply_accepted_batch(self, batch: dict[str, Any]) -> ProjectionReceipt:
        validate_batch(batch)
        digest = _digest(batch); seq = batch["core_event"]["sequence"]
        def write(tx):
            existing = tx.run("MATCH (e:ProjectionRecord {id:$id}) RETURN e.digest AS digest", id="projection_event:"+batch["core_event"]["id"]).single()
            if existing:
                if existing["digest"] != digest: raise ContractError("event retry differs from previously accepted payload")
                return
            for kind in ("entity", "evidence", "claim_revision", "decision_revision", "derivation"):
                group = {"entity":"entities", "evidence":"evidence", "claim_revision":"claims", "decision_revision":"decisions", "derivation":"derivations"}[kind]
                for row in batch.get(group, []):
                    props = _node(kind, row, seq, batch["ontology_pins"])
                    old = tx.run("MATCH (n:ProjectionRecord {id:$id}) RETURN n.recordDigest AS d", id=props["id"]).single()
                    if old and old["d"] != props["recordDigest"]: raise ContractError("stable ID was reused with different contents")
                    tx.run("MERGE (n:ProjectionRecord {id:$id}) ON CREATE SET n += $props", id=props["id"], props=props).consume()
            for c in batch.get("claims", []):
                rid=c.get("revision_id",c["id"]);cid=c.get("claim_id",c["id"])
                cp={"id":"claim:"+cid,"kind":"claim","sourceId":cid,"txSequence":seq,"recordDigest":_digest({"id":cid})}
                tx.run("MERGE (n:ProjectionRecord {id:$id}) ON CREATE SET n += $p",id=cp["id"],p=cp).consume()
                tx.run("MATCH (a:ProjectionRecord {id:$a}),(b:ProjectionRecord {id:$b}) MERGE (a)-[:HAS_REVISION]->(b)",a=cp["id"],b="claim_revision:"+rid).consume()
            for d in batch.get("decisions", []):
                did=d.get("decision_id",d["id"]);rid=d.get("revision_id",d["id"])
                dp={"id":"core_decision:"+did,"kind":"core_decision","sourceId":did,"assessmentId":d.get("assessment_id"),"txSequence":seq,"recordDigest":_digest({"id":did})}
                tx.run("MERGE (n:ProjectionRecord {id:$id}) ON CREATE SET n += $p",id=dp["id"],p=dp).consume()
                tx.run("MATCH (a:ProjectionRecord {id:$a}),(b:ProjectionRecord {id:$b}) MERGE (a)-[:HAS_REVISION]->(b)",a=dp["id"],b="decision_revision:"+rid).consume()
            # Stable relationships retain original ontology predicate and source claim provenance.
            for c in batch.get("claims", []):
                edge = {"claimId":c.get("claim_id",c["id"]), "revisionId":c.get("revision_id", c["id"]), "predicateId":c["predicate_id"],
                        "classId":c["class_id"], "coreStatus":c["core_status"], "projectionActive":bool(c.get("projection_active", True)),
                        "ontologyVersion":c.get("ontology_version"), "txSequence":seq, "validFrom":c.get("valid_from"), "validTo":c.get("valid_to"),
                        "evidenceIds":c["evidence_ids"], "recordDigest":_digest(c)}
                for modeled in c.get("modeled_edges", []):
                    tx.run("MATCH (a:ProjectionRecord {id:$a}),(b:ProjectionRecord {id:$b}) MERGE (a)-[r:MODELS {claimId:$claim,entityId:$entity}]->(b) ON CREATE SET r += $props",
                        a="entity:"+modeled["subject_id"],b="entity:"+modeled["object_id"],claim=c["id"],entity=modeled["object_id"],props=edge).consume()
                for eid in c["evidence_ids"]:
                    tx.run("MATCH (c:ProjectionRecord {id:$c}),(e:ProjectionRecord {id:$e}) MERGE (c)-[:SUPPORTED_BY {ordinal:$ordinal}]->(e)", c="claim_revision:"+c.get("revision_id",c["id"]), e="evidence:"+eid, ordinal=c["evidence_ids"].index(eid)).consume()
            for d in batch.get("decisions", []):
                for dep in d.get("dependency_ids", []):
                    target = next((k+":"+dep for k in ("evidence","claim_revision","derivation") if tx.run("MATCH (n:ProjectionRecord {id:$id}) RETURN count(n) AS c", id=k+":"+dep).single()["c"]), None)
                    if target: tx.run("MATCH (a:ProjectionRecord {id:$a}),(b:ProjectionRecord {id:$b}) MERGE (a)-[:DEPENDS_ON]->(b)",a="decision_revision:"+d.get("revision_id",d["id"]),b=target).consume()
            event_props={"id":"projection_event:"+batch["core_event"]["id"],"kind":"projection_event","sourceId":batch["core_event"]["id"],"sequence":seq,"digest":digest}
            tx.run("CREATE (n:ProjectionRecord) SET n += $p", p=event_props).consume()
        with self.driver.session() as s: s.execute_write(write)
        return ProjectionReceipt(batch["core_event"]["id"],seq,digest,{k:len(batch.get(v,[])) for k,v in {"entities":"entities","evidence":"evidence","claims":"claims","decisions":"decisions","derivations":"derivations"}.items()})

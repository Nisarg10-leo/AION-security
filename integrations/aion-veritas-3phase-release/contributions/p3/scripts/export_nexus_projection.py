"""Export additive, scope-local NEXUS snapshots from the authoritative Core engine."""
from __future__ import annotations
import argparse,csv,json,re
from dataclasses import dataclass,field
from hashlib import sha256
from pathlib import Path
from typing import Any

from aion.contracts import canonical_json
from aion.cortex.limits import read_bounded
from aion.domains.cybersecurity.domain import NS
from aion.domains.nexus.demo import point,read_inputs
from aion.domains.nexus.engine import NexusSession,combined
from aion.domains.nexus.fixture import MAIN,OMIT,commit,fresh
from aion.domains.nexus.simulation import Lifecycle,gate
from aion.domains.nexus.vocabulary import checked_index
from aion.mnemosyne.contracts import EventLog,RecordClaim

META=("AionScope","AionAssertion","AionEvidence","AionCommit","AionEvent","AionConclusion","AionDerivation","AionDecision","AionAssessment","AionDecisionChange","AionGuardrail","AionGate","AionNexusResult","AionNexusChange","AionNexusProofReference")
DERIVED={"nexusEligibleMember","conditionHasWitness","jointHasWitness","combinedSupportedBy"}

@dataclass
class Builder:
    scope:str
    nodes:dict[str,dict[str,str]]=field(default_factory=dict)
    edges:dict[str,dict[str,str]]=field(default_factory=dict)
    def node(self,label:str,key:str,body:Any,*,status="",sequence="",predicate="",datatype="",value="",extra=None):
        nk=f"{label}:{key}"
        encoded=body if isinstance(body,str) else canonical_json(body).decode("utf-8") if hasattr(body,"model_dump") else json.dumps(body,sort_keys=True,separators=(",",":"),ensure_ascii=False)
        self.nodes[nk]={"scope":self.scope,"key":nk,"label":label,"id":str(key),"status":str(status or ""),"datatype":datatype,"value":value,"predicate":predicate,"sequence":str(sequence) if sequence is not None else "","json":encoded}
        if extra:
            for k,v in extra.items():self.nodes[nk][k]=str(v) if v is not None else ""
        return nk
    def edge(self,start,end,predicate,assertion_id="",rel_type="AION_EDGE",role=""):
        if start is None or end is None:return
        edge_key=sha256(json.dumps((start,predicate,end,assertion_id,rel_type,role),separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
        self.edges[edge_key]={"scope":self.scope,"key":edge_key,"from_key":start,"to_key":end,"predicate":predicate,"assertion_id":assertion_id,"rel_type":rel_type,"role":role}
    def link(self,start,end,role):self.edge(start,end,"",role,"AION_LINK",role)
    def write(self,out:Path,mapping:dict,manifest:dict):
        out.mkdir(parents=True,exist_ok=True)
        for filename,rows in (("nodes.csv",self.nodes),("edges.csv",self.edges)):
            p=out/filename;values=list(rows.values())
            fields=("scope","key","label","id","status","datatype","value","predicate","sequence","json") if filename=="nodes.csv" else ("scope","key","from_key","to_key","predicate","assertion_id","rel_type","role")
            if values:fields=(*fields,*sorted(set().union(*(row.keys() for row in values))-set(fields)))
            with p.open("w",newline="",encoding="utf-8") as stream:
                writer=csv.DictWriter(stream,fieldnames=fields,lineterminator="\n");writer.writeheader();writer.writerows(values)
        (out/"ontology-map.json").write_text(json.dumps(mapping,sort_keys=True,indent=2)+"\n",encoding="utf-8")
        (out/"scope-manifest.json").write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n",encoding="utf-8")
        labels=sorted(set(META)|set(mapping["classes"].values()))
        if any(not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*",x) for x in labels):raise ValueError("invalid mapped label")
        node_columns=set().union(*(row.keys() for row in self.nodes.values())) if self.nodes else set()
        standard={"scope","key","label","id","status","datatype","value","predicate","sequence","json"}
        extras=sorted(node_columns-standard)
        extra_set=","+",".join(f"n.{name}=CASE WHEN row.{name}='' THEN null ELSE row.{name} END" for name in extras) if extras else ""
        commands=[
          "CREATE CONSTRAINT aion_node_key IF NOT EXISTS FOR (n:AionNode) REQUIRE (n.scope,n.node_key) IS UNIQUE;",
          "CREATE INDEX aion_label_lookup IF NOT EXISTS FOR (n:AionNode) ON (n.scope,n.kind,n.id);",
          "CREATE INDEX aion_status_lookup IF NOT EXISTS FOR (n:AionNode) ON (n.scope,n.kind,n.status);",
          "LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row MERGE (n:AionNode {scope:row.scope,node_key:row.key}) SET n.kind=row.label,n.id=row.id,n.status=row.status,n.datatype=row.datatype,n.value=row.value,n.predicate=row.predicate,n.sequence=toInteger(row.sequence),n.detail_json=row.json"+extra_set+";"
        ]
        commands.extend(f"LOAD CSV WITH HEADERS FROM 'file:///nodes.csv' AS row WITH row WHERE row.label='{label}' MATCH (n:AionNode {{scope:row.scope,node_key:row.key}}) SET n:{label};" for label in labels)
        commands.extend([
          "LOAD CSV WITH HEADERS FROM 'file:///edges.csv' AS row WITH row WHERE row.rel_type='AION_EDGE' MATCH (a:AionNode {scope:row.scope,node_key:row.from_key}) MATCH (b:AionNode {scope:row.scope,node_key:row.to_key}) MERGE (a)-[r:AION_EDGE {edge_key:row.key}]->(b) SET r.scope=row.scope,r.predicate=row.predicate,r.assertion_id=row.assertion_id;",
          "LOAD CSV WITH HEADERS FROM 'file:///edges.csv' AS row WITH row WHERE row.rel_type='AION_LINK' MATCH (a:AionNode {scope:row.scope,node_key:row.from_key}) MATCH (b:AionNode {scope:row.scope,node_key:row.to_key}) MERGE (a)-[r:AION_LINK {edge_key:row.key}]->(b) SET r.scope=row.scope,r.role=row.role,r.assertion_id=row.assertion_id;"
        ])
        (out/"load.cypher").write_text("\n\n".join(commands)+"\n",encoding="utf-8")

def emit_scope(root:Path,out_root:Path,index,fixture,session,store,sequence:int,guardrail,release):
    at=point(sequence);frame=session.frame(at);raw=session.original(at);result=combined(session,frame,MAIN,raw)
    snap=store.query(session.temporal_query(at.valid_at,sequence));event_log=EventLog.from_json(store.export_log())
    context=result.context.model_dump(mode="json");identity={"scenario":"nexus","version":"nexus-v1","ontology":context["ontology_fingerprint"],"rules":context["rule_pin"],"valid_at":at.valid_at.isoformat(),"sequence":sequence,"ledger":result.ledger_snapshot_fingerprint,"snapshot":context["snapshot_fingerprint"]}
    scope=sha256(json.dumps(identity,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest();g=Builder(scope);mapping=json.loads((root/"integration/ontology-map.json").read_text(encoding="utf-8"))
    g.node("AionScope",scope,identity,sequence=sequence)
    # Canonical source records: snapshot entities/evidence plus every immutable claim revision in the accepted event prefix.
    entity_keys={};evidence_keys={};assertion_keys={}
    for row in snap.entities:
        rec=row.entity.record;local=rec.type_id.removeprefix(NS);label=mapping["classes"].get(rec.type_id,"Rdf"+local)
        entity_keys[rec.entity_id]=g.node(label,rec.entity_id,row)
    for row in snap.evidence:
        rec=row.evidence.record;evidence_keys[rec.evidence_id]=g.node("AionEvidence",rec.evidence_id,row)
    visible={row.claim.observation.record.claim_id:row for row in snap.claims}
    all_claims={}
    for c in event_log.commits:
        if c.sequence>sequence:break
        for event in c.events:
            op=event.operation
            if isinstance(op,RecordClaim):
                rec=op.claim.observation.record;all_claims[rec.claim_id]=(rec,c.sequence)
    for claim_id,(rec,claim_seq) in all_claims.items():
        status=visible[claim_id].epistemic_status if claim_id in visible else "not_visible_in_scope"
        node=g.node("AionAssertion",claim_id,rec,status=status,sequence=claim_seq,predicate=rec.predicate_id)
        assertion_keys[claim_id]=node
        g.edge(node,entity_keys.get(rec.subject_id),"SUBJECT",claim_id)
        obj=rec.object
        if hasattr(obj,"entity_id"):
            g.edge(node,entity_keys.get(obj.entity_id),"OBJECT",claim_id)
            if status in {"accepted","reported"}:
                g.edge(entity_keys.get(rec.subject_id),entity_keys.get(obj.entity_id),rec.predicate_id.removeprefix(NS),claim_id)
        else:
            g.nodes[node].update(datatype=str(getattr(obj,"datatype","")),value=str(getattr(obj,"value","")))
        for eid in rec.evidence_ids:g.edge(node,evidence_keys.get(eid),"CITES",claim_id)
    identity_by_id={**entity_keys,**evidence_keys,**assertion_keys}
    for c in event_log.commits:
        if c.sequence>sequence:break
        commit_node=g.node("AionCommit",c.request_id,c,sequence=c.sequence)
        for ev in c.events:
            ev_node=g.node("AionEvent",ev.event_id,ev,status=ev.operation.type,sequence=c.sequence)
            g.edge(commit_node,ev_node,"CONTAINS_EVENT",ev.event_id)
            for record_id in ev.affected_ids:g.edge(ev_node,identity_by_id.get(record_id),"AFFECTS",ev.event_id)
            for eid in ev.evidence_ids:g.edge(ev_node,evidence_keys.get(eid),"ATTRIBUTED_TO",ev.event_id)
    conclusions={x.conclusion_id:g.node("AionConclusion",x.conclusion_id,x,status=x.status,predicate=x.fact.predicate_id) for x in frame.view.conclusions}
    derivations={x.derivation_id:g.node("AionDerivation",x.derivation_id,x) for x in frame.view.derivations}
    bases={x.premise_id:assertion_keys.get(x.claim_id) for x in frame.view.bases}
    for proof in frame.view.derivations:
        dn=derivations[proof.derivation_id];g.edge(dn,conclusions.get(proof.conclusion_id),"SUPPORTS",proof.derivation_id)
        for premise in proof.premises:
            target=bases.get(premise.reference_id) if premise.kind=="base" else conclusions.get(premise.reference_id)
            g.edge(dn,target,"PREMISE",proof.derivation_id)
    derivations_for_conclusion={}
    for proof in frame.view.derivations:derivations_for_conclusion.setdefault(proof.conclusion_id,[]).append(proof.derivation_id)
    for conclusion in frame.view.conclusions:
        fact=conclusion.fact;local=fact.predicate_id.removeprefix(NS)
        if conclusion.status!="SUPPORTED" or local not in DERIVED:continue
        obj=getattr(fact.object,"entity_id",None)
        for derivation_id in derivations_for_conclusion.get(conclusion.conclusion_id,[]):
            g.edge(entity_keys.get(fact.subject_id),entity_keys.get(obj),local,derivation_id)
    result_record=g.node("AionNexusResult",result.combined_id,result,status=result.status,sequence=sequence,extra={"combined_id":result.combined_id,"ontology_fingerprint":context["ontology_fingerprint"],"rule_fingerprint":context["rule_pin"]["fingerprint"],"snapshot_fingerprint":context["snapshot_fingerprint"],"ledger_snapshot_fingerprint":result.ledger_snapshot_fingerprint,"valid_at":at.valid_at.isoformat()})
    combined_node=entity_keys.get(result.combined_id)
    g.link(result_record,combined_node,"request_result_for")
    for pid in result.proof_ids:g.link(result_record,derivations.get(pid),"proof")
    citations=[]
    for finding in result.findings:citations.extend(finding.citations)
    for proof in result.joint_proofs:citations.extend(proof.citations)
    for review in result.condition_reviews:citations.extend(review.citations)
    for citation in citations:
        claim_id=citation.claim_id if hasattr(citation,"claim_id") else citation.get("claim_id")
        g.link(result_record,assertion_keys.get(claim_id),"proof_citation")
    decision_nodes={}
    for decision in result.dependent_decisions:
        dn=g.node("AionDecision",decision.decision_id,decision,status=decision.current_decision_status,sequence=sequence)
        decision_nodes[decision.decision_id]=dn
        ref=entity_keys.get(decision.decision_id)
        g.link(result_record,dn,"dependent_decision")
        g.link(dn,ref,"references_core_decision")
    # The source's guardrail lifecycle is a versioned application result, not new ontology.
    guardrail_node=None
    if guardrail is not None:
        body=guardrail.model_dump(mode="json");digest=sha256(json.dumps(body,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest();revision_id=f"{guardrail.guardrail_id}@{sequence}:{digest[:16]}"
        guardrail_node=g.node("AionGuardrail",revision_id,guardrail,status=guardrail.status,sequence=sequence,extra={"guardrail_id":guardrail.guardrail_id,"change_id":guardrail.change_id,"combined_id":guardrail.combined_id,"asset_id":guardrail.asset_id})
        change=g.node("AionNexusChange",guardrail.change_id,{"change_id":guardrail.change_id,"scope_sequence":sequence,"schema_version":guardrail.schema_version})
        g.link(guardrail_node,entity_keys.get(guardrail.combined_id),"evaluated_composition")
        g.link(guardrail_node,entity_keys.get(guardrail.asset_id),"evaluated_asset")
        g.link(guardrail_node,change,"evaluates_change")
        for pid in guardrail.supporting_proof_ids:
            proof=derivations.get(pid)
            if proof is None:proof=g.node("AionNexusProofReference",pid,{"proof_id":pid,"origin":"isolated_counterfactual_or_prior_scope"},status="reference",sequence=sequence)
            g.link(guardrail_node,proof,"supporting_proof")
    mapping_labels=set(mapping["classes"].values())|set(META)
    for row in g.nodes.values():
        if row["label"] not in mapping_labels:raise ValueError(f"unmapped label {row['label']}")
    missing=[e for e in g.edges.values() if e["from_key"] not in g.nodes or e["to_key"] not in g.nodes]
    if missing:raise ValueError(f"export has {len(missing)} unresolved graph endpoints")
    release_info=json.loads(release.read_text(encoding="utf-8"))
    manifest={"scope":scope,"source_commit":release_info["nexus_commit"],"baseline_commit":release_info["baseline_commit"],"scenario":"nexus","context":{"ontology_version":context["ontology_version"],"ontology_fingerprint":context["ontology_fingerprint"],"rule_pin":context["rule_pin"],"policy":context["policy"],"scope":{"through_sequence":sequence,"valid_at":at.valid_at.isoformat()},"snapshot_fingerprint":context["snapshot_fingerprint"],"ledger_snapshot_fingerprint":result.ledger_snapshot_fingerprint},"result":{"combined_id":result.combined_id,"status":result.status,"proof_count":len(result.proof_ids),"guardrail_id":guardrail.guardrail_id if guardrail else None,"guardrail_status":guardrail.status if guardrail else None},"nodes":len(g.nodes),"edges":len(g.edges)}
    out=out_root/f"nexus-{sequence}";g.write(out,mapping,manifest)
    return manifest

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("--adapter",type=Path,default=Path("domains/cybersecurity/nexus"));ap.add_argument("--out",type=Path,required=True);ap.add_argument("--release",type=Path,required=True);args=ap.parse_args()
    root=args.adapter.resolve();out=args.out.resolve();index=checked_index(root);fixture=read_inputs(root,index);store,token=fresh(index);session=NexusSession(store,index);lifecycle=Lifecycle();guards={};manifests=[]
    guard_cutoffs={4,7,8,11,12}
    for name,tx in fixture.steps.items():
        receipt=commit(store,token,tx)
        if receipt.sequence>=3:
            if receipt.sequence in guard_cutoffs:
                gate_result=gate(session,point(receipt.sequence),OMIT,fixture.changes[OMIT]);guard=lifecycle.observe(gate_result)
                if guard is not None:guards[receipt.sequence]=guard
            manifests.append(emit_scope(root,out,index,fixture,session,store,receipt.sequence,guards.get(receipt.sequence),args.release))
    result={"export_version":"d004b-nexus-projection/v1","ontology_fingerprint":index.fingerprint,"scopes":manifests,"scope_count":len(manifests)}
    (out/"nexus-export-summary.json").write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8");print(json.dumps({"scope_count":len(manifests),"scopes":[{"sequence":m['context']['scope']['through_sequence'],"scope":m['scope'],"nodes":m['nodes'],"edges":m['edges'],"status":m['result']['status'],"guardrail":m['result']['guardrail_status']} for m in manifests]},indent=2))
if __name__=="__main__":main()

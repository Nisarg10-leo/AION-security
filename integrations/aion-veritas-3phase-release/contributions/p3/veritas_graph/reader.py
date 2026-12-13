"""Read-only parameterized VERITAS query boundary."""
from pathlib import Path
from datetime import datetime
from .projector import ContractError
QDIR=Path(__file__).parent/"queries"
def _query(name): return QDIR.joinpath(name+".cypher").read_text(encoding="utf-8")
class Neo4jReader:
    def __init__(self,driver): self.driver=driver
    def _run(self,name,params):
        with self.driver.session() as s: return [r.data() for r in s.execute_read(lambda tx:list(tx.run(_query(name),**params)))]
    @staticmethod
    def _limit(n):
        if not isinstance(n,int) or not 1<=n<=500: raise ContractError("limit must be 1..500")
        return n
    @staticmethod
    def _id(value,name):
        if not isinstance(value,str) or not value.strip(): raise ContractError(f"{name} must be a non-empty stable ID")
        return value
    @staticmethod
    def _sequence(value):
        if not isinstance(value,int) or value<0: raise ContractError("tx_cutoff must be a non-negative integer")
        return value
    def modeled_exposures(self,asset_id,asset_class_ids,exposure_class_ids,predicate_ids,ontology_pins,tx_cutoff,valid_at,max_hops=3,limit=100):
        self._id(asset_id,"asset_id")
        for name,values in (("asset_class_ids",asset_class_ids),("predicate_ids",predicate_ids),("ontology_pins",ontology_pins)):
            if not isinstance(values,(list,tuple)) or not values or not all(isinstance(v,str) and v for v in values): raise ContractError(f"{name} must be a non-empty list of ontology IDs")
        if not isinstance(exposure_class_ids,(list,tuple)) or not all(isinstance(v,str) and v for v in exposure_class_ids): raise ContractError("exposure_class_ids must be a list of ontology IDs")
        if not 1<=max_hops<=5: raise ContractError("max_hops must be 1..5")
        self._sequence(tx_cutoff)
        self._id(valid_at,"valid_at")
        return self._run("modeled_exposures",dict(asset_id=asset_id,asset_key="entity:"+asset_id,asset_class_ids=asset_class_ids,exposure_class_ids=exposure_class_ids,predicate_ids=predicate_ids,ontology_pins=ontology_pins,tx_cutoff=tx_cutoff,valid_at=valid_at,max_hops=max_hops,limit=self._limit(limit)))
    def assessment_evidence(self,assessment_id,tx_cutoff,limit=100):
        return self._run("assessment_evidence",dict(assessment_id=self._id(assessment_id,"assessment_id"),tx_cutoff=self._sequence(tx_cutoff),limit=self._limit(limit)))
    def decisions_for_evidence(self,evidence_id,tx_cutoff,limit=100):
        return self._run("decisions_for_evidence",dict(evidence_id=self._id(evidence_id,"evidence_id"),tx_cutoff=self._sequence(tx_cutoff),limit=self._limit(limit)))
    def decision_states(self,decision_id,tx_cutoff=None,limit=100):
        if tx_cutoff is not None:self._sequence(tx_cutoff)
        return self._run("decision_states",dict(decision_id=self._id(decision_id,"decision_id"),tx_cutoff=tx_cutoff,limit=self._limit(limit)))

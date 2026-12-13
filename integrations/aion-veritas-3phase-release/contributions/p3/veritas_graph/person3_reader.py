"""Fixed read API for the lead-supplied AionNode scoped projection."""
from __future__ import annotations
from pathlib import Path
import re
from .projector import ContractError

QUERY_DIR=Path(__file__).resolve().parents[1]/"graph/person3_queries"
QUERY_NAMES={"relevant_exposures","assessment_evidence","decisions_for_evidence","decision_states"}
SCOPE=re.compile(r"^[0-9a-f]{64}$")

def _query(name):
    if name not in QUERY_NAMES:raise ContractError("query is not in the fixed Person 3 read library")
    return QUERY_DIR.joinpath(name+".cypher").read_text(encoding="utf-8")

class Person3Reader:
    """Bounded, parameterized reads over imported immutable scope snapshots."""
    def __init__(self,driver,database="neo4j"):
        self.driver=driver;self.database=database
    @staticmethod
    def _id(value,name):
        if not isinstance(value,str) or not value.strip():raise ContractError(f"{name} must be a non-empty stable ID")
        return value
    @staticmethod
    def _scope(value,name="scope"):
        if not isinstance(value,str) or not SCOPE.fullmatch(value):raise ContractError(f"{name} must be a pinned 64-character scope hash")
        return value
    @staticmethod
    def _limit(value):
        if not isinstance(value,int) or isinstance(value,bool) or not 1<=value<=200:raise ContractError("limit must be an integer from 1 to 200")
        return value
    def _run(self,name,params):
        with self.driver.session(database=self.database) as session:
            return session.execute_read(lambda tx:[r.data() for r in tx.run(_query(name),**params)])
    def relevant_exposures(self,scope,asset_id,limit=100):
        return self._run("relevant_exposures",{"scope":self._scope(scope),"asset_id":self._id(asset_id,"asset_id"),"limit":self._limit(limit)})
    def assessment_evidence(self,scope,assessment_id,limit=100):
        return self._run("assessment_evidence",{"scope":self._scope(scope),"assessment_id":self._id(assessment_id,"assessment_id"),"limit":self._limit(limit)})
    def decisions_for_evidence(self,scope,evidence_id,limit=100):
        return self._run("decisions_for_evidence",{"scope":self._scope(scope),"evidence_id":self._id(evidence_id,"evidence_id"),"limit":self._limit(limit)})
    def decision_states(self,scope,decision_id,historical_scope=None,limit=100):
        scope=self._scope(scope)
        if historical_scope is not None:historical_scope=self._scope(historical_scope,"historical_scope")
        return self._run("decision_states",{"scope":scope,"historical_scope":historical_scope,"decision_id":self._id(decision_id,"decision_id"),"limit":self._limit(limit)})

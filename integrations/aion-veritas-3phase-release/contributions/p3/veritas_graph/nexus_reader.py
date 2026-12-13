"""Bounded read-only API for the additive D004-B NEXUS projection."""
from __future__ import annotations
from pathlib import Path
import re
from .projector import ContractError

QUERY_DIR=Path(__file__).resolve().parents[1]/"graph/nexus_queries"
QUERIES={"combined_assessment","combined_provenance","guardrail_dependencies","historical_states"}
_SCOPE=re.compile(r"^[0-9a-f]{64}$")
def _query(name):
    if name not in QUERIES:raise ContractError("query is not in the fixed NEXUS read library")
    return QUERY_DIR.joinpath(name+".cypher").read_text(encoding="utf-8")

class NexusReader:
    """Uses only fixed parameterized queries over immutable cutoff scopes."""
    def __init__(self,driver,database="neo4j"):self.driver=driver;self.database=database
    @staticmethod
    def _id(value,name):
        if not isinstance(value,str) or not value.strip():raise ContractError(f"{name} must be a non-empty stable ID")
        return value
    @staticmethod
    def _scope(value):
        if not isinstance(value,str) or not _SCOPE.fullmatch(value):raise ContractError("scope must be a pinned SHA-256")
        return value
    @staticmethod
    def _limit(value):
        if not isinstance(value,int) or isinstance(value,bool) or not 1<=value<=200:raise ContractError("limit must be an integer from 1 to 200")
        return value
    def _run(self,name,params):
        with self.driver.session(database=self.database) as session:
            return session.execute_read(lambda tx:[r.data() for r in tx.run(_query(name),**params)])
    def combined_assessment(self,scope,combined_id,limit=20):
        return self._run("combined_assessment",{"scope":self._scope(scope),"combined_id":self._id(combined_id,"combined_id"),"limit":self._limit(limit)})
    def combined_provenance(self,scope,combined_id,limit=100):
        return self._run("combined_provenance",{"scope":self._scope(scope),"combined_id":self._id(combined_id,"combined_id"),"limit":self._limit(limit)})
    def guardrail_dependencies(self,scope,guardrail_id,limit=100):
        return self._run("guardrail_dependencies",{"scope":self._scope(scope),"guardrail_id":self._id(guardrail_id,"guardrail_id"),"limit":self._limit(limit)})
    def historical_states(self,combined_id,from_sequence,to_sequence,limit=100):
        if not isinstance(from_sequence,int) or isinstance(from_sequence,bool) or from_sequence<0:raise ContractError("from_sequence must be a non-negative integer")
        if not isinstance(to_sequence,int) or isinstance(to_sequence,bool) or to_sequence<from_sequence:raise ContractError("to_sequence must be an integer >= from_sequence")
        return self._run("historical_states",{"combined_id":self._id(combined_id,"combined_id"),"from_sequence":from_sequence,"to_sequence":to_sequence,"limit":self._limit(limit)})

"""Validation and reproducible analysis helpers for the VERITAS workload runner."""
from __future__ import annotations
import hashlib, json, math
import re
from pathlib import Path
from typing import Any

QUERIES={"modeled_exposures","assessment_evidence","decisions_for_evidence","decision_states"}
PHASES={"d001":{"modeled_exposures","assessment_evidence"},"veritas_prevent":{"decisions_for_evidence","decision_states"}}
PARAMS={
 "modeled_exposures":{"asset_id","asset_class_ids","exposure_class_ids","predicate_ids","ontology_pins","tx_cutoff","valid_at","max_hops","limit"},
 "assessment_evidence":{"assessment_id","tx_cutoff","limit"},
 "decisions_for_evidence":{"evidence_id","tx_cutoff","limit"},
 "decision_states":{"decision_id","tx_cutoff","limit"},
}
class WorkloadError(ValueError): pass

def validate_manifest(value: Any) -> dict:
    if not isinstance(value,dict) or value.get("api_version")!="aion-veritas-benchmark/v0": raise WorkloadError("unsupported benchmark manifest api_version")
    dataset=value.get("dataset")
    if not isinstance(dataset,dict) or not dataset.get("id") or not isinstance(dataset.get("sha256"),str) or not re.fullmatch(r"[a-fA-F0-9]{64}",dataset["sha256"]): raise WorkloadError("dataset requires stable id and 64-digit SHA-256 fingerprint")
    pins=value.get("ontology_pins")
    if not isinstance(pins,dict) or not pins or not all(isinstance(k,str) and isinstance(v,str) and v for k,v in pins.items()): raise WorkloadError("ontology_pins must identify the exact tested ontology versions")
    contracts=value.get("contract_pins")
    if not isinstance(contracts,dict) or not contracts or not all(isinstance(k,str) and isinstance(v,str) and v for k,v in contracts.items()): raise WorkloadError("contract_pins must identify the tested Core and adapter contracts")
    samples=value.get("workloads")
    if not isinstance(samples,list) or not samples: raise WorkloadError("workloads must contain at least one sample")
    ids=set()
    for sample in samples:
        if not isinstance(sample,dict) or not isinstance(sample.get("sample_id"),str) or not sample["sample_id"].strip() or sample["sample_id"] in ids: raise WorkloadError("each workload requires a unique non-empty sample_id")
        ids.add(sample["sample_id"])
        phase,op=sample.get("phase"),sample.get("operation")
        if phase not in PHASES or op not in PHASES[phase]: raise WorkloadError(f"operation {op!r} is not enabled for integration phase {phase!r}")
        params=sample.get("params")
        if not isinstance(params,dict) or set(params)!=PARAMS[op]: raise WorkloadError(f"{sample['sample_id']}: expected exactly parameters {sorted(PARAMS[op])}")
        if not isinstance(params["limit"],int) or isinstance(params["limit"],bool) or not 1<=params["limit"]<=500: raise WorkloadError("query limit must be 1..500")
        if op=="modeled_exposures" and (not isinstance(params["max_hops"],int) or isinstance(params["max_hops"],bool) or not 1<=params["max_hops"]<=5): raise WorkloadError("exposure max_hops must be 1..5")
        cutoff=params.get("tx_cutoff")
        if cutoff is not None and (not isinstance(cutoff,int) or isinstance(cutoff,bool) or cutoff<0): raise WorkloadError("tx_cutoff must be a non-negative integer or null")
        for key in ("asset_id","assessment_id","evidence_id","decision_id","valid_at"):
            if key in params and (not isinstance(params[key],str) or not params[key].strip()):raise WorkloadError(f"{key} must be a non-empty string")
        if "expected_row_count" in sample and (not isinstance(sample["expected_row_count"],int) or isinstance(sample["expected_row_count"],bool) or sample["expected_row_count"]<0): raise WorkloadError("expected_row_count must be a non-negative integer")
    return value

def load_manifest(path: Path) -> tuple[dict,str]:
    raw=path.read_bytes()
    try: value=json.loads(raw)
    except Exception as exc: raise WorkloadError(f"invalid JSON manifest: {exc}") from exc
    return validate_manifest(value),hashlib.sha256(raw).hexdigest()

def profile_tree(op: Any) -> dict|None:
    if op is None:return None
    if isinstance(op,dict):
        args=op.get("args",{})
        return {"operator":op.get("operatorType"),"details":args.get("Details"),"estimated_rows":args.get("EstimatedRows"),"records":op.get("rows",args.get("Rows")),
                "db_hits":op.get("dbHits",args.get("DbHits")),"page_cache_hits":op.get("pageCacheHits",args.get("PageCacheHits")),
                "page_cache_misses":op.get("pageCacheMisses",args.get("PageCacheMisses")),"page_cache_hit_ratio":op.get("pageCacheHitRatio"),
                "time_ms":op.get("time",args.get("Time")),"memory_bytes":args.get("Memory"),"children":[profile_tree(c) for c in op.get("children",[])]}
    return {"operator":getattr(op,"operator_type",None),"details":None,"estimated_rows":None,"records":getattr(op,"records",None),
            "db_hits":getattr(op,"db_hits",None),"page_cache_hits":getattr(op,"page_cache_hits",None),"page_cache_misses":getattr(op,"page_cache_misses",None),"page_cache_hit_ratio":None,"memory_bytes":None,"children":[profile_tree(c) for c in getattr(op,"children",[])]}

def percentile(values:list[float],q:float)->float:
    if not values: raise ValueError("percentile requires measurements")
    ordered=sorted(values);return ordered[max(0,math.ceil(q*len(ordered))-1)]

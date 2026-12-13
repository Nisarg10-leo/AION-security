import unittest
from veritas_graph.projector import ContractError,validate_batch
from veritas_graph.reader import Neo4jReader
from veritas_graph.benchmark import validate_manifest,WorkloadError,percentile,profile_tree
from pathlib import Path

class ContractTests(unittest.TestCase):
    def batch(self): return {"api_version":"aion-veritas-graph-projection/v0","core_event":{"id":"ev1","sequence":1,"status":"accepted","digest":"abc"},"ontology_pins":{"D001":"verbatim-version","VERITAS":"verbatim-version"},"entities":[{"id":"asset1"},{"id":"asset2"}],"evidence":[{"id":"e1"}],"claims":[{"id":"c1","class_id":"opaque-class","predicate_id":"opaque-predicate","core_status":"accepted","evidence_ids":["e1"],"modeled_edges":[{"subject_id":"asset1","object_id":"asset2"}]}],"decisions":[],"derivations":[]}
    def test_accepts_explicit_ids_without_inventing_ontology(self): self.assertEqual(validate_batch(self.batch())["claims"][0]["predicate_id"],"opaque-predicate")
    def test_rejects_unaccepted_core_event(self):
        b=self.batch();b["core_event"]["status"]="pending"
        with self.assertRaises(ContractError):validate_batch(b)
    def test_defers_decision_projection_until_phase_two_contracts(self):
        b=self.batch();b["decisions"]=[{"id":"decision-placeholder"}]
        with self.assertRaisesRegex(ContractError,"phase-2"):validate_batch(b)
    def test_rejects_missing_evidence_reference(self):
        b=self.batch();b["claims"][0]["evidence_ids"]=["missing"]
        with self.assertRaises(ContractError):validate_batch(b)
    def test_rejects_duplicate_record_ids(self):
        b=self.batch();b["entities"].append({"id":"asset1"})
        with self.assertRaises(ContractError):validate_batch(b)
    def test_query_library_readonly_and_fixed_bounded(self):
        qdir=Path(__file__).parents[1]/"veritas_graph/queries"
        for p in qdir.glob("*.cypher"):
            q="\n".join(line for line in p.read_text().splitlines() if not line.lstrip().startswith("//")).upper()
            self.assertNotRegex(q,r"\b(CREATE|MERGE|DELETE|SET|REMOVE|DROP)\b")
            self.assertIn("$LIMIT",q)
    def test_bounds_depth_and_limits(self):
        with self.assertRaises(ContractError):Neo4jReader._limit(501)
        with self.assertRaises(ContractError):
            # Bound is enforced at method boundary before a database call.
            object.__new__(Neo4jReader).modeled_exposures("a",["x"],[],["p"],["v"],1,"2026-01-01T00:00:00Z",max_hops=6)
    def test_rejects_untyped_cutoff_and_missing_stable_id(self):
        with self.assertRaises(ContractError):Neo4jReader._sequence("2")
        with self.assertRaises(ContractError):Neo4jReader._id(" ","decision_id")
    def benchmark_manifest(self):
        return {"api_version":"aion-veritas-benchmark/v0","dataset":{"id":"fixture-sha","sha256":"a"*64,"record_count":12},"ontology_pins":{"D001":"v1"},"contract_pins":{"core":"v1"},"workloads":[{"sample_id":"case2-exposure","phase":"d001","operation":"modeled_exposures","params":{"asset_id":"asset","asset_class_ids":["class"],"exposure_class_ids":[],"predicate_ids":["predicate"],"ontology_pins":["v1"],"tx_cutoff":1,"valid_at":"2026-01-01T00:00:00Z","max_hops":4,"limit":100},"expected_row_count":1}]}
    def test_benchmark_manifest_pins_inputs_and_accepts_d001_workload(self):
        self.assertEqual(validate_manifest(self.benchmark_manifest())["workloads"][0]["phase"],"d001")
    def test_benchmark_phase_gate_defers_decision_queries(self):
        m=self.benchmark_manifest();s=m["workloads"][0];s.update(phase="d001",operation="decision_states",params={"decision_id":"d","tx_cutoff":1,"limit":10})
        with self.assertRaises(WorkloadError):validate_manifest(m)
    def test_benchmark_rejects_unpinned_or_unbounded_sample(self):
        m=self.benchmark_manifest();m["dataset"]["sha256"]="not-hash"
        with self.assertRaises(WorkloadError):validate_manifest(m)
        m=self.benchmark_manifest();m["workloads"][0]["params"]["max_hops"]=6
        with self.assertRaises(WorkloadError):validate_manifest(m)
    def test_percentile_uses_nearest_rank(self):
        self.assertEqual(percentile([1,2,3,4,5],.95),5)
    def test_profile_tree_reads_neo4j_driver_dictionary_format(self):
        plan={"operatorType":"NodeByLabelScan","rows":7,"dbHits":8,"pageCacheHits":3,"pageCacheMisses":1,"children":[]}
        parsed=profile_tree(plan)
        self.assertEqual((parsed["operator"],parsed["records"],parsed["db_hits"],parsed["page_cache_hits"]),("NodeByLabelScan",7,8,3))

if __name__=="__main__":unittest.main()

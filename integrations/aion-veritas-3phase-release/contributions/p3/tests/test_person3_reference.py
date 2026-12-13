import json
import tempfile
import unittest
from pathlib import Path

from veritas_graph.reference import ReferenceError, parse_workloads, validate_export
from veritas_graph.person3_reader import Person3Reader,QUERY_DIR
from veritas_graph.nexus_reader import NexusReader, QUERY_DIR as NEXUS_QUERY_DIR
from veritas_graph.projector import ContractError

ROOT=Path(__file__).resolve().parents[1]
PACKAGE=ROOT/"integration/lead-package"

class Person3ReferenceTests(unittest.TestCase):
    def test_pinned_exports_match_scope_counts(self):
        expected={"veritas-2":(751,2034),"veritas-3":(777,2117),"prevent-5":(806,2191)}
        for name,(nodes,edges) in expected.items():
            with self.subTest(scope=name):
                info=validate_export(ROOT/"integration/exports"/name,PACKAGE/"common/PINS.json")
                self.assertEqual((nodes,edges),(info["node_count"],info["edge_count"]))

    def test_lead_workloads_are_fixed_and_read_only(self):
        workloads=parse_workloads(PACKAGE/"person-3/workloads.cypher")
        self.assertEqual([f"Q{i}" for i in range(1,9)],[w.query_id for w in workloads])
        self.assertTrue(all("MATCH" in w.cypher.upper() and "RETURN" in w.cypher.upper() for w in workloads))

    def test_workload_parser_rejects_write_clause(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"workloads.cypher"
            path.write_text("\n".join(f"// Q{i}. sample\nMATCH (n) RETURN n;" for i in range(1,9)).replace("Q4. sample\nMATCH (n) RETURN n;","Q4. sample\nMATCH (n) DELETE n RETURN n;"),encoding="utf-8")
            with self.assertRaises(ReferenceError):parse_workloads(path)

    def test_four_api_queries_are_fixed_scoped_and_read_only(self):
        expected={"relevant_exposures","assessment_evidence","decisions_for_evidence","decision_states"}
        self.assertEqual(expected,{p.stem for p in QUERY_DIR.glob("*.cypher")})
        for path in QUERY_DIR.glob("*.cypher"):
            q="\n".join(line for line in path.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("//")).upper()
            self.assertIn("$SCOPE",q);self.assertIn("$LIMIT",q)
            self.assertNotRegex(q,r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|LOAD)\b")
            self.assertNotIn("*..",q)

    def test_person3_api_validates_scope_and_bounds(self):
        for scope in ("not-a-hash","a"*63):
            with self.assertRaises(ContractError):Person3Reader._scope(scope)
        for limit in (0,201,True):
            with self.assertRaises(ContractError):Person3Reader._limit(limit)

    def test_nexus_read_library_is_fixed_scoped_and_read_only(self):
        expected={"combined_assessment","combined_provenance","guardrail_dependencies","historical_states"}
        self.assertEqual(expected,{p.stem for p in NEXUS_QUERY_DIR.glob("*.cypher")})
        for path in NEXUS_QUERY_DIR.glob("*.cypher"):
            q="\n".join(line for line in path.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("//")).upper()
            self.assertIn("$LIMIT",q)
            self.assertRegex(q,r"\b(MATCH|OPTIONAL MATCH)\b")
            self.assertNotRegex(q,r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|LOAD)\b")
            self.assertNotRegex(q,r"\bCALL\b(?!\s*\(RESULT\)\s*\{)")
        scope="a"*64
        self.assertEqual(scope,NexusReader._scope(scope))
        for bad in ("not-a-hash","a"*63):
            with self.assertRaises(ContractError):NexusReader._scope(bad)
        for bad in (0,201,True):
            with self.assertRaises(ContractError):NexusReader._limit(bad)

    def test_nexus_export_has_all_accepted_historical_cutoffs(self):
        summary=json.loads((ROOT/"integration/exports/nexus-export-summary.json").read_text(encoding="utf-8"))
        self.assertEqual(list(range(3,14)),[x["context"]["scope"]["through_sequence"] for x in summary["scopes"]])
        report=json.loads((ROOT/"integration/results/nexus-workloads.json").read_text(encoding="utf-8"))
        self.assertEqual(80,report["method"]["sample_count"])
        self.assertEqual(4,report["method"]["profile_count"])
        self.assertEqual({"combined_assessment","combined_provenance","guardrail_dependencies","historical_states"},{x["workload"] for x in report["workloads"]})

if __name__=="__main__":unittest.main()

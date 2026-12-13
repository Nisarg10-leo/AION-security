"""Verify the live P3 readers, original scoped outputs, and new accepted projections."""

import json
from pathlib import Path

from veritas_graph.nexus_reader import NexusReader
from veritas_graph.person3_reader import Person3Reader

from unified.graph import EDGES, local_driver, projection
from unified.service import load

EXPORTS = Path("contributions/p3/integration/exports")
MAIN = "synthetic:veritas:nexus-combined-main"


def main():
    statuses = load(Path("aion/domains/cybersecurity/nexus/results.json"))["trajectory"]
    rows = {}
    scope_4 = load(EXPORTS / "nexus-4/scope-manifest.json")
    scope_legacy = load(EXPORTS / "veritas-3/scope-manifest.json")
    with local_driver() as driver:
        nexus = NexusReader(driver)
        legacy = Person3Reader(driver)
        history = nexus.historical_states(MAIN, 3, 13)
        observed = {
            str(row["recorded_sequence"]): row["core_status"] for row in history
        }
        assert (
            observed == {key: statuses[key] for key in observed} and len(history) == 11
        )
        proof = nexus.combined_provenance(scope_4["scope"], MAIN)
        guardrail = nexus.guardrail_dependencies(
            scope_4["scope"], scope_4["result"]["guardrail_id"]
        )
        assert len(proof[0]["proof_ids"]) == 13 and guardrail[0]["status"] == "ACTIVE"
        evidence = legacy.assessment_evidence(
            scope_legacy["scope"], "synthetic:veritas:assessment-checkout"
        )
        assert len(evidence) == 22
        with driver.session(database="neo4j") as session:
            for label in (
                "veritas-2",
                "veritas-3",
                "prevent-5",
                *(f"nexus-{i}" for i in range(3, 14)),
            ):
                expect = load(EXPORTS / label / "scope-manifest.json")
                result = session.execute_read(
                    lambda tx, scope: (
                        tx.run(
                            """MATCH (n:AionNode {scope:$scope}) OPTIONAL MATCH (n)-[r]->(m:AionNode)
                    RETURN count(DISTINCT n) AS nodes,count(DISTINCT r) AS edges,
                    count(DISTINCT CASE WHEN m.scope <> $scope THEN r END) AS foreign_edges""",
                            scope=scope,
                        )
                        .single(strict=True)
                        .data()
                    ),
                    expect["scope"],
                )
                assert (result["nodes"], result["edges"], result["foreign_edges"]) == (
                    expect["nodes"],
                    expect["edges"],
                    0,
                )
                rows[label] = result
            scope = projection("admitted").scope_key
            result = session.run(
                "PROFILE " + EDGES, scope=scope, record=None, limit=200
            )
            count = len(result.data())
            profile = result.consume().profile
        print(
            json.dumps(
                {
                    "d004a_evidence_rows": len(evidence),
                    "legacy_scopes": rows,
                    "nexus_history": observed,
                    "nexus_cutoff_4_proofs": len(proof[0]["proof_ids"]),
                    "nexus_cutoff_4_guardrail": guardrail[0]["status"],
                    "sentinel_scope_read_profile": {
                        "returned_rows": count,
                        "plan": profile,
                    },
                },
                indent=2,
                default=str,
            )
        )


if __name__ == "__main__":
    main()

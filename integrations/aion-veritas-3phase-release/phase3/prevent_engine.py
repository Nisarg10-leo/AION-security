"""Observe the existing PREVENT guardrail lifecycle over the released fixture."""

from time import perf_counter

from aion.domains.nexus import fixture as nx
from aion.domains.nexus.demo import point
from aion.domains.nexus.simulation import Lifecycle, gate


def lifecycle(runtime):
    t = perf_counter()
    definitions = (
        ("supported-condition", "Initial guardrail"),
        ("last-withdrawal", "Supporting evidence unavailable"),
        ("standby", "Verified standby"),
        ("standby-withdrawn", "Standby evidence withdrawn"),
    )
    entry = runtime.fixture.changes[nx.OMIT]
    life = Lifecycle()
    rows = []
    for name, label in definitions:
        scope = point(runtime.cutoffs[name])
        result = gate(runtime.session, scope, nx.OMIT, entry)
        observed = life.observe(result)
        if observed is None:
            raise RuntimeError("Expected a retained fixture guardrail revision")
        rows.append(
            {
                "label": label,
                "cutoff": scope.through_sequence,
                "status": observed.status,
                "verdict": result.status,
                "reason": observed.reason,
                "guardrail_id": observed.guardrail_id,
                "proof_ids": observed.supporting_proof_ids,
            }
        )
    return {"rows": rows, "elapsed_ms": round((perf_counter() - t) * 1000, 3)}

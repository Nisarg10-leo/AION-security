"""Run a fixed synthetic control evidence review through frozen VERITAS and PREVENT."""

from datetime import timedelta
from time import perf_counter

from aion.domains.nexus import fixture as nx
from aion.domains.nexus.demo import point
from aion.domains.nexus.simulation import gate, hypothetical
from aion.domains.veritas import fixture as vf
from aion.domains.veritas.demo import CHECKOUT, PAYMENTS
from aion.domains.veritas.engine import assess

CONTROL_TEST = vf.key("three-phase-synthetic-control-test")


def evidence_fixture(runtime):
    session = runtime.session
    verified_fixture = runtime.fixture.changes[nx.OMIT]
    observed = tuple(
        op
        for short in ("checkout", "nexus-b")
        for op in vf.attestation(
            f"three-phase-test-{short}",
            short,
            "checkout-boundary",
            "ineffective",
            at=vf.AT - timedelta(minutes=10),
        ).operations()
    )
    transaction = vf.tx(
        "three-phase-synthetic-control-test",
        *verified_fixture.transaction.operations,
        *(nx.rewrite(op, session.index, session.pin.fingerprint) for op in observed),
    )
    return nx.CatalogEntry(verified_fixture.combined_id, transaction)


def evaluate_change(runtime):
    """The evidence describes a fixture result. Only the isolated Core fork changes."""
    stamp = perf_counter()
    session = runtime.session
    scope = point(runtime.cutoffs["supported-condition"])
    entry = evidence_fixture(runtime)
    authority = session.store.export_log()
    result = gate(session, scope, CONTROL_TEST, entry)
    before = session.frame(scope)
    fork, target = hypothetical(session, scope, authority, (entry.transaction,))
    after = fork.frame(target)
    inventory_before = set(before.identifiers("Vulnerability"))
    inventory_after = set(after.identifiers("Vulnerability"))
    decisions = []
    for alias, key in zip(
        ("DEC-001", "DEC-002", "DEC-003"),
        (CHECKOUT, nx.DECISION_B, PAYMENTS),
        strict=True,
    ):
        first, last = assess(before, key), assess(after, key)
        decisions.append(
            {
                "id": alias,
                "core_id": key,
                "before": first.status,
                "after": last.status,
                "reason": last.reasons[0],
            }
        )
    if session.store.export_log() != authority:
        raise RuntimeError(
            "Authoritative event log changed during the isolated evaluation"
        )
    return {
        "kind": "SYNTHETIC_CONTROL_EVIDENCE_SCENARIO",
        "control": nx.PRIMARY,
        "new_advisories": len(inventory_after - inventory_before),
        "decisions": decisions,
        "gate": result.model_dump(mode="json"),
        "elapsed_ms": round((perf_counter() - stamp) * 1000, 3),
    }


def initial_decisions(runtime):
    frame = runtime.session.frame(point(runtime.cutoffs["supported-condition"]))
    return [
        {"id": alias, "core_id": key, "status": assess(frame, key).status}
        for alias, key in zip(
            ("DEC-001", "DEC-002", "DEC-003"),
            (CHECKOUT, nx.DECISION_B, PAYMENTS),
            strict=True,
        )
    ]

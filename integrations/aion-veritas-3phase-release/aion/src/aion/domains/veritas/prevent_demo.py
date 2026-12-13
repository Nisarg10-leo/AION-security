"""Synthetic local CI gate, immutable guardrail history and comparison."""

import argparse
import json
import math
import platform
import statistics
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from time import perf_counter_ns

from aion.cortex.registry import OntologyIndex
from aion.domains.cybersecurity.domain import term
from aion.mnemosyne.contracts import EventLog, RetractClaim, TemporalTransaction

from . import fixture as f
from .contracts import Decision, Scope
from .demo import CHECKOUT, PAYMENTS, point, transactions, write
from .engine import Frame, Session
from .evaluation import full
from .prevent import (
    Catalog,
    GateRequest,
    GateResult,
    GateState,
    Guardrail,
    GuardrailTracker,
    ProposedChange,
    gate,
)
from .vocabulary import VERSION, checked_index

CHECKOUT_CHANGE = "synthetic:prevent:remove-checkout-primary"
LABELS = ("initial", "unrelated", "unsupported", "verified", "withdrawn", "expired")


def load_catalog(root: Path) -> Catalog:
    path = root / "prevent" / "catalog.json"
    if path.stat().st_size > 64 * 1024:
        raise ValueError("catalog exceeds size limit")
    return Catalog.from_json(path.read_bytes())


def lifecycle_events(root: Path) -> tuple[TemporalTransaction, ...]:
    verified = f.attestation(
        "standby-verified",
        "checkout",
        "checkout-boundary",
        "effective",
        control="checkout-standby",
    )
    unsupported = f.attestation(
        "standby-configuration-only",
        "checkout",
        "checkout-boundary",
        "effective",
        control="checkout-standby",
        method="configuration-status-only",
    )
    verdict = next(
        item.record.claim_id
        for item in verified.rows.claims
        if item.record.predicate_id == term("attestationVerdict")
    )
    original = transactions(root)
    return (
        *original[:2],
        original[4],
        f.tx("standby-unverified-source", *unsupported.operations()),
        f.tx("standby-verified-source", *verified.operations()),
        f.tx(
            "standby-revised-source",
            RetractClaim(
                type="claim_retracted",
                ontology_version=VERSION,
                claim_id=verdict,
                reason="Verified standby attestation withdrawn from eligible support",
            ),
        ),
    )


def fixed_policy(
    frame: Frame, proposal: ProposedChange, decisions: dict[str, Decision]
) -> GateState:
    """Independent fixed policy over the same verified decision/control inputs."""
    if proposal.kind == "no_modeled_effect":
        return "PASS_UNDER_MODELED_POLICY"
    if proposal.kind == "unknown_configuration":
        return "INSUFFICIENT_EVIDENCE"
    waiting: GateState = "PASS_UNDER_MODELED_POLICY"
    for key in proposal.decision_ids:
        prior = decisions.get(key)
        if prior is None or prior.status == "INSUFFICIENT_EVIDENCE":
            waiting = "INSUFFICIENT_EVIDENCE"
            continue
        if prior.status != "SUPPORTED_UNDER_POLICY":
            if waiting == "PASS_UNDER_MODELED_POLICY":
                waiting = "REVIEW_REQUIRED"
            continue
        selected = [
            row
            for row in prior.assumptions
            if proposal.control_id
            in {
                row.control_id,
                *frame.facts.links(row.assumption_id, "assumptionAlternativeControl"),
            }
        ]
        if not selected:
            waiting = "INSUFFICIENT_EVIDENCE"
        elif any(not set(row.supporting_controls) - {proposal.control_id} for row in selected):
            return "BLOCK_UNDER_MODELED_POLICY"
    return waiting


def _fixture(
    root: Path, index: OntologyIndex, catalog: Catalog
) -> tuple[
    Session,
    GuardrailTracker,
    dict[str, dict[str, GateResult]],
    dict[str, dict[str, GateState]],
    dict[str, tuple[str, ...]],
    bool,
    bool,
]:
    events = lifecycle_events(root)
    store, token = f.store()
    for item in events[:2]:
        f.commit(store, token, item)
    session = Session(store, index)
    decisions_tracker = session.tracker(f.AT)
    incremental = GuardrailTracker(catalog)
    reference = GuardrailTracker(catalog)
    snapshots = {}
    fixed = {}
    recomputed = {}
    parity = True
    base_supported = False
    for sequence, label in enumerate(LABELS, 2):
        if 2 < sequence <= len(events):
            f.commit(store, token, events[sequence - 1])
        if label == "expired":
            frame = session.frame(Scope(valid_at=f.REVIEW, through_sequence=len(events)))
            decisions = full(frame)
            changed = None
        else:
            frame, decisions = decisions_tracker.refresh()
            changed = decisions_tracker.reassessed
        if label == "initial":
            base_supported = all(
                decisions[key].status == "SUPPORTED_UNDER_POLICY" for key in (CHECKOUT, PAYMENTS)
            )
        snapshots[label] = incremental.refresh(frame, decisions, changed)
        recomputed[label] = incremental.recomputed
        independent_frame = session.frame(frame.context.scope)
        independent = full(independent_frame)
        calculated = reference.refresh(independent_frame, independent)
        parity &= calculated == snapshots[label]
        fixed[label] = {
            row.change_id: fixed_policy(independent_frame, row, independent)
            for row in catalog.changes
        }
    return (
        session,
        incremental,
        snapshots,
        fixed,
        recomputed,
        parity and (incremental.lifecycle.history == reference.lifecycle.history),
        base_supported,
    )


def _scores(actual: list[GateState], expected: list[str]) -> dict[str, object]:
    blocked = "BLOCK_UNDER_MODELED_POLICY"
    passed = "PASS_UNDER_MODELED_POLICY"
    return {
        "decisions_correct": [
            sum(got == want for got, want in zip(actual, expected, strict=True)),
            len(expected),
        ],
        "policy_breaks_identified": [
            sum(got == want == blocked for got, want in zip(actual, expected, strict=True)),
            expected.count(blocked),
        ],
        "policy_breaks_missed": sum(
            want == blocked and got != blocked for got, want in zip(actual, expected, strict=True)
        ),
        "legitimate_changes_blocked": [
            sum(
                want == passed and got == blocked
                for got, want in zip(actual, expected, strict=True)
            ),
            expected.count(passed),
        ],
    }


def evaluate_fixture(root: Path, index: OntologyIndex, *, save: bool = False) -> dict[str, object]:
    catalog = load_catalog(root)
    session, tracker, snapshots, fixed, recomputed, parity, base_supported = _fixture(
        root, index, catalog
    )
    expectations = json.loads((root / "prevent" / "expected.json").read_bytes())
    expected = [value for label in LABELS for value in expectations["expectations"][label]]
    order = tuple(row.change_id for row in catalog.changes)
    if list(order) != expectations["proposals_in_catalog_order"]:
        raise ValueError("approved catalog order differs from independent development expectations")
    actual = [snapshots[label][key].status for label in LABELS for key in order]
    fixed_actual = [fixed[label][key] for label in LABELS for key in order]
    history = tracker.lifecycle.history
    checkout = tuple(row for row in history if row.change_id == CHECKOUT_CHANGE)
    initial_gate, retired_gate = (
        snapshots["initial"][CHECKOUT_CHANGE],
        snapshots["verified"][CHECKOUT_CHANGE],
    )
    historic = gate(
        session,
        catalog,
        GateRequest(schema_version="prevent.1", change_id=CHECKOUT_CHANGE, scope=point(2)),
    )
    unsupported_id = gate(
        session,
        catalog,
        GateRequest(
            schema_version="prevent.1",
            change_id="synthetic:prevent:outside-catalog",
            scope=point(2),
        ),
    )
    lifecycle = [row.status for row in checkout]
    score_c = _scores(actual, expected)
    denominator = tuple(
        clause
        for label in LABELS
        for result in snapshots[label].values()
        for clause in result.invariants
    )
    complete = sum(
        bool(clause.evidence)
        and all(ref.source_revision and ref.claim_id for ref in clause.evidence)
        and clause.evidence_fresh_until is not None
        for clause in denominator
    )
    # The fixed policy has the same gates for this cohort. Derive its retirement decision
    # from whether the known prior block lifts at the verified protection cutoff.
    fixed_retired = (
        fixed["initial"][CHECKOUT_CHANGE] == "BLOCK_UNDER_MODELED_POLICY"
        and fixed["verified"][CHECKOUT_CHANGE] == "PASS_UNDER_MODELED_POLICY"
        and fixed["unsupported"][CHECKOUT_CHANGE] == "BLOCK_UNDER_MODELED_POLICY"
    )
    retire_ok = lifecycle == expectations["expected_checkout_guardrail_lifecycle"]
    score_a = _scores(fixed_actual, expected)
    score_a["retirement_correct"] = [int(fixed_retired), 1]
    score_a["evidence_complete"] = None
    score_c["retirement_correct"] = [int(retire_ok), 1]
    score_c["evidence_complete"] = [complete, len(denominator)]
    checks = {
        "modeled-initial-scope-satisfies-policy": base_supported,
        "policy-breaking-change-blocked": initial_gate.status == "BLOCK_UNDER_MODELED_POLICY"
        and initial_gate.invariants[0].status == "VIOLATED",
        "unrelated-change-and-missing-evidence-controlled": not recomputed["unrelated"]
        and snapshots["unsupported"][CHECKOUT_CHANGE].status == "BLOCK_UNDER_MODELED_POLICY"
        and unsupported_id.status == "INSUFFICIENT_EVIDENCE"
        and unsupported_id.context is not None,
        "verified-alternative-retires-guardrail": retired_gate.status == "PASS_UNDER_MODELED_POLICY"
        and retire_ok,
        "historical-guardrails-reproduced": historic == initial_gate,
        "incremental-and-full-parity": parity,
        "independent-expected-outcomes-matched": actual == expected and fixed_actual == expected,
    }
    if save:
        directory = root / "prevent"
        for model in (Catalog, GateRequest, GateResult, Guardrail):
            write(directory / f"{model.__name__}.schema.json", model.model_json_schema())
        (directory / "EventLog.json").write_bytes(session.store.export_log())
        for label, cutoff in (("before", 2), ("after", 5)):
            request = GateRequest(
                schema_version="prevent.1", change_id=CHECKOUT_CHANGE, scope=point(cutoff)
            )
            write(directory / f"gate-{label}.request.json", request.model_dump(mode="json"))
            write(
                directory / f"gate-{label}.response.json",
                gate(session, catalog, request).model_dump(mode="json"),
            )
    return {
        "institution": "Northstar Synthetic Bank",
        "evaluated_control_scopes": [CHECKOUT, PAYMENTS],
        "checks": checks,
        "before": initial_gate.model_dump(mode="json"),
        "after_verified_alternative": retired_gate.model_dump(mode="json"),
        "unsupported_case": unsupported_id.model_dump(mode="json"),
        "scenario_outcomes": {
            label: {key: val.status for key, val in row.items()} for label, row in snapshots.items()
        },
        "recomputed": recomputed,
        "guardrail_history": [row.model_dump(mode="json") for row in history],
        "comparative_scores": {
            "fixed_policy": score_a,
            "full_recomputation": score_c if parity else None,
            "incremental": score_c,
        },
        "expectations_sha256": sha256(
            (root / "prevent" / "expected.json").read_bytes()
        ).hexdigest(),
    }


@dataclass
class Timing:
    name: str
    samples: list[float]

    def report(self) -> dict[str, object]:
        ordered = sorted(self.samples)
        return {
            "metric": self.name,
            "samples_ms": self.samples,
            "sample_count": len(ordered),
            "p50_ms": round(statistics.median(ordered), 3),
            "p95_ms": round(ordered[math.ceil(len(ordered) * 0.95) - 1], 3),
        }


def timings(
    root: Path, index: OntologyIndex, *, repeat: int = 8, warmup: int = 2
) -> dict[str, object]:
    all_types = {
        key: Timing(key, [])
        for key in ("proposal_only", "fixed_policy_only", "full_update", "incremental_update")
    }
    catalog = load_catalog(root)
    events = lifecycle_events(root)
    target = catalog.changes[0]
    for n in range(warmup + repeat):
        for method in all_types:
            ledger, token = f.store()
            for operation in events[:4]:
                f.commit(ledger, token, operation)
            session = Session(ledger, index)
            decision_tracker = session.tracker(f.AT)
            cached, decisions = decision_tracker.refresh()
            state = GuardrailTracker(catalog)
            state.refresh(cached, decisions, decision_tracker.reassessed)
            t0 = perf_counter_ns()
            if method == "proposal_only":
                # Measure the full read-only gate, including frozen-view preparation.
                gate(
                    session,
                    catalog,
                    GateRequest(
                        schema_version="prevent.1",
                        change_id=target.change_id,
                        scope=point(4),
                    ),
                )
            elif method == "fixed_policy_only":
                fixed_policy(cached, target, decisions)
            else:
                f.commit(ledger, token, events[4])
                if method == "incremental_update":
                    frame, assessed = decision_tracker.refresh()
                    state.refresh(frame, assessed, decision_tracker.reassessed)
                else:
                    frame = session.frame(point(5))
                    state.refresh(frame, full(frame))
            value = round((perf_counter_ns() - t0) / 1e6, 3)
            if n >= warmup:
                all_types[method].samples.append(value)
    return {
        "environment": {
            "python": platform.python_version(),
            "platform": platform.system(),
            "arch": platform.machine(),
        },
        "discarded_warmups": warmup,
        "percentiles": "p50 median; p95 nearest rank",
        "scopes": {
            "proposal_only": "Frozen snapshot preparation plus modeled hypothetical gate.",
            "fixed_policy_only": "Verification-free rule computation over already verified, cached inputs.",
            "full_update": "Evidence admission, complete proof/decision recomputation and all guardrails.",
            "incremental_update": "Same evidence admission, dependency-based proof/decision and guardrail update.",
        },
        "observed": {name: row.report() for name, row in all_types.items()},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", type=Path, default=Path("domains/cybersecurity/veritas"))
    parser.add_argument("--out", type=Path)
    parser.add_argument("--build-fixtures", action="store_true")
    sub = parser.add_subparsers(dest="operation")
    sub.add_parser("demo")
    sub.add_parser("evaluate")
    ci = sub.add_parser("gate")
    ci.add_argument("request", type=Path)
    args = parser.parse_args()
    root: Path = args.adapter
    index = checked_index(root)
    if args.operation == "gate":
        request = GateRequest.from_json(args.request.read_bytes())
        store, authority = f.store()
        log = root / "prevent" / "EventLog.json"
        if log.stat().st_size > EventLog.max_wire_bytes:
            raise ValueError("temporal wire cap exceeded")
        store.replay(log.read_bytes(), write_token=authority)
        result = gate(Session(store, index), load_catalog(root), request)
        print(result.model_dump_json(indent=2))
        return {
            "PASS_UNDER_MODELED_POLICY": 0,
            "BLOCK_UNDER_MODELED_POLICY": 3,
            "REVIEW_REQUIRED": 4,
            "INSUFFICIENT_EVIDENCE": 5,
        }[result.status]
    if args.operation == "evaluate":
        output = timings(root, index)
        passed = True
    else:
        output = evaluate_fixture(root, index, save=args.build_fixtures)
        checks = output["checks"]
        passed = isinstance(checks, dict) and all(checks.values())
    if args.out is not None:
        write(args.out, output)
    print(json.dumps(output, indent=2, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

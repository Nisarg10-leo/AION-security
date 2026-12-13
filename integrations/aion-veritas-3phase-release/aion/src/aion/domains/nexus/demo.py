"""Execute the N001–N015 synthetic controls and export released wire examples."""

import json
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from time import perf_counter_ns

from aion.contracts import canonical_json
from aion.cortex.limits import MAX_JSON_BYTES, read_bounded
from aion.cortex.registry import OntologyIndex
from aion.domains.cybersecurity import sample as d
from aion.domains.veritas import fixture as v
from aion.domains.veritas.contracts import Action, Options, Scope
from aion.domains.veritas.demo import EXPOSURE_A, PAYMENTS
from aion.domains.veritas.engine import Unavailable, for_assessment
from aion.mnemosyne.contracts import TemporalTransaction

from . import fixture as f
from .contracts import (
    AssessmentQuery,
    CombinedAssessment,
    GateQuery,
    GateResult,
    Guardrail,
    Optimization,
    OptimizeQuery,
    Request,
    Response,
)
from .engine import CompositionError, NexusSession, NexusTracker, combined
from .simulation import Lifecycle, gate, optimize


def save(path: Path, data: object) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def point(sequence: int) -> Scope:
    return Scope(valid_at=v.AT, through_sequence=sequence)


def options() -> Options:
    return Options(
        actions=tuple(
            Action(
                option_id=identifier, estimated_cost_units=cost, estimated_downtime_minutes=duration
            )
            for identifier, cost, duration in (
                (f.RESTORE_CHECKOUT, 110, 15),
                (f.RESTORE_SECOND, 140, 25),
                (f.RESTORE_BOTH, 900, 120),
            )
        ),
        required_assessment_ids=(f.MAIN, EXPOSURE_A),
        max_downtime_minutes=45,
        max_cost_units=1000,
        downtime_model="parallel",
        compatible_pairs=((f.RESTORE_CHECKOUT, f.RESTORE_SECOND),),
    )


def build_inputs(root: Path, scenario: f.Fixture) -> None:
    events = root / "events"
    events.mkdir(exist_ok=True)
    for number, (name, value) in enumerate(scenario.steps.items(), 1):
        (events / f"{number:02}-{name}.json").write_bytes(canonical_json(value))
    save(
        root / "catalog.json",
        {
            "scope": "Only these release-owned synthetic defensive simulations are available through the demo API.",
            "proposed_changes": {
                key: {
                    "combined_id": row.combined_id,
                    "transaction": row.transaction.model_dump(mode="json"),
                }
                for key, row in scenario.changes.items()
            },
            "defensive_options": {
                key: row.model_dump(mode="json") for key, row in scenario.options.items()
            },
        },
    )


def read_inputs(root: Path, index: OntologyIndex) -> f.Fixture:
    reviewed = f.capture(index)
    steps = {}
    for number, (name, expect) in enumerate(reviewed.steps.items(), 1):
        row = TemporalTransaction.from_json(
            read_bounded(
                root / "events" / f"{number:02}-{name}.json", TemporalTransaction.max_wire_bytes
            )
        )
        if row != expect:
            raise CompositionError(f"synthetic event {name} differs from the reviewed fixture")
        steps[name] = row
    catalog = json.loads(read_bounded(root / "catalog.json", MAX_JSON_BYTES))
    for key, entry in reviewed.changes.items():
        value = catalog["proposed_changes"][key]
        if value != {
            "combined_id": entry.combined_id,
            "transaction": entry.transaction.model_dump(mode="json"),
        }:
            raise CompositionError("proposed change differs from the reviewed fixture")
    for key, operation in reviewed.options.items():
        if catalog["defensive_options"][key] != operation.model_dump(mode="json"):
            raise CompositionError("option differs from the reviewed fixture")
    if set(catalog["proposed_changes"]) != set(reviewed.changes) or (
        set(catalog["defensive_options"]) != set(reviewed.options)
    ):
        raise CompositionError("catalog includes an unsupported entry")
    return replace(reviewed, steps=steps)


def run_request(session: NexusSession, fixture: f.Fixture, wire: bytes) -> Response:
    try:
        if len(wire) > 64 * 1024:
            raise ValueError("request cap")
        operation = Request.from_json(wire).query
    except (ValueError, RecursionError):
        return Response(error="INVALID_REQUEST", message="invalid NEXUS request envelope")
    try:
        if isinstance(operation, AssessmentQuery):
            return Response(
                assessment=combined(session, session.frame(operation.scope), operation.combined_id)
            )
        if isinstance(operation, GateQuery):
            return Response(
                gate=gate(
                    session,
                    operation.scope,
                    operation.change_id,
                    fixture.changes[operation.change_id],
                )
            )
        return Response(optimization=optimize(session, operation.scope, operation.options, fixture))
    except CompositionError as error:
        return Response(error="INVALID_COMPOSITION", message=str(error))
    except Unavailable:
        return Response(error="UNAVAILABLE_SCOPE", message="exact knowledge cutoff is unavailable")
    except KeyError:
        return Response(
            error="UNKNOWN_ID", message="requested ID is outside the approved scope or catalog"
        )
    except (ValueError, OverflowError, RecursionError):
        return Response(
            error="INCOMPLETE",
            message="a complete scoped proof or counterfactual could not be established",
        )


def _rejected(index: OntologyIndex, scenario: f.Fixture, case: str) -> bool:
    ledger, authority = f.fresh(index)
    session = NexusSession(ledger, index)
    for tx in tuple(scenario.steps.values())[:3]:
        f.commit(ledger, authority, tx)
    sample = v.Records.attributed("nexus-negative-" + case, "Synthetic negative composition scope.")
    sample.add(
        "CombinedExposureAssessment",
        v.key("nexus-negative-" + case),
        combinedFirst=d.ref(EXPOSURE_A),
        combinedSecond=d.ref(EXPOSURE_A if case == "duplicate" else f.ASSESSMENT_B),
        combinedDeployment=d.ref(
            f.DEPLOYMENT if case == "duplicate" else v.naming("deployment", "processor")
        ),
        combinedAsset=d.ref(f.ASSET),
        combinedConfiguration=d.lit(f.CONFIG),
    )
    tx = v.tx(
        "nexus-negative-" + case,
        *(f.rewrite(op, index, session.pin.fingerprint) for op in sample.operations()),
    )
    f.commit(ledger, authority, tx)
    try:
        session.frame(point(4))
    except CompositionError as error:
        return ("distinct vulnerability" if case == "duplicate" else "exact deployment") in str(
            error
        )
    return False


def demonstration(root: Path, index: OntologyIndex, *, export: bool = False) -> dict[str, object]:
    fixture = read_inputs(root, index)
    expected = json.loads(read_bounded(root / "development-expectations.json", MAX_JSON_BYTES))
    store, token = f.fresh(index)
    session = NexusSession(store, index)
    tracker = NexusTracker(session, v.AT)
    timeline: dict[int, dict[str, CombinedAssessment]] = {}
    profiler = []
    full_parity = True
    untouched = []
    for name, event in fixture.steps.items():
        receipt = f.commit(store, token, event)
        if receipt.sequence < 3:
            continue
        start = perf_counter_ns()
        frame, decisions, result = tracker.refresh()
        increment = (perf_counter_ns() - start) / 1e6
        start = perf_counter_ns()
        ref = session.frame(point(receipt.sequence))
        unprojected = session.original(point(receipt.sequence))
        oracle = {key: combined(session, ref, key, unprojected) for key in result}
        complete = (perf_counter_ns() - start) / 1e6
        full_parity &= result == oracle
        timeline[receipt.sequence] = result
        untouched.append(decisions[PAYMENTS])
        facts = {row.fact for row in frame.view.bases} | {
            row.fact for row in frame.view.conclusions if row.status == "SUPPORTED"
        }
        profiler.append(
            {
                "sequence": receipt.sequence,
                "event": name,
                "ground_facts": len(facts),
                "maintained_refresh_ms": round(increment, 3),
                "reference_refresh_ms": round(complete, 3),
            }
        )
    trusted = store.export_log()
    lifecycle = Lifecycle()
    provenance = {}
    for cutoff in (4, 7, 8, 11, 12):
        gate_result = gate(session, point(cutoff), f.OMIT, fixture.changes[f.OMIT])
        guard = lifecycle.observe(gate_result)
        provenance[str(cutoff)] = guard.status if guard is not None else None
    introduced = gate(session, point(4), f.INTRODUCE, fixture.changes[f.INTRODUCE])
    origin = introduced.guardrail
    preserved_guard = Lifecycle()
    preserved_guard.observe(introduced)
    repeated = gate(session, point(6), f.INTRODUCE, fixture.changes[f.INTRODUCE])
    preserved_guard.observe(repeated)
    early = point(4).model_copy(update={"valid_at": v.START + timedelta(hours=1)})
    early_result = combined(session, session.frame(early), f.MAIN)
    portfolio = optimize(session, point(13), options(), fixture)
    denied = optimize(
        session, point(13), options().model_copy(update={"compatible_pairs": ()}), fixture
    )
    serial = optimize(
        session, point(13), options().model_copy(update={"downtime_model": "serial"}), fixture
    )
    winner = portfolio.recommended
    historical = combined(session, session.frame(point(4)), f.MAIN)
    original = timeline[4][f.MAIN]
    duplicate_rejected = _rejected(index, fixture, "duplicate")
    incompatible_rejected = _rejected(index, fixture, "scope")
    trajectory = {str(k): item[f.MAIN].status for k, item in timeline.items()}
    unrelated_exposure = for_assessment(
        session.frame(point(13)), v.naming("assessment", "payments")
    )
    checks = {
        "N001": timeline[3][f.MAIN].status == "NOT_ESTABLISHED"
        and all(row.applicability_supported for row in timeline[3][f.MAIN].findings)
        and not timeline[3][f.MAIN].proof_ids,
        "N002": bool(original.proof_ids)
        and all(
            item.applicability_proof_ids and item.evidence for item in original.applicability_proofs
        )
        and original.status == "MITIGATED_UNDER_POLICY"
        and timeline[13][f.MAIN].status == "SUPPORTED_COMBINED_POTENTIAL_EXPOSURE",
        "N003": duplicate_rejected,
        "N004": incompatible_rejected
        and early_result.status == "INSUFFICIENT_EVIDENCE"
        and not early_result.proof_ids,
        "N005": trajectory["7"] == "INSUFFICIENT_EVIDENCE"
        and trajectory["9"] == "CONFLICTING_EVIDENCE"
        and not timeline[9][f.MAIN].proof_ids
        and len(timeline[9][f.MAIN].condition_reviews[0].witness_ids) == 2,
        "N006": bool(timeline[6][f.MAIN].proof_ids) and not timeline[7][f.MAIN].proof_ids,
        "N007": len(timeline[5][f.MAIN].joint_proofs[0].source_families) == 2
        and len(timeline[6][f.MAIN].joint_proofs[0].source_families) == 1
        and bool(timeline[6][f.MAIN].proof_ids),
        "N008": historical == original and bool(timeline[8][f.MAIN].proof_ids),
        "N009": lifecycle.history[0].combined_id == f.MAIN
        and bool(lifecycle.history[0].supporting_proof_ids),
        "N010": provenance == expected["guard_at_cutoff"],
        "N011": origin is not None
        and not introduced.before.proof_ids
        and bool(introduced.hypothetical.proof_ids)
        and {
            "before": introduced.before.status,
            "after": introduced.hypothetical.status,
            "gate": introduced.status,
            "has_dependent_decisions": bool(introduced.hypothetical.dependent_decisions),
        }
        == expected["new_hypothetical"]
        and not session.frame(point(4)).incoming_ids("decisionForAssessment", f.UNAPPROVED_A)
        and not session.frame(point(4)).incoming_ids("decisionForAssessment", f.UNAPPROVED_B),
        "N012": all(row == untouched[0] for row in untouched)
        and unrelated_exposure.applicability_supported
        and repeated.status == introduced.status
        and origin is not None
        and preserved_guard.latest[origin.guardrail_id].status == "ACTIVE",
        "N013": winner is not None
        and winner.cost_units == expected["portfolio"]["cost_units"]
        and winner.downtime_minutes == expected["portfolio"]["downtime_parallel_minutes"]
        and serial.recommended is not None
        and serial.recommended.downtime_minutes == expected["portfolio"]["downtime_serial_minutes"]
        and denied.status == expected["portfolio"]["without_approved_pair"]
        and {item.assessment_id for item in winner.individual} == {EXPOSURE_A}
        and {item.combined_id for item in winner.combined} == {f.MAIN},
        "N014": trusted == store.export_log(),
        "N015": full_parity and trajectory == expected["main_at_cutoff"],
    }
    if export:
        target = root / "integration"
        target.mkdir(exist_ok=True)
        (target / "EventLog.json").write_bytes(trusted)
        from aion.domains.convergence.graph import vocabulary

        save(target / "ontology-map.json", vocabulary(index))
        for model in (Request, Response, CombinedAssessment, Guardrail, GateResult, Optimization):
            save(target / f"{model.__name__}.schema.json", model.model_json_schema())
        requests: dict[str, AssessmentQuery | GateQuery | OptimizeQuery] = {
            "combined-assessment": AssessmentQuery(
                op="assess_combined", scope=point(5), combined_id=f.MAIN
            ),
            "prevent-new": GateQuery(
                op="evaluate_combined_change", scope=point(4), change_id=f.INTRODUCE
            ),
            "prevent-retirement": GateQuery(
                op="evaluate_combined_change", scope=point(11), change_id=f.OMIT
            ),
            "counterfactual": OptimizeQuery(
                op="evaluate_defensive_portfolio", scope=point(13), options=options()
            ),
        }
        for label, query in requests.items():
            request = Request(schema_version="nexus.1", query=query)
            response = run_request(session, fixture, canonical_json(request))
            if response.error:
                raise ValueError(f"example {label}: {response.error}")
            save(target / f"{label}.request.json", request.model_dump(mode="json"))
            save(target / f"{label}.response.json", response.model_dump(mode="json"))
    return {
        "checks": checks,
        "passed": sum(checks.values()),
        "total": len(checks),
        "trajectory": trajectory,
        "guardrail_status_at_cutoff": provenance,
        "guardrail_versions": [item.model_dump(mode="json") for item in lifecycle.history],
        "new_hypothetical": introduced.model_dump(mode="json"),
        "independent_proof": original.model_dump(mode="json"),
        "profile": profiler,
        "portfolio": portfolio.model_dump(mode="json"),
        "known_limits": [
            "Synthetic policy and exactly two distinct findings per composition.",
            "One sample per cutoff and reasoning path. Durations exclude fixture admission.",
        ],
    }

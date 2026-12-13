"""Run reproducible synthetic interventions and generate integration examples."""

import json
from datetime import timedelta
from hashlib import sha256
from pathlib import Path

from aion.contracts import canonical_json
from aion.cortex.registry import OntologyIndex
from aion.mnemosyne.contracts import TemporalTransaction

from . import fixture as f
from .api import handle
from .contracts import (
    Action,
    AssessmentRequest,
    ChangesRequest,
    DecisionRequest,
    Options,
    OptionsRequest,
    Request,
    Response,
    Scope,
)
from .counterfactual import optimize
from .engine import Frame, Session, assess, change_report
from .vocabulary import generate

CHECKOUT = f.naming("decision", "checkout")
PROCESSOR = f.naming("decision", "processor")
PAYMENTS = f.naming("decision", "payments")
EXPOSURE_A = f.naming("assessment", "checkout")
EXPOSURE_B = f.naming("assessment", "processor")
TEMPORARY = (f.naming("option", "restore-checkout"), f.naming("option", "restore-processor"))
FULL = f.naming("option", "full-remediation")
CHEAP = f.naming("option", "cheap-unverified")
ORDER = (
    "initial",
    "institution",
    "control-change",
    "asset-change",
    "unrelated",
    "independent",
    "unsupported-control",
    "apparent-conflict",
    "conflict",
    "missing-control",
)


def point(sequence: int) -> Scope:
    return Scope(valid_at=f.AT, through_sequence=sequence)


def options() -> Options:
    return Options(
        actions=tuple(
            Action(option_id=key, estimated_cost_units=cost, estimated_downtime_minutes=minutes)
            for key, cost, minutes in (
                (FULL, 900, 120),
                (TEMPORARY[0], 110, 15),
                (TEMPORARY[1], 140, 25),
                (CHEAP, 20, 5),
            )
        ),
        required_assessment_ids=(EXPOSURE_A, EXPOSURE_B),
        max_downtime_minutes=150,
        max_cost_units=1_000,
        downtime_model="parallel",
        compatible_pairs=(TEMPORARY,),
    )


def write(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_fixtures(root: Path, index: OntologyIndex) -> None:
    path = root / "events"
    path.mkdir(exist_ok=True)
    events = f.revisions(index)
    for sequence, key in enumerate(ORDER, 1):
        (path / f"{sequence:02}-{key}.json").write_bytes(canonical_json(events[key]))


def transactions(root: Path) -> tuple[TemporalTransaction, ...]:
    return tuple(
        TemporalTransaction.from_json((root / "events" / f"{sequence:02}-{name}.json").read_bytes())
        for sequence, name in enumerate(ORDER, 1)
    )


def inventory_hash(frame: Frame) -> str:
    inventory = frame.d001_corpus
    encoded = sorted(
        canonical_json(row)
        for row in (
            *inventory.entities,
            *inventory.evidence,
            *inventory.claims,
        )
    )
    return sha256(b"\n".join(encoded)).hexdigest()


def demonstrate(
    root: Path, index: OntologyIndex, examples: Path | None = None
) -> dict[str, object]:
    store, token = f.store()
    events = transactions(root)
    for event in events[:2]:
        f.commit(store, token, event)
    session = Session(store, index)
    tracker = session.tracker(f.AT)
    snapshots = {}
    frames = {}
    evaluated = {}
    for seq in range(2, len(events) + 1):
        if seq > 2:
            f.commit(store, token, events[seq - 1])
        frame, decisions = tracker.refresh()
        frames[seq] = frame
        snapshots[seq] = decisions
        evaluated[seq] = tracker.reassessed
    for seq, decisions in snapshots.items():
        full = session.frame(point(seq))
        if {key: assess(full, key) for key in decisions} != decisions:
            raise AssertionError(f"incremental results diverge at cutoff {seq}")
    duplicate = f.commit(store, token, events[2])
    old, next_view = snapshots[2], snapshots[3]
    after = snapshots[4]
    first, second = frames[2], frames[3]
    change = change_report(session, point(2), point(3), old, next_view)
    baseline_assessment = optimize(frames[4], options())
    constrained = optimize(frames[4], options().model_copy(update={"max_downtime_minutes": 14}))
    slow_model = optimize(frames[4], options().model_copy(update={"downtime_model": "serial"}))
    next_time = f.AT + timedelta(days=7)
    stale = assess(session.frame(Scope(valid_at=next_time, through_sequence=2)), CHECKOUT)
    expired = assess(session.frame(Scope(valid_at=f.REVIEW, through_sequence=2)), CHECKOUT)
    historical = assess(session.frame(point(2)), CHECKOUT)
    replayed, authority = f.store()
    replayed.replay(store.export_log(), write_token=authority)
    replay_session = Session(replayed, index)
    replay_ok = assess(replay_session.frame(point(2)), CHECKOUT) == historical
    results = {
        "V01-control-invalidated": old[CHECKOUT].status == "SUPPORTED_UNDER_POLICY"
        and next_view[CHECKOUT].status == "REVIEW_REQUIRED"
        and next_view[CHECKOUT].exposure.status == "POTENTIAL_EXPOSURE"
        and evaluated[3] == (CHECKOUT,)
        and len(change) == 1
        and len(change[0].invalidated_assumptions) == 1
        and bool(change[0].changed_evidence and change[0].event_ids),
        "V02-inventory-unchanged": inventory_hash(first) == inventory_hash(second),
        "V03-unrelated-decision-preserved": old[PAYMENTS] == next_view[PAYMENTS]
        and evaluated[5] == (),
        "V04-cross-service": old[PROCESSOR].status == "INSUFFICIENT_EVIDENCE"
        and after[PROCESSOR].status == "REVIEW_REQUIRED"
        and after[PROCESSOR].exposure.asset_relevance_supported
        and evaluated[4] == (PROCESSOR,),
        "V05-duplicate-delivery": duplicate.sequence == 3
        and len(tracker.refresh()[1]) == 3
        and not tracker.reassessed,
        "V06-independent-source-retained": snapshots[6][PAYMENTS].status == "SUPPORTED_UNDER_POLICY"
        and snapshots[6][PAYMENTS].assumptions[0].independent_sources == ("payments-b",),
        "V07-unsupported-effectiveness": snapshots[7][CHECKOUT].status == "REVIEW_REQUIRED",
        "V08-scope-differentiation": snapshots[8][CHECKOUT].status == "REVIEW_REQUIRED"
        and snapshots[9][CHECKOUT].status == "CONFLICTING_EVIDENCE",
        "V09-missing-stale-and-expired": snapshots[10][PAYMENTS].status == "INSUFFICIENT_EVIDENCE"
        and snapshots[10][PAYMENTS].assumptions[0].state == "MISSING"
        and stale.assumptions[0].state == "STALE"
        and expired.status == "EXPIRED",
        "V10-historical-replay": historical == old[CHECKOUT] and replay_ok,
        "C01-feasible-combination": baseline_assessment.recommended is not None
        and set(baseline_assessment.recommended.options) == set(TEMPORARY),
        "C02-cheapest-rejected": any(
            row.options == (CHEAP,) and bool(row.violations)
            for row in baseline_assessment.alternatives
        ),
        "C03-infeasible": constrained.status == "NO_FEASIBLE_OPTION",
        "C04-downtime-assumption": slow_model.recommended is not None
        and slow_model.recommended.downtime_minutes == 40,
        "C05-conflict-cannot-be-covered": optimize(frames[9], options()).status
        == "NO_FEASIBLE_OPTION",
    }
    known_requests: dict[
        str, AssessmentRequest | ChangesRequest | DecisionRequest | OptionsRequest
    ] = {
        "assess-exposure": AssessmentRequest(
            op="assess_exposure", scope=point(3), assessment_id=EXPOSURE_A
        ),
        "assess-risk-decision": DecisionRequest(
            op="assess_risk_decision", scope=point(3), decision_id=CHECKOUT
        ),
        "list-affected-decisions": ChangesRequest(
            op="list_affected_decisions", scope=point(3), before_sequence=2
        ),
        "explain-decision-change": ChangesRequest(
            op="explain_decision_change",
            scope=point(3),
            before_sequence=2,
            decision_id=CHECKOUT,
        ),
        "reconstruct-historical-assessment": DecisionRequest(
            op="reconstruct_historical_assessment",
            scope=point(2),
            decision_id=CHECKOUT,
        ),
        "evaluate-defensive-options": OptionsRequest(
            op="evaluate_defensive_options", scope=point(4), request=options()
        ),
    }
    wire_before = store.export_log()
    for name, req in known_requests.items():
        request = Request(schema_version="veritas.1", query=req)
        response = Response.from_json(handle(session, canonical_json(request)))
        if response.error is not None:
            raise ValueError(f"example {name} failed: {response.error}")
        if examples is not None:
            examples.mkdir(parents=True, exist_ok=True)
            write(examples / f"{name}.request.json", request.model_dump(mode="json"))
            write(examples / f"{name}.response.json", response.model_dump(mode="json"))
    results["C06-isolation"] = store.export_log() == wire_before
    if examples is not None:
        write(examples / "Request.schema.json", Request.model_json_schema())
        write(examples / "Response.schema.json", Response.model_json_schema())
        write(examples / "Operations.schema.json", operation_schemas())
        (examples / "EventLog.json").write_bytes(wire_before)
    winner = baseline_assessment.recommended
    return {
        "institution": "Northstar Synthetic Bank",
        "policy": first.context.policy,
        "ontology_fingerprint": first.context.ontology_fingerprint,
        "rule_pin": first.context.rule_pin.model_dump(mode="json"),
        "inventory_sha256_before": inventory_hash(first),
        "inventory_sha256_after": inventory_hash(second),
        "initial": {key: outcome.model_dump(mode="json") for key, outcome in old.items()},
        "control_event": [row.model_dump(mode="json") for row in change],
        "state_history": {
            str(seq): {key: value.status for key, value in statuses.items()}
            for seq, statuses in snapshots.items()
        },
        "reassessed": {str(k): list(v) for k, v in evaluated.items()},
        "outcomes": {
            "options": baseline_assessment.model_dump(mode="json"),
            "recommended": winner.model_dump(mode="json") if winner is not None else None,
            "infeasible": constrained.status,
        },
        "historical": historical.model_dump(mode="json"),
        "full_recomputation_agreed_for_all_checked_cutoffs": True,
        "checks": results,
    }


def operation_schemas() -> dict[str, object]:
    contents = {
        "assess_exposure": "exposure",
        "assess_risk_decision": "decision",
        "reconstruct_historical_assessment": "decision",
        "list_affected_decisions": "previous_context",
        "explain_decision_change": "previous_context",
        "evaluate_defensive_options": "counterfactual",
    }
    success_payloads = sorted(set(contents.values()))
    definitions = {}
    for operation, payload in contents.items():
        definitions[operation + "_request"] = {
            "allOf": [
                {"$ref": "Request.schema.json"},
                {"properties": {"query": {"properties": {"op": {"const": operation}}}}},
            ],
        }
        definitions[operation + "_response"] = {
            "allOf": [
                {"$ref": "Response.schema.json"},
                {
                    "oneOf": [
                        {
                            "required": ["error", "message"],
                            "properties": {
                                "error": {"type": "string"},
                                "message": {"type": "string"},
                                "context": {"type": "null"},
                                "changes": {"maxItems": 0},
                                **{item: {"type": "null"} for item in success_payloads},
                            },
                        },
                        {
                            "required": ["context", payload],
                            "properties": {
                                "error": {"type": "null"},
                                "context": {"type": "object"},
                                **{
                                    item: {"type": "object" if item == payload else "null"}
                                    for item in success_payloads
                                },
                                **(
                                    {"changes": {"maxItems": 0}}
                                    if payload != "previous_context"
                                    else {}
                                ),
                            },
                        },
                    ]
                },
            ],
        }
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", "$defs": definitions}


def build(root: Path) -> OntologyIndex:
    from .vocabulary import checked_index

    generate(root.parent, root)
    index = checked_index(root)
    write_fixtures(root, index)
    return index

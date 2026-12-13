"""Scoped PREVENT guardrails and defensive option search over isolated ledger forks."""

from datetime import datetime, timedelta
from hashlib import sha256
from itertools import combinations
from typing import Literal

from aion.contracts import canonical_json
from aion.domains.veritas.contracts import Exposure, Options, Scope
from aion.domains.veritas.engine import Incomplete, for_assessment
from aion.mnemosyne.contracts import EventLog, RetractClaim, TemporalTransaction
from aion.mnemosyne.store import log_checksum

from .contracts import Alternative, CombinedAssessment, GateResult, Guardrail, Optimization
from .engine import NexusLedger, NexusSession, combined
from .fixture import CatalogEntry, Fixture, commit

POTENTIAL = "SUPPORTED_COMBINED_POTENTIAL_EXPOSURE"


def hypothetical(
    session: NexusSession,
    scope: Scope,
    original: bytes,
    changes: tuple[TemporalTransaction, ...],
) -> tuple[NexusSession, Scope]:
    """Apply only approved fixture operations to a validated in-memory prefix fork."""
    exported = EventLog.from_json(original)
    prefix = exported.commits[: scope.through_sequence]
    if len(prefix) != scope.through_sequence:
        raise KeyError("missing hypothetical cutoff")
    segment = exported.model_copy(update={"commits": prefix})
    segment = segment.model_copy(update={"content_sha256": log_checksum(segment)})
    base_time = prefix[-1].committed_at
    ticks = iter(range(1, 3 * (len(changes) + 1)))

    def clock() -> datetime:
        return base_time + timedelta(seconds=next(ticks))

    token = object()
    store = NexusLedger(session.index, token=token, clock=clock)
    store.replay(canonical_json(segment), write_token=token)
    active_claims = {
        row.claim.observation.record.claim_id
        for row in store.query(
            session.temporal_query(scope.valid_at, scope.through_sequence)
        ).claims
        if row.epistemic_status in {"accepted", "reported"}
    }
    sequence = scope.through_sequence
    for transaction in changes:
        eligible = tuple(
            item
            for item in transaction.operations
            if not isinstance(item, RetractClaim) or item.claim_id in active_claims
        )
        if eligible:
            receipt = commit(store, token, transaction.model_copy(update={"operations": eligible}))
            sequence = receipt.sequence
            active_claims.difference_update(
                item.claim_id for item in eligible if isinstance(item, RetractClaim)
            )
    return NexusSession(store, session.index), Scope(
        valid_at=scope.valid_at, through_sequence=sequence
    )


def guard_id(change: str, assessment: str) -> str:
    return "guardrail:nexus:" + sha256("\n".join((change, assessment)).encode()).hexdigest()


def _proved_clear(record: CombinedAssessment) -> bool:
    if record.status == "MITIGATED_UNDER_POLICY":
        return bool(record.proof_ids)
    return (
        record.status == "NOT_ESTABLISHED"
        and bool(record.condition_reviews)
        and all(row.status == "REFUTED" and row.citations for row in record.condition_reviews)
    )


def gate(
    session: NexusSession,
    scope: Scope,
    change: str,
    entry: CatalogEntry,
) -> GateResult:
    original = session.store.export_log()
    before = combined(session, session.frame(scope), entry.combined_id)
    scratch, counter_scope = hypothetical(session, scope, original, (entry.transaction,))
    after = combined(scratch, scratch.frame(counter_scope), entry.combined_id)
    status: Literal[
        "BLOCK_UNDER_MODELED_POLICY",
        "PASS_UNDER_MODELED_POLICY",
        "INSUFFICIENT_EVIDENCE",
        "REVIEW_REQUIRED",
    ]
    restriction = None
    lost_assurance = (
        before.status == "MITIGATED_UNDER_POLICY"
        and after.status == "INSUFFICIENT_EVIDENCE"
        and after.proof_ids
    )
    if after.status == POTENTIAL or lost_assurance:
        status = "BLOCK_UNDER_MODELED_POLICY"
        if before.status != POTENTIAL:
            why = (
                "The proposed change invalidates verified shared assurance for a grounded composition."
                if before.proof_ids
                else "The proposed change newly supports the scoped joint condition and the combined policy violation."
            )
            restriction = Guardrail(
                guardrail_id=guard_id(change, entry.combined_id),
                change_id=change,
                combined_id=entry.combined_id,
                asset_id=after.asset_id,
                status="ACTIVE",
                before=before,
                hypothetical=after,
                supporting_proof_ids=tuple(sorted(set(before.proof_ids + after.proof_ids))),
                reason=why,
            )
    elif _proved_clear(after):
        status = "PASS_UNDER_MODELED_POLICY"
    elif after.status == "CONFLICTING_EVIDENCE":
        status = "REVIEW_REQUIRED"
    else:
        status = "INSUFFICIENT_EVIDENCE"
    if session.store.export_log() != original:
        raise Incomplete("trusted ledger changed during the isolated evaluation")
    return GateResult(
        change_id=change,
        combined_id=entry.combined_id,
        status=status,
        before=before,
        hypothetical=after,
        guardrail=restriction,
    )


class Lifecycle:
    """A rebuildable view of derived restrictions, keyed by approved change and composition."""

    def __init__(self) -> None:
        self.latest: dict[str, Guardrail] = {}
        self.history: list[Guardrail] = []

    def observe(self, result: GateResult) -> Guardrail | None:
        key = guard_id(result.change_id, result.combined_id)
        previous = self.latest.get(key)
        rule = result.guardrail
        if rule is None and previous is not None:
            if result.status == "BLOCK_UNDER_MODELED_POLICY":
                state: Literal["ACTIVE", "RETIRED", "HELD_FOR_REVIEW"] = "ACTIVE"
                why = "The modeled policy violation remains supported."
            elif result.status == "PASS_UNDER_MODELED_POLICY" and _proved_clear(
                result.hypothetical
            ):
                state = "RETIRED"
                why = "The same proposal now satisfies the modeled policy with verified evidence."
            else:
                state = "HELD_FOR_REVIEW"
                why = "Current evidence is insufficient to retire the conditional restriction."
            rule = previous.model_copy(
                update={
                    "status": state,
                    "reason": why,
                    "before": result.before,
                    "hypothetical": result.hypothetical,
                    "supporting_proof_ids": tuple(
                        sorted(set(result.before.proof_ids + result.hypothetical.proof_ids))
                    )
                    or previous.supporting_proof_ids,
                }
            )
        if rule is not None:
            self.latest[key] = rule
            if previous != rule:
                self.history.append(rule)
        return rule


def optimize(
    session: NexusSession, scope: Scope, request: Options, fixture: Fixture
) -> Optimization:
    original = session.store.export_log()
    current = session.frame(scope)
    point = session.original(scope)
    combined_ids = set(point.visible("CombinedExposureAssessment"))
    individual_ids = set(current.identifiers("ExposureAssessment"))
    requested = set(request.required_assessment_ids)
    if not requested <= (combined_ids | individual_ids):
        raise KeyError("unknown portfolio target")
    actions = {item.option_id: item for item in request.actions}
    if not set(actions) <= fixture.options.keys():
        raise KeyError("option outside the approved catalog")
    allowed_pairs = {frozenset(pair) for pair in request.compatible_pairs}
    alternatives = []
    for count in range(len(actions) + 1):
        for selection in combinations(sorted(actions), count):
            cost = sum(actions[item].estimated_cost_units for item in selection)
            times = tuple(actions[item].estimated_downtime_minutes for item in selection)
            downtime = sum(times) if request.downtime_model == "serial" else max(times, default=0)
            violations = []
            if cost > request.max_cost_units:
                violations.append("exceeds the supplied cost limit")
            if downtime > request.max_downtime_minutes:
                violations.append("exceeds the supplied downtime limit")
            if any(frozenset(pair) not in allowed_pairs for pair in combinations(selection, 2)):
                violations.append("candidate pair has no declared compatibility")
            unresolved = set(requested)
            singles: tuple[Exposure, ...] = ()
            joint: tuple[CombinedAssessment, ...] = ()
            if not violations:
                model, at = hypothetical(
                    session, scope, original, tuple(fixture.options[k] for k in selection)
                )
                frame = model.frame(at)
                raw = model.original(at)
                singles = tuple(
                    for_assessment(frame, key) for key in sorted(requested & individual_ids)
                )
                joint = tuple(
                    combined(model, frame, key, raw) for key in sorted(requested & combined_ids)
                )
                unresolved -= {
                    item.assessment_id
                    for item in singles
                    if item.status == "MITIGATED_UNDER_POLICY"
                }
                unresolved -= {item.combined_id for item in joint if _proved_clear(item)}
                if unresolved:
                    violations.append("required defensive targets remain unresolved")
            alternatives.append(
                Alternative(
                    options=selection,
                    cost_units=cost,
                    downtime_minutes=downtime,
                    individual=singles,
                    combined=joint,
                    unresolved_targets=tuple(sorted(unresolved)),
                    violations=tuple(violations),
                )
            )
    alternatives.sort(
        key=lambda item: (
            bool(item.violations),
            item.cost_units,
            item.downtime_minutes,
            item.options,
        )
    )
    best = next((item for item in alternatives if not item.violations), None)
    if session.store.export_log() != original:
        raise Incomplete("trusted ledger changed during the isolated optimization")
    return Optimization(
        status="FEASIBLE" if best is not None else "NO_FEASIBLE_OPTION",
        recommended=best,
        alternatives=tuple(alternatives),
        trusted_log_sha256=sha256(original).hexdigest(),
    )

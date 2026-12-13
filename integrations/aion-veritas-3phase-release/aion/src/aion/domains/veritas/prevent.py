"""Derive conditional controls from scoped defensive simulations."""

from dataclasses import dataclass
from hashlib import sha256
from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from aion.contracts import canonical_json
from aion.contracts.base import SHA256, Model, RecordId, Text, Timestamp, WireModel

from .contracts import Context, Decision, EvidenceRef, Scope
from .counterfactual import simulate_controls
from .engine import Frame, Session, assess, references

GateState = Literal[
    "PASS_UNDER_MODELED_POLICY",
    "BLOCK_UNDER_MODELED_POLICY",
    "REVIEW_REQUIRED",
    "INSUFFICIENT_EVIDENCE",
]
LifecycleState = Literal["ACTIVE", "HELD_FOR_REVIEW", "RETIRED"]


class ProposedChange(Model):
    change_id: RecordId
    engineering_change: Text
    kind: Literal["omit_control", "unknown_configuration", "no_modeled_effect"]
    decision_ids: Annotated[tuple[RecordId, ...], Field(max_length=8)]
    control_id: RecordId | None = None

    @model_validator(mode="after")
    def scoped_control_delta(self) -> Self:
        if len(set(self.decision_ids)) != len(self.decision_ids):
            raise ValueError("decision scopes must be distinct")
        if self.kind == "omit_control":
            if not self.decision_ids or self.control_id is None:
                raise ValueError("a control change requires typed scope and an approved control")
        elif self.control_id is not None:
            raise ValueError("this change does not describe an omitted control")
        if self.kind == "unknown_configuration" and not self.decision_ids:
            raise ValueError("an unknown configuration still needs an assessment scope")
        return self


class Catalog(WireModel):
    schema_version: Literal["prevent.1"]
    catalog_id: RecordId
    changes: Annotated[tuple[ProposedChange, ...], Field(min_length=1, max_length=24)]

    @model_validator(mode="after")
    def unique_changes(self) -> Self:
        if len({row.change_id for row in self.changes}) != len(self.changes):
            raise ValueError("catalog change identifiers must be unique")
        return self


class GateRequest(WireModel):
    schema_version: Literal["prevent.1"]
    change_id: RecordId
    scope: Scope


class InvariantResult(Model):
    decision_id: RecordId
    assessment_id: RecordId
    asset_id: RecordId
    invariant_id: RecordId
    status: Literal["PRESERVED", "VIOLATED", "UNRESOLVED"]
    explanation: Text
    freshness_checked_at: Timestamp
    evidence_fresh_until: Timestamp | None
    supporting_controls: tuple[RecordId, ...]
    evidence: tuple[EvidenceRef, ...]


class GateResult(WireModel):
    schema_version: Literal["prevent.1"] = "prevent.1"
    change_id: RecordId
    status: GateState
    context: Context | None
    catalog_fingerprint: SHA256
    affected_decisions: tuple[RecordId, ...] = ()
    invariants: tuple[InvariantResult, ...] = ()
    limitations: tuple[Text, ...]


class Guardrail(WireModel):
    schema_version: Literal["prevent.1"] = "prevent.1"
    guardrail_id: RecordId
    revision_fingerprint: SHA256
    status: LifecycleState
    change_id: RecordId
    engineering_change_requiring_review: Text
    asset_id: RecordId
    invariant_id: RecordId
    decision_id: RecordId
    explanation: Text
    retirement_conditions: tuple[Text, ...]
    freshness_checked_at: Timestamp
    evidence_fresh_until: Timestamp | None
    evidence: tuple[EvidenceRef, ...]
    simulated_supporting_controls: tuple[RecordId, ...]
    context: Context
    catalog_fingerprint: SHA256


def _empty(change_id: str, catalog: Catalog, details: str) -> GateResult:
    return GateResult(
        change_id=change_id,
        status="INSUFFICIENT_EVIDENCE",
        context=None,
        catalog_fingerprint=sha256(canonical_json(catalog)).hexdigest(),
        limitations=(details,),
    )


def evaluate(
    frame: Frame,
    catalog: Catalog,
    proposal: ProposedChange,
    decisions: dict[str, Decision],
) -> GateResult:
    if proposal not in catalog.changes:
        return _empty(proposal.change_id, catalog, "unsupported change outside approved catalog")
    status: GateState = "PASS_UNDER_MODELED_POLICY"
    invariants = []
    limits = ["The result applies to the listed synthetic decision and asset scopes."]
    if proposal.kind == "unknown_configuration":
        status = "INSUFFICIENT_EVIDENCE"
        limits.append("A new configuration has no verified policy mapping.")
    elif proposal.kind == "omit_control":
        if proposal.control_id is None:
            raise ValueError("modeled removal requires a control")
        for identifier in proposal.decision_ids:
            base = decisions.get(identifier)
            if base is None or base.status == "INSUFFICIENT_EVIDENCE":
                if status != "BLOCK_UNDER_MODELED_POLICY":
                    status = "INSUFFICIENT_EVIDENCE"
                limits.append(f"Current evidence is incomplete for {identifier}.")
                continue
            if base.status != "SUPPORTED_UNDER_POLICY":
                if status == "PASS_UNDER_MODELED_POLICY":
                    status = "REVIEW_REQUIRED"
                limits.append(f"Decision {identifier} is {base.status}; owner review is required.")
                continue
            targets = {
                a.assumption_id
                for a in base.assumptions
                if proposal.control_id
                in {
                    a.control_id,
                    *frame.facts.links(a.assumption_id, "assumptionAlternativeControl"),
                }
            }
            if not targets:
                if status == "PASS_UNDER_MODELED_POLICY":
                    status = "INSUFFICIENT_EVIDENCE"
                limits.append(
                    f"The approved control is not a modeled prerequisite for {identifier}."
                )
                continue
            result, simulated = simulate_controls(
                frame,
                base.exposure.assessment_id,
                tuple(row.assumption_id for row in base.assumptions),
                omitted=frozenset({proposal.control_id}),
            )
            old = {a.assumption_id: a for a in base.assumptions}
            for row in simulated:
                if row.assumption_id not in targets:
                    continue
                original = old[row.assumption_id]
                local: Literal["PRESERVED", "VIOLATED", "UNRESOLVED"]
                if row.state == "SUPPORTED" and result.status == "MITIGATED_UNDER_POLICY":
                    local = "PRESERVED"
                    reason = (
                        f"Invariant {row.assumption_id} remains supported by "
                        f"{', '.join(row.supporting_controls)} in the modeled change."
                    )
                elif (
                    row.state in {"CONFLICTING", "STALE"} or result.status == "CONFLICTING_EVIDENCE"
                ):
                    local = "UNRESOLVED"
                    reason = f"Alternative evidence for {row.assumption_id} is {row.state.lower()}."
                    if status == "PASS_UNDER_MODELED_POLICY":
                        status = "INSUFFICIENT_EVIDENCE"
                elif row.state != "SUPPORTED":
                    local = "VIOLATED"
                    reason = (
                        f"The modeled change removes sufficient control support for mandatory invariant "
                        f"{row.assumption_id} on {base.exposure.business_asset_id}."
                    )
                    status = "BLOCK_UNDER_MODELED_POLICY"
                else:
                    local = "UNRESOLVED"
                    reason = f"Policy for {row.assumption_id} remains unresolved after simulation."
                    if status == "PASS_UNDER_MODELED_POLICY":
                        status = "INSUFFICIENT_EVIDENCE"
                expiry = (
                    row.support_expires_at if local == "PRESERVED" else original.support_expires_at
                )
                invariants.append(
                    InvariantResult(
                        decision_id=identifier,
                        assessment_id=base.exposure.assessment_id,
                        asset_id=base.exposure.business_asset_id,
                        invariant_id=row.assumption_id,
                        status=local,
                        explanation=reason,
                        freshness_checked_at=frame.context.scope.valid_at,
                        evidence_fresh_until=min(expiry, base.review_by) if expiry else None,
                        supporting_controls=row.supporting_controls,
                        evidence=references([*base.citations, *row.citations]),
                    )
                )
    else:
        limits.append(
            "The allowlisted metadata change declares no effect within the evaluated policy scope."
        )
    return GateResult(
        change_id=proposal.change_id,
        status=status,
        context=frame.context,
        catalog_fingerprint=sha256(canonical_json(catalog)).hexdigest(),
        affected_decisions=proposal.decision_ids,
        invariants=tuple(invariants),
        limitations=tuple(limits),
    )


def gate(session: Session, catalog: Catalog, request: GateRequest) -> GateResult:
    proposal = next((item for item in catalog.changes if item.change_id == request.change_id), None)
    try:
        frame = session.frame(request.scope)
        if proposal is None:
            return _empty(
                request.change_id, catalog, "change ID is outside the approved catalog"
            ).model_copy(
                update={"context": frame.context},
            )
        decisions = {
            key: assess(frame, key)
            for key in proposal.decision_ids
            if key in frame.identifiers("RiskAcceptanceDecision")
        }
        return evaluate(frame, catalog, proposal, decisions)
    except (ValueError, KeyError, RecursionError):
        return _empty(
            request.change_id, catalog, "selected snapshot could not validate the proposed scope"
        )


def _stable_id(change: str, result: InvariantResult) -> str:
    digest = sha256(
        "\n".join((change, result.decision_id, result.asset_id, result.invariant_id)).encode()
    ).hexdigest()
    return "guardrail:" + digest


@dataclass
class Lifecycle:
    """Publish only changed versions; authoritative evidence stays in MNEMOSYNE."""

    latest: dict[str, Guardrail]
    history: list[Guardrail]

    @classmethod
    def empty(cls) -> Self:
        return cls({}, [])

    def update(self, proposal: ProposedChange, result: GateResult) -> None:
        context = result.context
        if context is None:
            return
        prior = {
            key: value
            for key, value in self.latest.items()
            if value.change_id == proposal.change_id
        }
        current = {_stable_id(proposal.change_id, clause): clause for clause in result.invariants}
        for key in sorted(prior.keys() | current.keys()):
            old = prior.get(key)
            evaluation = current.get(key)
            if old is None and (evaluation is None or evaluation.status != "VIOLATED"):
                continue
            state: LifecycleState
            if evaluation is not None and evaluation.status == "VIOLATED":
                state = "ACTIVE"
            elif (
                evaluation is not None
                and evaluation.status == "PRESERVED"
                and evaluation.supporting_controls
                and evaluation.evidence_fresh_until is not None
                and result.status == "PASS_UNDER_MODELED_POLICY"
            ):
                state = "RETIRED"
            else:
                state = "HELD_FOR_REVIEW"

            if evaluation is None:
                if old is None:
                    continue
                version = old.model_copy(
                    update={
                        "status": state,
                        "explanation": "Current evidence cannot verify the retirement condition.",
                        "freshness_checked_at": context.scope.valid_at,
                        "context": context,
                    }
                )
            else:
                version = Guardrail(
                    guardrail_id=key,
                    revision_fingerprint="0" * 64,
                    status=state,
                    change_id=proposal.change_id,
                    engineering_change_requiring_review=proposal.engineering_change,
                    asset_id=evaluation.asset_id,
                    invariant_id=evaluation.invariant_id,
                    decision_id=evaluation.decision_id,
                    explanation=evaluation.explanation,
                    retirement_conditions=(
                        "The same allowlisted simulation must preserve the invariant using a verified scoped alternative.",
                        "The alternative must meet evidence freshness, independent support and decision review requirements.",
                    ),
                    freshness_checked_at=evaluation.freshness_checked_at,
                    evidence_fresh_until=evaluation.evidence_fresh_until,
                    evidence=evaluation.evidence,
                    simulated_supporting_controls=evaluation.supporting_controls,
                    context=context,
                    catalog_fingerprint=result.catalog_fingerprint,
                )
            if old is not None and version.model_dump(
                exclude={"context", "revision_fingerprint"}
            ) == old.model_dump(exclude={"context", "revision_fingerprint"}):
                continue
            digest = sha256(
                canonical_json(
                    version.model_copy(
                        update={"revision_fingerprint": "0" * 64},
                    )
                )
            ).hexdigest()
            published = version.model_copy(update={"revision_fingerprint": digest})
            self.latest[key] = published
            self.history.append(published)


class GuardrailTracker:
    """Update only catalog changes whose decision dependencies were reassessed."""

    def __init__(self, catalog: Catalog) -> None:
        self.catalog = catalog
        self.lifecycle = Lifecycle.empty()
        self.prior: dict[str, GateResult] = {}
        self.recomputed: tuple[str, ...] = ()

    def refresh(
        self,
        frame: Frame,
        decisions: dict[str, Decision],
        reassessed: tuple[str, ...] | None = None,
    ) -> dict[str, GateResult]:
        previous = next(iter(self.prior.values()), None)
        if previous is not None and previous.context is not None:
            old, now = previous.context, frame.context
            if now.scope.through_sequence < old.scope.through_sequence:
                raise ValueError("incremental updates require a nondecreasing knowledge cutoff")
            if (old.policy, old.rule_pin, old.ontology_fingerprint, old.scope.valid_at) != (
                now.policy,
                now.rule_pin,
                now.ontology_fingerprint,
                now.scope.valid_at,
            ):
                reassessed = None
        updated = {}
        work = []
        for row in self.catalog.changes:
            cached = self.prior.get(row.change_id)
            if (
                cached is None
                or reassessed is None
                or set(row.decision_ids).intersection(reassessed)
            ):
                result = evaluate(frame, self.catalog, row, decisions)
                self.lifecycle.update(row, result)
                work.append(row.change_id)
            else:
                result = cached.model_copy(update={"context": frame.context})
            updated[row.change_id] = result
        self.prior = updated
        self.recomputed = tuple(work)
        return updated

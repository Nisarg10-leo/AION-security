"""Read-only Command Center using the existing NEXUS and VERITAS wire results."""

from typing import Annotated, Literal

from pydantic import Field

from aion.contracts.base import SHA256, Model, RecordId, Text, Timestamp, WireModel
from aion.domains.cybersecurity.domain import term
from aion.domains.nexus.contracts import CombinedAssessment, GateResult, Guardrail, Optimization
from aion.domains.nexus.engine import CompositionError, combined
from aion.domains.nexus.simulation import Lifecycle, gate, optimize
from aion.domains.veritas.contracts import Context, Decision, Exposure, Options, Scope
from aion.domains.veritas.engine import Incomplete, Unavailable, assess, for_assessment
from aion.mnemosyne.contracts import Commit, EventLog
from aion.mnemosyne.projection import TemporalError
from aion.synapse.contracts import Explanation
from aion.synapse.proof import explain

from .contracts import Admission
from .workflow import Runtime


class ListQuery(Model):
    op: Literal[
        "list_vulnerability_findings",
        "list_combined_assessments",
        "list_preventive_guardrails",
        "inspect_quarantine",
    ]
    scope: Scope


class ProofQuery(Model):
    op: Literal["inspect_supporting_proofs"]
    scope: Scope
    combined_id: RecordId


class ChangeQuery(Model):
    op: Literal["evaluate_proposed_change"]
    scope: Scope
    change_id: RecordId


class ReplayQuery(Model):
    op: Literal["replay_evidence_event"]
    scope: Scope
    commit_id: RecordId


class HistoryQuery(Model):
    op: Literal["reconstruct_historical_decision"]
    scope: Scope
    decision_id: RecordId


class OptionsQuery(Model):
    op: Literal["compare_defensive_options"]
    scope: Scope
    options: Options


class Request(WireModel):
    schema_version: Literal["sentinel.1"]
    query: Annotated[
        ListQuery | ProofQuery | ChangeQuery | ReplayQuery | HistoryQuery | OptionsQuery,
        Field(discriminator="op"),
    ]


class GuardrailRecord(Model):
    guardrail: Guardrail
    category: Literal["change_in_shared_protection", "change_in_required_assurance"]
    invariant: Text
    retirement_condition: Text
    verified_protection_expires_at: Timestamp | None


class ReplayResult(Model):
    from_scope: Scope
    to_scope: Scope
    accepted_commit: Commit


class Response(WireModel):
    schema_version: Literal["sentinel.1"] = "sentinel.1"
    context: Context | None = None
    ledger_snapshot_fingerprint: SHA256 | None = None
    findings: tuple[Exposure, ...] | None = None
    combined_assessments: tuple[CombinedAssessment, ...] | None = None
    proofs: tuple[Explanation, ...] | None = None
    guardrails: tuple[GuardrailRecord, ...] | None = None
    gate: GateResult | None = None
    replay: ReplayResult | None = None
    decision: Decision | None = None
    optimization: Optimization | None = None
    quarantine: tuple[Admission, ...] | None = None
    error: Literal["INVALID_REQUEST", "UNAVAILABLE_SCOPE", "UNKNOWN_ID", "INCOMPLETE"] | None = None
    message: Text | None = None


def guardrail_record(runtime: Runtime, guardrail: Guardrail) -> GuardrailRecord:
    frame = runtime.session.frame(guardrail.before.context.scope)
    expiry = [
        row.support_expires_at
        for impact in guardrail.before.dependent_decisions
        for row in assess(frame, impact.decision_id).assumptions
        if row.support_expires_at is not None
    ]
    return GuardrailRecord(
        guardrail=guardrail,
        category=(
            "change_in_shared_protection"
            if guardrail.before.dependent_decisions
            else "change_in_required_assurance"
        ),
        invariant="A grounded composition requires eligible, verified protection in both member scopes.",
        retirement_condition="Retire only when the same allowed change retains verified protection for both scopes or eligible evidence explicitly refutes all declared joint conditions with both findings independently grounded.",
        verified_protection_expires_at=min(expiry, default=None),
    )


def guardrail_history(runtime: Runtime, scope: Scope) -> tuple[GuardrailRecord, ...]:
    lifecycle = Lifecycle()
    for seq in range(runtime.cutoffs["supported-condition"], scope.through_sequence + 1):
        cursor = scope.model_copy(update={"through_sequence": seq})
        for change, entry in runtime.fixture.changes.items():
            lifecycle.observe(gate(runtime.session, cursor, change, entry))
    return tuple(guardrail_record(runtime, row) for row in lifecycle.history)


def run_request(runtime: Runtime, wire: bytes) -> Response:
    try:
        if len(wire) > 64 * 1024:
            raise ValueError("request exceeds the wire limit")
        operation = Request.from_json(wire).query
    except (ValueError, RecursionError):
        return Response(error="INVALID_REQUEST", message="Invalid SENTINEL request envelope.")
    scope = operation.scope
    if scope.through_sequence not in runtime.event_ids:
        return Response(error="UNAVAILABLE_SCOPE", message="Exact accepted cutoff is unavailable.")
    try:
        session = runtime.session
        frame = session.frame(scope)
        raw = session.original(scope)
        context = Response(
            context=frame.context, ledger_snapshot_fingerprint=raw.knowledge.fingerprint
        )
        if isinstance(operation, ChangeQuery):
            evaluated = gate(
                session, scope, operation.change_id, runtime.fixture.changes[operation.change_id]
            )
            return context.model_copy(update={"gate": evaluated})
        if isinstance(operation, OptionsQuery):
            return context.model_copy(
                update={
                    "optimization": optimize(session, scope, operation.options, runtime.fixture)
                }
            )
        if isinstance(operation, HistoryQuery):
            if operation.decision_id not in frame.identifiers("RiskAcceptanceDecision"):
                raise KeyError(operation.decision_id)
            return context.model_copy(update={"decision": assess(frame, operation.decision_id)})
        if isinstance(operation, ReplayQuery):
            sequence = scope.through_sequence + 1
            if runtime.event_ids.get(sequence) != operation.commit_id:
                raise KeyError(operation.commit_id)
            log = EventLog.from_json(session.store.export_log())
            replay = ReplayResult(
                from_scope=scope,
                to_scope=scope.model_copy(update={"through_sequence": sequence}),
                accepted_commit=log.commits[sequence - 1],
            )
            target = session.frame(replay.to_scope)
            return Response(
                context=target.context,
                ledger_snapshot_fingerprint=session.original(replay.to_scope).knowledge.fingerprint,
                replay=replay,
            )
        if isinstance(operation, ProofQuery):
            if operation.combined_id not in raw.visible("CombinedExposureAssessment"):
                raise KeyError(operation.combined_id)
            proofs = tuple(
                explain(frame.view, row.conclusion_id, max_nodes=384)
                for row in frame.view.conclusions
                if row.status == "SUPPORTED"
                and row.fact.subject_id == operation.combined_id
                and row.fact.predicate_id == term("combinedSupportedBy")
            )
            if any(row.truncated for row in proofs):
                raise Incomplete("the proof exceeds the display budget")
            return context.model_copy(update={"proofs": proofs})
        if operation.op == "list_vulnerability_findings":
            findings = tuple(
                for_assessment(frame, item) for item in frame.identifiers("ExposureAssessment")
            )
            return context.model_copy(update={"findings": findings})
        if operation.op == "list_combined_assessments":
            return context.model_copy(
                update={
                    "combined_assessments": tuple(
                        combined(session, frame, item, raw)
                        for item in raw.visible("CombinedExposureAssessment")
                    )
                }
            )
        if operation.op == "list_preventive_guardrails":
            return context.model_copy(update={"guardrails": guardrail_history(runtime, scope)})
        quarantine = tuple(
            row
            for row in runtime.queue
            if row.input_sequence <= scope.through_sequence
            and row.input_valid_at == scope.valid_at
            and row.receipt is None
        )
        return context.model_copy(update={"quarantine": quarantine})
    except KeyError:
        return Response(
            error="UNKNOWN_ID", message="The identifier is outside the selected scope or catalog."
        )
    except Unavailable:
        return Response(error="UNAVAILABLE_SCOPE", message="Exact accepted cutoff is unavailable.")
    except (Incomplete, CompositionError, TemporalError, ValueError, OverflowError, RecursionError):
        return Response(
            error="INCOMPLETE", message="A complete bounded result could not be established."
        )

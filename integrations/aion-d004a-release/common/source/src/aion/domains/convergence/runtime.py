"""A local dashboard cursor over authorized, immutable fixture histories."""

from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from aion.contracts import canonical_json
from aion.contracts.base import Model, RecordId, Text, WireModel
from aion.cortex.limits import read_bounded
from aion.domains.veritas import fixture
from aion.domains.veritas.api import handle as handle_veritas
from aion.domains.veritas.contracts import (
    Context,
    Decision,
    DecisionChange,
    Request,
    Response,
    Scope,
)
from aion.domains.veritas.engine import Frame, Session, assess, change_report, query
from aion.domains.veritas.evaluation import full
from aion.domains.veritas.prevent import GateRequest, GateResult, Guardrail, GuardrailTracker, gate
from aion.domains.veritas.prevent_demo import load_catalog
from aion.domains.veritas.vocabulary import checked_index
from aion.mnemosyne.contracts import Commit, EventLog, KnowledgeSnapshot
from aion.synapse.contracts import ReasoningView

BASELINE = "7770016508d4de483c6ea40b2d86f8d4d9bd1c46"
Scenario = Literal["veritas", "prevent"]


class State(Model):
    scenario: Scenario = "prevent"
    sequence: Annotated[int, Field(ge=2, le=4096)] = 2


class DashboardRequest(WireModel):
    schema_version: Literal["dashboard.1"]
    op: Literal[
        "load",
        "reset",
        "graph",
        "decisions",
        "guardrails",
        "evaluate_change",
        "replay_event",
        "historical_decision",
        "mitigation",
        "analytical",
    ]
    state: State = Field(default_factory=State)
    accepted_request_id: RecordId | None = None
    change_id: RecordId | None = None
    analytical: Request | None = None

    @model_validator(mode="after")
    def arguments(self) -> Self:
        if (self.op == "replay_event") != (self.accepted_request_id is not None):
            raise ValueError("a replay requires exactly one accepted_request_id")
        if (self.op == "evaluate_change") != (self.change_id is not None):
            raise ValueError("change evaluation requires exactly one change_id")
        typed_ops = {"historical_decision", "mitigation", "analytical"}
        if (self.op in typed_ops) != (self.analytical is not None):
            raise ValueError("the analytical payload is required for a typed analytic operation")
        if self.analytical is not None:
            action = self.analytical.query.op
            if self.op == "historical_decision" and action != "reconstruct_historical_assessment":
                raise ValueError("historical_decision requires the historical VERITAS operation")
            if self.op == "mitigation" and action != "evaluate_defensive_options":
                raise ValueError("mitigation requires the defensive options operation")
        return self


class Graph(Model):
    knowledge: KnowledgeSnapshot
    reasoning: ReasoningView


class DashboardResponse(WireModel):
    schema_version: Literal["dashboard.1"] = "dashboard.1"
    source_commit: Literal["7770016508d4de483c6ea40b2d86f8d4d9bd1c46"] = (
        "7770016508d4de483c6ea40b2d86f8d4d9bd1c46"
    )
    state: State | None = None
    context: Context | None = None
    next_accepted_request_id: RecordId | None = None
    accepted_commit: Commit | None = None
    decision_changes: tuple[DecisionChange, ...] = ()
    graph: Graph | None = None
    decisions: tuple[Decision, ...] = ()
    guards: tuple[Guardrail, ...] = ()
    guardrail_history: tuple[Guardrail, ...] = ()
    gates: tuple[GateResult, ...] = ()
    gate: GateResult | None = None
    analytical: Response | None = None
    error: (
        Literal["INVALID_REQUEST", "UNAVAILABLE_SCOPE", "EVENT_MISMATCH", "INCOMPLETE"] | None
    ) = None
    message: Text | None = None


class Runtime:
    def __init__(self, adapter: Path, scenario: Scenario) -> None:
        index = checked_index(adapter)
        path = adapter / ("prevent" if scenario == "prevent" else "integration") / "EventLog.json"
        wire = read_bounded(path, EventLog.max_wire_bytes)
        self.log = EventLog.from_json(wire)
        self.store, authority = fixture.store()
        self.store.replay(wire, write_token=authority)
        self.session = Session(self.store, index)
        self.catalog = load_catalog(adapter)
        self.scenario = scenario
        self._frames: dict[int, Frame] = {}

    def frame(self, sequence: int) -> Frame:
        if sequence not in self._frames:
            self._frames[sequence] = self.session.frame(
                Scope(valid_at=fixture.AT, through_sequence=sequence),
            )
        return self._frames[sequence]

    def operate(self, request: DashboardRequest) -> DashboardResponse:
        state = request.state
        if state.scenario != self.scenario:
            return DashboardResponse(
                error="INVALID_REQUEST", message="scenario differs from the loaded log"
            )
        if request.op in {"load", "reset"}:
            state = State(scenario=self.scenario)
        if state.sequence > len(self.log.commits):
            return DashboardResponse(
                error="UNAVAILABLE_SCOPE", message="fixture cutoff is unavailable"
            )
        previous = state.sequence
        accepted = None
        decision_changes: tuple[DecisionChange, ...] = ()
        next_id = self.next_id(state.sequence)
        if request.op == "replay_event":
            if request.accepted_request_id != next_id or next_id is None:
                return DashboardResponse(
                    state=state,
                    next_accepted_request_id=next_id,
                    error="EVENT_MISMATCH",
                    message="the request must name the next accepted fixture transaction",
                )
            accepted = self.log.commits[state.sequence]
            state = State(scenario=state.scenario, sequence=accepted.sequence)
            early_frame, late_frame = self.frame(previous), self.frame(state.sequence)
            decision_changes = change_report(
                self.session,
                early_frame.context.scope,
                late_frame.context.scope,
                full(early_frame),
                full(late_frame),
            )
        frame = self.frame(state.sequence)
        next_id = self.next_id(state.sequence)
        if request.op == "graph":
            scope = frame.context.scope
            snapshot = self.store.query(query(scope.valid_at, scope.through_sequence))
            return DashboardResponse(
                state=state,
                context=frame.context,
                next_accepted_request_id=next_id,
                graph=Graph(knowledge=snapshot, reasoning=frame.view),
            )
        if request.op == "guardrails":
            tracker = GuardrailTracker(self.catalog)
            outcomes: dict[str, GateResult] = {}
            for sequence in range(2, state.sequence + 1):
                earlier = self.frame(sequence)
                outcomes = tracker.refresh(earlier, full(earlier))
            return DashboardResponse(
                state=state,
                context=frame.context,
                next_accepted_request_id=next_id,
                guards=tuple(tracker.lifecycle.latest.values()),
                guardrail_history=tuple(tracker.lifecycle.history),
                gates=tuple(outcomes.values()),
            )
        if request.change_id is not None:
            return DashboardResponse(
                state=state,
                context=frame.context,
                next_accepted_request_id=next_id,
                gate=gate(
                    self.session,
                    self.catalog,
                    GateRequest(
                        schema_version="prevent.1",
                        change_id=request.change_id,
                        scope=frame.context.scope,
                    ),
                ),
            )
        if request.analytical is not None:
            if request.analytical.query.scope.through_sequence > state.sequence:
                return DashboardResponse(
                    state=state,
                    error="UNAVAILABLE_SCOPE",
                    message="advance the cursor before requesting a later cutoff",
                )
            result = Response.from_json(
                handle_veritas(self.session, canonical_json(request.analytical))
            )
            return DashboardResponse(
                state=state,
                context=frame.context,
                analytical=result,
                next_accepted_request_id=next_id,
            )
        return DashboardResponse(
            state=state,
            context=frame.context,
            next_accepted_request_id=next_id,
            accepted_commit=accepted,
            decision_changes=decision_changes,
            decisions=tuple(
                assess(frame, item) for item in frame.identifiers("RiskAcceptanceDecision")
            ),
        )

    def next_id(self, sequence: int) -> str | None:
        return self.log.commits[sequence].request_id if sequence < len(self.log.commits) else None


def handle(adapter: Path, wire: bytes) -> bytes:
    try:
        if len(wire) > 64 * 1024:
            raise ValueError("request cap")
        request = DashboardRequest.from_json(wire)
    except (ValueError, RecursionError):
        return canonical_json(
            DashboardResponse(error="INVALID_REQUEST", message="invalid request envelope")
        )
    try:
        result = Runtime(adapter, request.state.scenario).operate(request)
    except (OSError, ValueError, KeyError, RecursionError):
        result = DashboardResponse(
            error="INCOMPLETE", message="fixture or scoped evaluation unavailable"
        )
    return canonical_json(result)

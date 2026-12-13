"""Deterministic P5 controller over the pinned D004-A local runtime."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Generic, Literal, TypeVar

from .ports import DashboardRuntime

ResponseT = TypeVar("ResponseT")
Scenario = Literal["veritas", "prevent"]
StepAction = Literal["replayed_next", "complete", "halted_on_error", "missing_state"]


@dataclass(frozen=True)
class ControllerStep(Generic[ResponseT]):
    """A bounded controller step and the exact runtime response it observed."""

    action: StepAction
    response: ResponseT
    accepted_request_id: str | None = None


@dataclass(frozen=True)
class EventReview:
    """Runtime outputs from replaying and inspecting one accepted event."""

    replay: ControllerStep[Any]
    decisions: Any | None
    explanations: tuple[Any, ...]


class Person5Controller:
    """Dispatch approved dashboard operations and replay only the next fixture event.

    The cursor is always taken from a Runtime response; P5 keeps no independent
    source of truth. This controller does not infer risk, create transactions,
    retry calls, write to a graph, or apply mitigations. The separate planner selects operations; this controller does not call the model.
    """

    def __init__(self, runtime: DashboardRuntime[Any, Any]) -> None:
        self._runtime = runtime

    @classmethod
    def open(cls, adapter: Path, scenario: Scenario) -> "Person5Controller":
        """Create a controller from the pinned AION release's Runtime."""
        from aion.domains.convergence.runtime import Runtime

        return cls(Runtime(adapter, scenario))

    def load(self, scenario: Scenario) -> Any:
        """Load one of the release's frozen VERITAS or PREVENT histories."""
        from aion.domains.convergence.runtime import DashboardRequest, State

        request = DashboardRequest(
            schema_version="dashboard.1",
            op="load",
            state=State(scenario=scenario),
        )
        return self._runtime.operate(request)

    def dispatch(self, request: Any) -> Any:
        """Forward a validated dashboard.1 request without changing its meaning."""
        return self._runtime.operate(request)

    def replay_next(self, previous: ResponseT, /) -> ControllerStep[ResponseT]:
        """Replay only the exact next accepted request ID supplied by the runtime."""
        if getattr(previous, "error", None) is not None:
            return ControllerStep(action="halted_on_error", response=previous)

        state = getattr(previous, "state", None)
        if state is None:
            return ControllerStep(action="missing_state", response=previous)

        accepted_request_id = getattr(previous, "next_accepted_request_id", None)
        if accepted_request_id is None:
            return ControllerStep(action="complete", response=previous)

        from aion.domains.convergence.runtime import DashboardRequest

        request = DashboardRequest(
            schema_version="dashboard.1",
            op="replay_event",
            state=state,
            accepted_request_id=accepted_request_id,
        )
        response = self._runtime.operate(request)
        action: StepAction = (
            "replayed_next" if getattr(response, "error", None) is None else "halted_on_error"
        )
        return ControllerStep(
            action=action,
            response=response,
            accepted_request_id=accepted_request_id,
        )

    def review_next_event(self, previous: Any, /) -> EventReview:
        """Replay one accepted event, refresh decisions, and request Core explanations.

        The follow-up operations are selected from the replay response: P5 reads
        decisions and asks Core to explain each reported decision change. P5 adds
        no status rule or evidence of its own.
        """
        before_state = getattr(previous, "state", None)
        replay = self.replay_next(previous)
        if replay.action != "replayed_next":
            return EventReview(replay=replay, decisions=None, explanations=())

        response = replay.response
        if (
            getattr(response, "error", None) is not None
            or before_state is None
            or getattr(response, "state", None) is None
            or getattr(response, "context", None) is None
        ):
            return EventReview(replay=replay, decisions=None, explanations=())

        from aion.domains.convergence.runtime import DashboardRequest
        from aion.domains.veritas.contracts import ChangesRequest, Request

        decisions = self._runtime.operate(
            DashboardRequest(
                schema_version="dashboard.1",
                op="decisions",
                state=response.state,
            )
        )
        if getattr(decisions, "error", None) is not None:
            return EventReview(replay=replay, decisions=decisions, explanations=())

        explanations = []
        for change in response.decision_changes:
            analytic = Request(
                schema_version="veritas.1",
                query=ChangesRequest(
                    op="explain_decision_change",
                    scope=response.context.scope,
                    before_sequence=before_state.sequence,
                    decision_id=change.decision_id,
                ),
            )
            explanation = self._runtime.operate(
                DashboardRequest(
                    schema_version="dashboard.1",
                    op="analytical",
                    state=response.state,
                    analytical=analytic,
                )
            )
            explanations.append(explanation)
            if (
                getattr(explanation, "error", None) is not None
                or getattr(getattr(explanation, "analytical", None), "error", None) is not None
            ):
                break

        return EventReview(
            replay=replay,
            decisions=decisions,
            explanations=tuple(explanations),
        )

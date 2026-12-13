"""One-step LLM planning with deterministic validation and Core execution."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from .controller import EventReview, Person5Controller
from .planner import ActionPlanner, ActionProposal

RunStatus = Literal["dispatched", "abstained", "blocked", "confirmation_required"]


@dataclass(frozen=True)
class AgentRun:
    """The proposal and result of one bounded controller step."""

    status: RunStatus
    proposal: ActionProposal | None
    result: Any | None
    message: str | None = None


class Person5Agent:
    """Use an LLM only to select among fixed dashboard operations.

    The model never supplies Core arguments or evidence, and never executes a
    tool. The deterministic controller constructs every Core request. Fixture
    advancement is gated by an explicit caller flag.
    """

    def __init__(self, controller: Person5Controller, planner: ActionPlanner) -> None:
        self._controller = controller
        self._planner = planner

    def run(
        self,
        task: str,
        current_response: Any,
        *,
        allow_fixture_advance: bool = False,
    ) -> AgentRun:
        """Plan once and dispatch only a supported, policy-checked operation."""
        if getattr(current_response, "error", None) is not None:
            return AgentRun(
                status="blocked",
                proposal=None,
                result=current_response,
                message="current Core response contains an error",
            )
        state = getattr(current_response, "state", None)
        if state is None:
            return AgentRun(
                status="blocked",
                proposal=None,
                result=current_response,
                message="a successfully loaded Core state is required",
            )
        scenario = getattr(state, "scenario", None)
        if scenario not in {"veritas", "prevent"}:
            return AgentRun(
                status="blocked",
                proposal=None,
                result=current_response,
                message="current Core state has an unsupported scenario",
            )

        proposal = self._planner.propose(task, scenario)
        operation = proposal.operation
        if operation == "abstain":
            return AgentRun(
                status="abstained",
                proposal=proposal,
                result=None,
                message="the task did not map to a supported operation",
            )
        if operation == "inspect_guardrails" and scenario != "prevent":
            return AgentRun(
                status="blocked",
                proposal=proposal,
                result=None,
                message="PREVENT guardrails require a prevent scenario",
            )
        if operation == "review_next_event":
            if scenario != "veritas":
                return AgentRun(
                    status="blocked",
                    proposal=proposal,
                    result=None,
                    message="event review is only enabled for the VERITAS fixture",
                )
            if not allow_fixture_advance:
                return AgentRun(
                    status="confirmation_required",
                    proposal=proposal,
                    result=None,
                    message="event review advances the fixture; explicit approval is required",
                )
            return AgentRun(
                status="dispatched",
                proposal=proposal,
                result=self._controller.review_next_event(current_response),
            )

        from aion.domains.convergence.runtime import DashboardRequest

        dashboard_op = {
            "inspect_decisions": "decisions",
            "inspect_graph": "graph",
            "inspect_guardrails": "guardrails",
        }[operation]
        request = DashboardRequest(
            schema_version="dashboard.1",
            op=dashboard_op,
            state=state,
        )
        result = self._controller.dispatch(request)
        return AgentRun(status="dispatched", proposal=proposal, result=result)


def summarize_run(run: AgentRun) -> dict[str, Any]:
    """Return a compact action trace without converting Core data into prose."""
    output: dict[str, Any] = {
        "status": run.status,
        "operation": run.proposal.operation if run.proposal else None,
        "message": run.message,
    }
    if isinstance(run.result, EventReview):
        output["controller_action"] = run.result.replay.action
        output["replayed_request_id"] = run.result.replay.accepted_request_id
        output["decision_count"] = (
            len(run.result.decisions.decisions) if run.result.decisions is not None else 0
        )
        output["explanation_count"] = len(run.result.explanations)
        response = run.result.replay.response
    else:
        response = run.result
    if response is not None:
        output["core_error"] = getattr(response, "error", None)
        decisions = getattr(response, "decisions", None)
        graph = getattr(response, "graph", None)
        guards = getattr(response, "guards", None)
        if decisions is not None:
            output["decision_count"] = len(decisions)
        if graph is not None:
            output["claim_count"] = len(graph.knowledge.claims)
            output["evidence_count"] = len(graph.knowledge.evidence)
        if guards is not None:
            output["guardrail_count"] = len(guards)
    return output

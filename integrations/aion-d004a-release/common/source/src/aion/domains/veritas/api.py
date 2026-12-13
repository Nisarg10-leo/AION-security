"""Bounded JSON facade for the six read-only integration operations."""

from aion.contracts import canonical_json

from .contracts import (
    AssessmentRequest,
    DecisionRequest,
    OptionsRequest,
    Request,
    Response,
    Scope,
)
from .counterfactual import DuplicateScope, optimize
from .engine import Incomplete, Session, Unavailable, assess, change_report, for_assessment


def handle(session: Session, wire: str | bytes) -> bytes:
    try:
        if len(wire.encode() if isinstance(wire, str) else wire) > 64 * 1024:
            raise ValueError("the maximum request is 64 KiB")
        request = Request.from_json(wire).query
    except (TypeError, ValueError, OverflowError, RecursionError):
        return canonical_json(Response(error="INVALID_REQUEST", message="invalid request envelope"))
    try:
        frame = session.frame(request.scope)
        if isinstance(request, OptionsRequest):
            ledger_before = session.store.export_log()
            try:
                alternative = optimize(frame, request.request)
            except DuplicateScope:
                return canonical_json(
                    Response(
                        error="INVALID_REQUEST",
                        message="invalid options or incompatible modeled scopes",
                    )
                )
            if session.store.export_log() != ledger_before:
                raise Incomplete("trusted state changed during the hypothetical evaluation")
            result = Response(context=frame.context, counterfactual=alternative)
        elif isinstance(request, AssessmentRequest):
            frame.require("ExposureAssessment", request.assessment_id)
            result = Response(
                context=frame.context, exposure=for_assessment(frame, request.assessment_id)
            )
        elif isinstance(request, DecisionRequest):
            frame.require("RiskAcceptanceDecision", request.decision_id)
            result = Response(context=frame.context, decision=assess(frame, request.decision_id))
        else:
            before = Scope(
                valid_at=request.scope.valid_at, through_sequence=request.before_sequence
            )
            prior = session.frame(before)
            old = {key: assess(prior, key) for key in prior.identifiers("RiskAcceptanceDecision")}
            latest = {
                key: assess(frame, key) for key in frame.identifiers("RiskAcceptanceDecision")
            }
            if (
                request.decision_id is not None
                and request.decision_id not in old.keys() | latest.keys()
            ):
                raise KeyError(request.decision_id)
            changes = change_report(session, before, request.scope, old, latest)
            result = Response(
                context=frame.context,
                previous_context=prior.context,
                changes=tuple(
                    row
                    for row in changes
                    if request.decision_id is None or request.decision_id == row.decision_id
                ),
            )
    except Unavailable as error:
        result = Response(error="UNAVAILABLE_SCOPE", message=str(error))
    except KeyError:
        result = Response(error="UNKNOWN_ID", message="requested typed identity unavailable")
    except Incomplete as error:
        result = Response(error="INCOMPLETE", message=str(error))
    except (ValueError, OverflowError, RecursionError):
        result = Response(
            error="INCOMPLETE", message="selected history could not support a complete evaluation"
        )
    return canonical_json(result)

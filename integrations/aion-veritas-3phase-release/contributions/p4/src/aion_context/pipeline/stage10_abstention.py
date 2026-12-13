"""Stage 10: Deterministic clarification and abstention builder."""

from __future__ import annotations

from ..models import (
    AbstentionOutput,
    AmbiguityConflictReport,
    IntentMatch,
    MissingSlotsReport,
    ResolutionStatus,
    ResolvedContext,
    UnsupportedReport,
    ValidationReport,
)


def build_abstention(
    *,
    intent_match: IntentMatch,
    context: ResolvedContext,
    missing: MissingSlotsReport,
    ambig_conflict: AmbiguityConflictReport,
    unsupported: UnsupportedReport,
    validation: ValidationReport,
) -> AbstentionOutput:
    """Stage 10: Produce a structured clarification or abstention when a valid request cannot be built."""
    reason_codes: list[str] = []
    questions: list[str] = []
    candidates: dict[str, list[str]] = {}
    conflicts: list[str] = []

    # Priority 1: Unsupported requests (out-of-catalog changes, unsupported operations, unavailable cutoffs)
    if unsupported.unsupported:
        for issue in unsupported.unsupported:
            reason_codes.append(issue.code)
            questions.append(issue.message)
        return AbstentionOutput(
            status=ResolutionStatus.ABSTAINED_UNSUPPORTED,
            reason_codes=list(dict.fromkeys(reason_codes)),
            message="Abstaining: request involves unsupported operations, out-of-catalog changes, unapproved pins, or unavailable scope.",
            missing_slots=list(missing.missing_slots),
            clarifying_questions=list(dict.fromkeys(questions)),
        )

    # Priority 2: Material conflicts
    if ambig_conflict.conflicts:
        for issue in ambig_conflict.conflicts:
            reason_codes.append(issue.code)
            conflicts.append(issue.message)
            if issue.candidates:
                candidates[issue.field] = issue.candidates
        return AbstentionOutput(
            status=ResolutionStatus.ABSTAINED_CONFLICT,
            reason_codes=list(dict.fromkeys(reason_codes)),
            message="Abstaining: conflicting entity references, scopes, or contradictory reports detected; preserving all provenance without guessing.",
            clarifying_questions=[
                "Resolve the conflicting entity attributes, scope, or contradictory source reports before proceeding."
            ],
            candidates=candidates,
            conflicts=conflicts,
        )

    # Priority 3: Invalid types / malformed temporal or schema constraints
    invalid_temporal = [
        i
        for i in context.temporal_issues
        if i.code in {"INVALID_TIMESTAMP", "MALFORMED_OR_UNPINNED_TIMESTAMP", "INVALID_SEQUENCE_CUTOFF", "INVALID_CUTOFF_ORDER"}
    ]
    if invalid_temporal or (not validation.valid and validation.errors and not missing.missing_slots and not ambig_conflict.ambiguities):
        for issue in invalid_temporal:
            reason_codes.append(issue.code)
            questions.append(issue.message)
        for err in validation.errors:
            reason_codes.append("SCHEMA_VALIDATION_FAILED")
            questions.append(err)
        return AbstentionOutput(
            status=ResolutionStatus.ABSTAINED_INVALID,
            reason_codes=list(dict.fromkeys(reason_codes)),
            message="Abstaining: input failed deterministic temporal, cutoff, or schema type validation.",
            clarifying_questions=list(dict.fromkeys(questions)),
        )

    # Priority 4: Ambiguities and missing mandatory slots -> CLARIFICATION_REQUIRED
    for issue in ambig_conflict.ambiguities:
        reason_codes.append(issue.code)
        questions.append(issue.message)
        if issue.candidates:
            candidates[issue.field] = issue.candidates

    for detail in missing.details:
        reason_codes.append(detail.code)
        questions.append(detail.message)

    if intent_match.intent_id is None and not reason_codes:
        reason_codes.append("UNCLEAR_INTENT")
        questions.append(
            "Clarify which supported AION operation you need: assess_exposure, assess_risk_decision, "
            "explain_decision_change, explain_guardrail, evaluate_proposed_change, "
            "reconstruct_historical_assessment, or evaluate_defensive_options."
        )

    return AbstentionOutput(
        status=ResolutionStatus.CLARIFICATION_REQUIRED,
        reason_codes=list(dict.fromkeys(reason_codes)),
        message="Clarification required: missing mandatory slots or ambiguous identity/scope.",
        missing_slots=list(missing.missing_slots),
        clarifying_questions=list(dict.fromkeys(questions)),
        candidates=candidates,
    )

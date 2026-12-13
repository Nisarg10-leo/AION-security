"""Stage 5: Deterministic missing mandatory slot detection."""

from __future__ import annotations

from ..models import (
    ExtractedSlots,
    MissingSlotsReport,
    ResolutionIssue,
    ResolvedContext,
    ResolvedEntities,
)


def detect_missing_slots(
    intent_id: str | None,
    slots: ExtractedSlots,
    entities: ResolvedEntities,
    context: ResolvedContext,
) -> MissingSlotsReport:
    """Stage 5: Verify every mandatory slot for the detected intent is present."""
    if intent_id is None:
        return MissingSlotsReport()

    missing: list[str] = []
    details: list[ResolutionIssue] = []

    def add_missing(slot_name: str, msg: str) -> None:
        if slot_name not in missing:
            missing.append(slot_name)
            details.append(ResolutionIssue(code="MISSING_MANDATORY_SLOT", field=slot_name, message=msg))

    # Common temporal slots across all 7 intents
    if context.valid_at is None and not any(
        issue.field == "valid_at" for issue in context.temporal_issues
    ):
        add_missing(
            "valid_at",
            "Missing definite RFC 3339 world-valid instant (valid_at).",
        )
    if context.through_sequence is None and not any(
        issue.field == "through_sequence" for issue in context.temporal_issues
    ):
        add_missing(
            "through_sequence",
            "Missing exact ledger commit cutoff (through_sequence).",
        )

    if intent_id == "assess_exposure":
        if entities.assessment_id is None:
            # Check which of the 5-tuple slots are missing if assessment_id wasn't directly given
            has_ambig_or_unknown = any(
                i.field in {"assessment_id", "package", "release", "deployment", "finding", "asset", "configuration"}
                for i in (*entities.ambiguous_matches, *entities.unknown_identifiers, *entities.normalization_errors)
            )
            if not has_ambig_or_unknown and len(slots.deployment_refs) <= 1 and len(slots.assessment_refs) <= 1:
                missing_parts = []
                if entities.deployment_id is None:
                    missing_parts.append("deployment")
                if entities.finding_id is None:
                    missing_parts.append("finding")
                if entities.release_id is None:
                    missing_parts.append("release")
                if entities.asset_id is None:
                    missing_parts.append("asset")
                if entities.configuration is None:
                    missing_parts.append("configuration")
                for part in missing_parts:
                    add_missing(part, f"Missing mandatory exposure scope slot: {part}.")

    elif intent_id == "assess_risk_decision":
        if (
            entities.decision_id is None
            and len(slots.decision_refs) <= 1
            and not any(
                i.field == "decision_id" for i in (*entities.ambiguous_matches, *entities.unknown_identifiers)
            )
        ):
            add_missing("decision_id", "Missing stable canonical decision_id.")
        if context.policy is None and context.rule_version is None:
            add_missing(
                "policy_rule_version",
                "Missing explicit policy or rule version pin (e.g., policy veritas:scoped-decision:1 / rule version 1).",
            )

    elif intent_id == "explain_decision_change":
        if (
            entities.decision_id is None
            and len(slots.decision_refs) <= 1
            and not any(
                i.field == "decision_id" for i in (*entities.ambiguous_matches, *entities.unknown_identifiers)
            )
        ):
            add_missing("decision_id", "Missing decision_id for explain_decision_change.")
        if context.before_sequence is None:
            add_missing(
                "before_sequence",
                "Missing earlier historical cutoff (before_sequence) to compare decision changes.",
            )

    elif intent_id == "explain_guardrail":
        if (
            entities.change_id is None
            and len(slots.change_refs) <= 1
            and not slots.unmapped_proposed_change_phrases
            and not any(
                i.field == "change_id" for i in (*entities.ambiguous_matches, *entities.unknown_identifiers)
            )
        ):
            add_missing("change_id", "Missing approved PREVENT catalog change_id.")
        if entities.guardrail_id is None and entities.revision_fingerprint is None and not any(
            i.field in {"guardrail_id", "revision_fingerprint"}
            for i in (*entities.unknown_identifiers, *entities.ambiguous_matches)
        ):
            add_missing(
                "guardrail_id_or_revision",
                "Missing stable guardrail_id or immutable revision_fingerprint digest.",
            )

    elif intent_id == "evaluate_proposed_change":
        if (
            entities.change_id is None
            and len(slots.change_refs) <= 1
            and not slots.unmapped_proposed_change_phrases
            and not any(
                i.field == "change_id" for i in (*entities.ambiguous_matches, *entities.unknown_identifiers)
            )
        ):
            add_missing("change_id", "Missing approved PREVENT catalog change_id.")

    elif intent_id == "reconstruct_historical_assessment":
        if (
            entities.decision_id is None
            and len(slots.decision_refs) <= 1
            and not any(
                i.field == "decision_id" for i in (*entities.ambiguous_matches, *entities.unknown_identifiers)
            )
        ):
            add_missing("decision_id", "Missing stable canonical decision_id.")

    elif intent_id == "evaluate_defensive_options":
        if not entities.assessment_ids_for_options and not any(
            i.field == "required_assessment_ids" for i in (*entities.ambiguous_matches, *entities.unknown_identifiers)
        ):
            add_missing("required_assessment_ids", "Missing target exposure assessment IDs.")
        if not entities.option_actions and not any(
            i.field == "option_id" for i in (*entities.ambiguous_matches, *entities.unknown_identifiers)
        ):
            add_missing("actions", "Missing candidate remediation options.")
        else:
            for act in entities.option_actions:
                if act["estimated_cost_units"] is None:
                    add_missing(
                        "action_estimated_cost_units",
                        f"Missing estimated_cost_units for option {act['option_id']}.",
                    )
                if act["estimated_downtime_minutes"] is None:
                    add_missing(
                        "action_estimated_downtime_minutes",
                        f"Missing estimated_downtime_minutes for option {act['option_id']}.",
                    )
                elif not act["downtime_unit_explicit"]:
                    add_missing(
                        "action_downtime_unit",
                        f"Missing explicit time unit (e.g., minutes/hours) for option {act['option_id']} downtime.",
                    )

        if slots.max_cost_units is None:
            add_missing("max_cost_units", "Missing mandatory business cost limit (max_cost_units).")
        elif not slots.cost_limit_unit_explicit:
            add_missing("max_cost_units_unit", "Cost limit must specify explicit units (e.g., cost units).")

        if slots.max_downtime_minutes is None:
            add_missing("max_downtime_minutes", "Missing mandatory business downtime limit (max_downtime_minutes).")
        elif not slots.downtime_limit_unit_explicit:
            add_missing("max_downtime_minutes_unit", "Downtime limit must specify explicit time units (minutes/hours).")

        if slots.downtime_model is None:
            add_missing(
                "downtime_model",
                "Missing mandatory downtime scheduling model ('serial' or 'parallel').",
            )

        if (
            len(entities.option_actions) >= 2
            and not entities.compatible_pairs
            and not slots.compatibility_explicitly_none
        ):
            add_missing(
                "compatible_pairs",
                "Comparing multiple candidate options requires explicit compatibility declaration (compatible_pairs or explicitly independent/incompatible).",
            )

    return MissingSlotsReport(missing_slots=missing, details=details)

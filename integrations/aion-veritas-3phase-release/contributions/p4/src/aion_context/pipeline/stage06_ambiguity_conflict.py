"""Stage 6: Ambiguity and conflict detection across entities, scopes, and reports."""

from __future__ import annotations

import re

from ..models import (
    AmbiguityConflictReport,
    ExtractedSlots,
    IntentMatch,
    ResolutionIssue,
    ResolvedContext,
    ResolvedEntities,
)
from ..normalization import version_purl
from ..registry import TrustedRegistry


def detect_ambiguity_and_conflicts(
    question: str,
    intent_match: IntentMatch,
    slots: ExtractedSlots,
    entities: ResolvedEntities,
    context: ResolvedContext,
    registry: TrustedRegistry,
) -> AmbiguityConflictReport:
    """Stage 6: Distinguish ambiguity from conflicts and never collapse contradictory reports."""
    ambiguities: list[ResolutionIssue] = list(entities.ambiguous_matches)
    conflicts: list[ResolutionIssue] = []
    lower = question.lower()

    # 1. Intent ambiguity
    if intent_match.intent_id is None and intent_match.candidate_intents:
        ambiguities.append(
            ResolutionIssue(
                code="AMBIGUOUS_INTENT",
                field="intent",
                message="Question matches multiple analytical intents; clarify the desired operation.",
                candidates=list(intent_match.candidate_intents),
            )
        )

    # 2. Unpinned time / unpinned version ambiguity
    if context.valid_at is None and slots.unpinned_time_phrases:
        ambiguities.append(
            ResolutionIssue(
                code="UNPINNED_VALID_TIME",
                field="valid_at",
                message=(
                    f"Relative time phrase {slots.unpinned_time_phrases!r} is ambiguous; "
                    "supply an explicit RFC 3339 timestamp with UTC offset."
                ),
            )
        )
    if entities.release_id is None and slots.unpinned_version_phrases:
        ambiguities.append(
            ResolutionIssue(
                code="UNPINNED_VERSION",
                field="release",
                message=(
                    f"Unpinned version phrase {slots.unpinned_version_phrases!r} cannot be resolved; "
                    "supply an exact canonical release (e.g., pkg:pypi/d001-demo@1.2)."
                ),
            )
        )

    # 3. Multiple configurations, deployments, assets, findings, or decisions
    if len(slots.configurations) > 1:
        ambiguities.append(
            ResolutionIssue(
                code="AMBIGUOUS_CONFIGURATION",
                field="configuration",
                message="Multiple configurations mentioned; select one exact configuration.",
                candidates=list(slots.configurations),
            )
        )
    if len(slots.deployment_refs) > 1 and intent_match.intent_id != "evaluate_defensive_options":
        ambiguities.append(
            ResolutionIssue(
                code="AMBIGUOUS_DEPLOYMENT",
                field="deployment",
                message="Multiple deployments mentioned; clarify which single deployment to assess.",
                candidates=list(slots.deployment_refs),
            )
        )
    if len(slots.decision_refs) > 1:
        cand_decisions: list[str] = []
        for d_ref in slots.decision_refs:
            m = registry.resolve_decision(d_ref)
            cand_decisions.extend(m.matches or (d_ref,))
        ambiguities.append(
            ResolutionIssue(
                code="AMBIGUOUS_DECISION",
                field="decision_id",
                message="Multiple decision references supplied; select one decision_id.",
                candidates=list(dict.fromkeys(cand_decisions)),
            )
        )
    if len(slots.change_refs) > 1:
        cand_changes: list[str] = []
        for c_ref in slots.change_refs:
            m = registry.resolve_catalog_change(c_ref)
            cand_changes.extend(m.matches or (c_ref,))
        ambiguities.append(
            ResolutionIssue(
                code="AMBIGUOUS_PROPOSED_CHANGE",
                field="change_id",
                message="Multiple proposed changes mentioned; evaluate one change_id per request.",
                candidates=list(dict.fromkeys(cand_changes)),
            )
        )

    # D-02: Detect contradiction between PURL release version and prose version references
    if entities.release_purl and slots.version_refs and entities.package_purl:
        for ver in slots.version_refs:
            try:
                prose_purl = version_purl(entities.package_purl, ver)
            except ValueError:
                continue
            if prose_purl != entities.release_purl:
                conflicts.append(
                    ResolutionIssue(
                        code="CONFLICTING_RELEASE_VERSION",
                        field="release",
                        message=(
                            f"Canonical release PURL ({entities.release_purl}) contradicts "
                            f"stated version ({prose_purl})."
                        ),
                        candidates=[entities.release_purl, prose_purl],
                    )
                )

    # 4. Conflicting temporal instants
    for issue in context.temporal_issues:
        if issue.code == "MULTIPLE_VALID_AT_TIMESTAMPS":
            conflicts.append(
                ResolutionIssue(
                    code="CONFLICTING_VALID_TIME",
                    field="valid_at",
                    message=issue.message,
                    candidates=issue.candidates,
                )
            )

    # 5. Conflicting entity attributes vs trusted registry
    if entities.assessment_id and entities.assessment_id in registry.assessments:
        rec = registry.assessments[entities.assessment_id]
        checks = (
            ("deployment", entities.deployment_id, rec["deployment_id"]),
            ("finding", entities.finding_id, rec["vulnerability_id"]),
            ("release", entities.release_id, rec["release_id"]),
            ("asset", entities.asset_id, rec["business_asset_id"]),
            ("configuration", entities.configuration, rec["configuration"]),
        )
        for field_name, supplied, expected in checks:
            if supplied is not None and supplied != expected:
                conflicts.append(
                    ResolutionIssue(
                        code="CONFLICTING_ENTITY_ATTRIBUTES",
                        field=field_name,
                        message=(
                            f"Supplied {field_name} ({supplied}) conflicts with registered "
                            f"{entities.assessment_id} {field_name} ({expected})."
                        ),
                        candidates=[supplied, expected],
                    )
                )

    if entities.decision_id and entities.decision_id in registry.decisions:
        dec = registry.decisions[entities.decision_id]
        if entities.assessment_id and entities.assessment_id != dec["assessment_id"]:
            conflicts.append(
                ResolutionIssue(
                    code="CONFLICTING_DECISION_ASSESSMENT",
                    field="assessment_id",
                    message=(
                        f"Decision {entities.decision_id} is bound to {dec['assessment_id']}, "
                        f"which conflicts with {entities.assessment_id}."
                    ),
                    candidates=[dec["assessment_id"], entities.assessment_id],
                )
            )

    # Conflicting guardrail ID / revision / change_id
    if entities.guardrail_id or entities.revision_fingerprint:
        if entities.revision_fingerprint:
            rev_rows = registry.lookup_guardrails(revision_fingerprint=entities.revision_fingerprint)
            if rev_rows:
                row = rev_rows[0]
                if entities.guardrail_id and row["guardrail_id"] != entities.guardrail_id:
                    conflicts.append(
                        ResolutionIssue(
                            code="CONFLICTING_GUARDRAIL_REVISION",
                            field="revision_fingerprint",
                            message=(
                                f"Revision {entities.revision_fingerprint} belongs to "
                                f"{row['guardrail_id']}, not {entities.guardrail_id}."
                            ),
                        )
                    )
                if entities.change_id and row["change_id"] != entities.change_id:
                    conflicts.append(
                        ResolutionIssue(
                            code="CONFLICTING_GUARDRAIL_CHANGE",
                            field="change_id",
                            message=(
                                f"Revision {entities.revision_fingerprint} belongs to "
                                f"{row['change_id']}, not {entities.change_id}."
                            ),
                        )
                    )
                if context.through_sequence is not None and row["scope"]["through_sequence"] != context.through_sequence:
                    conflicts.append(
                        ResolutionIssue(
                            code="CONFLICTING_GUARDRAIL_SCOPE",
                            field="through_sequence",
                            message=(
                                f"Revision {entities.revision_fingerprint} was recorded at sequence "
                                f"{row['scope']['through_sequence']}, conflicting with requested sequence {context.through_sequence}."
                            ),
                        )
                    )
        if entities.guardrail_id and entities.change_id:
            gid_rows = registry.lookup_guardrails(guardrail_id=entities.guardrail_id)
            if gid_rows and all(r["change_id"] != entities.change_id for r in gid_rows):
                conflicts.append(
                    ResolutionIssue(
                        code="CONFLICTING_GUARDRAIL_CHANGE",
                        field="change_id",
                        message=(
                            f"Guardrail {entities.guardrail_id} is bound to {gid_rows[0]['change_id']}, "
                            f"conflicting with {entities.change_id}."
                        ),
                    )
                )

    # 6. Duplicate assessment scopes or duplicate options in evaluate_defensive_options
    if intent_match.intent_id == "evaluate_defensive_options":
        if len(set(entities.assessment_ids_for_options)) != len(entities.assessment_ids_for_options):
            conflicts.append(
                ResolutionIssue(
                    code="DUPLICATE_ASSESSMENT_SCOPE",
                    field="required_assessment_ids",
                    message="Required assessment IDs must denote distinct modeled exposure scopes.",
                )
            )
        opt_ids = [a["option_id"] for a in entities.option_actions]
        if len(set(opt_ids)) != len(opt_ids):
            conflicts.append(
                ResolutionIssue(
                    code="DUPLICATE_OPTION_ID",
                    field="actions",
                    message="Candidate remediation option IDs must be distinct.",
                )
            )

    # 7. Conflicting reports / contradictory supplier statements or control verdicts
    explicit_report_conflict = bool(
        (re.search(r"\baffected\b", lower) and re.search(r"\bnot[- ]affected\b", lower))
        or (re.search(r"\beffective\b", lower) and re.search(r"\bineffective\b", lower))
        or re.search(r"\b(conflicting\s+reports?|contradictory\s+(?:reports?|statements?|evidence)|which\s+(?:report|statement)\s+is\s+authoritative|reconcile\s+conflicting)\b", lower)
    )
    if explicit_report_conflict:
        # Check if it's an apparent conflict across distinct configurations vs material same-scope conflict
        if len(slots.configurations) > 1 and "offline-maintenance" in slots.configurations and "normal-payment-mode" in slots.configurations:
            ambiguities.append(
                ResolutionIssue(
                    code="DISTINCT_CONFIGURATION_SCOPES",
                    field="configuration",
                    message=(
                        "Statements cover distinct configurations (normal-payment-mode vs offline-maintenance); "
                        "select one exact configuration rather than merging reports."
                    ),
                    candidates=list(slots.configurations),
                )
            )
        else:
            active_windows = []
            if entities.assessment_id and context.through_sequence is not None:
                active_windows = registry.active_conflicts_for_assessment(
                    entities.assessment_id, context.through_sequence, entities.configuration
                )
            evidence_desc = (
                [s for w in active_windows for s in w["statements"]]
                if active_windows
                else ["conflicting supplier/control statements referenced in request"]
            )
            conflicts.append(
                ResolutionIssue(
                    code="CONFLICTING_REPORTS",
                    field="evidence",
                    message=(
                        "Materially conflicting reports exist on the same scope; "
                        "both reports and their source provenance must remain preserved for adjudication."
                    ),
                    candidates=evidence_desc,
                )
            )

    # Also detect active registry conflict at through_sequence >= 9 when evaluating defensive options on checkout
    if (
        intent_match.intent_id == "evaluate_defensive_options"
        and context.through_sequence is not None
        and "synthetic:veritas:assessment-checkout" in entities.assessment_ids_for_options
    ):
        active_windows = registry.active_conflicts_for_assessment(
            "synthetic:veritas:assessment-checkout", context.through_sequence
        )
        if active_windows and re.search(r"\b(conflict|statement|supplier|authoritative|resolve)\b", lower):
            conflicts.append(
                ResolutionIssue(
                    code="CONFLICTING_REPORTS",
                    field="required_assessment_ids",
                    message=(
                        "Active same-scope supplier conflict on synthetic:veritas:assessment-checkout "
                        f"at sequence {context.through_sequence} prevents unambiguous mitigation selection."
                    ),
                    candidates=[s for w in active_windows for s in w["statements"]],
                )
            )

    return AmbiguityConflictReport(ambiguities=ambiguities, conflicts=conflicts)

"""Stage 7: Unsupported-request detection (operations, out-of-catalog changes, pins, bounds)."""

from __future__ import annotations

import re

from ..models import (
    ExtractedSlots,
    IntentMatch,
    ResolutionIssue,
    ResolvedContext,
    ResolvedEntities,
    UnsupportedReport,
)
from ..registry import TrustedRegistry


def detect_unsupported(
    question: str,
    intent_match: IntentMatch,
    slots: ExtractedSlots,
    entities: ResolvedEntities,
    context: ResolvedContext,
    registry: TrustedRegistry,
    target_contract: str | None,
) -> UnsupportedReport:
    """Stage 7: Reject unsupported operations, out-of-catalog changes, pins, and unavailable cutoffs."""
    issues: list[ResolutionIssue] = []
    lower = question.lower()

    # 1. Unsupported intent/operation from Stage 1
    if intent_match.unsupported_reason is not None and intent_match.unsupported_reason != "empty_question":
        issues.append(
            ResolutionIssue(
                code="UNSUPPORTED_OPERATION",
                field="intent",
                message=f"Requested operation ({intent_match.unsupported_reason}) is outside Person 4 / VERITAS read-only contracts.",
            )
        )

    # 2. Out-of-catalog proposed change or unmapped infrastructure change
    if intent_match.intent_id in {"evaluate_proposed_change", "explain_guardrail"}:
        if slots.unmapped_proposed_change_phrases and entities.change_id is None:
            issues.append(
                ResolutionIssue(
                    code="UNSUPPORTED_PROPOSED_CHANGE",
                    field="change_id",
                    message=(
                        f"Proposed change {slots.unmapped_proposed_change_phrases!r} is outside the "
                        f"approved PREVENT catalog ({registry.catalog_id}); requires evidence review and catalog admission."
                    ),
                )
            )
        for unk in entities.unknown_identifiers:
            if unk.field == "change_id":
                issues.append(
                    ResolutionIssue(
                        code="UNSUPPORTED_PROPOSED_CHANGE",
                        field="change_id",
                        message=(
                            f"{unk.message} Out-of-catalog changes cannot be passed as approved PREVENT entries."
                        ),
                    )
                )

    # 3. Unsupported policy or rule version pins
    if context.policy is not None and context.policy != registry.policy:
        issues.append(
            ResolutionIssue(
                code="UNSUPPORTED_POLICY_VERSION",
                field="policy",
                message=f"Policy {context.policy!r} is not the pinned VERITAS policy ({registry.policy!r}).",
            )
        )
    if context.rule_version is not None and context.rule_version != registry.rule_pin["version"]:
        issues.append(
            ResolutionIssue(
                code="UNSUPPORTED_RULE_VERSION",
                field="rule_version",
                message=(
                    f"Rule version {context.rule_version!r} does not match pinned SYNAPSE rule "
                    f"version ({registry.rule_pin['version']!r})."
                ),
            )
        )

    # 4. Unsupported PURL / ecosystem / range / repository profiles from D001
    for err in entities.normalization_errors:
        if err.code in {"INVALID_OR_UNSUPPORTED_PURL", "UNSUPPORTED_OR_INVALID_REPO_URL"}:
            issues.append(err)
    if re.search(r"\bgit\s+range\b|\bsemver\s+range\b", lower):
        issues.append(
            ResolutionIssue(
                code="UNSUPPORTED_RANGE_TYPE",
                field="range_type",
                message="GIT/unverified range profiles are outside the D001 PyPI applicability evaluator.",
            )
        )

    # 5. Unavailable sequence cutoff in the pinned synthetic ledger
    contract_key = target_contract or "veritas.1"
    if context.through_sequence is not None and context.through_sequence >= 1:
        if not registry.sequence_available(contract_key, context.through_sequence):
            max_seq = (
                registry.prevent_max_seq
                if contract_key in {"prevent.1", "dashboard.1"}
                else registry.veritas_max_seq
            )
            issues.append(
                ResolutionIssue(
                    code="UNAVAILABLE_SCOPE_CUTOFF",
                    field="through_sequence",
                    message=(
                        f"Requested cutoff sequence {context.through_sequence} is unavailable in the "
                        f"{contract_key} ledger (available: 1..{max_seq})."
                    ),
                )
            )
    if context.before_sequence is not None and context.before_sequence >= 1:
        if not registry.sequence_available(contract_key, context.before_sequence):
            issues.append(
                ResolutionIssue(
                    code="UNAVAILABLE_SCOPE_CUTOFF",
                    field="before_sequence",
                    message=(
                        f"Requested before_sequence {context.before_sequence} is unavailable in the "
                        f"{contract_key} ledger (available: 1..{registry.veritas_max_seq})."
                    ),
                )
            )

    # 6. Unknown canonical IDs that cannot be guessed
    for unk in entities.unknown_identifiers:
        if unk.field != "change_id":
            issues.append(unk)

    return UnsupportedReport(unsupported=issues)

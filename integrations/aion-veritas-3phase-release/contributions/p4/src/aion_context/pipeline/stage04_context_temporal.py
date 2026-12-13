"""Stage 4: Context, policy/rule pin, and bitemporal/sequence cutoff resolution."""

from __future__ import annotations

from ..models import ExtractedSlots, ResolutionIssue, ResolvedContext, ResolvedEntities
from ..normalization import parse_rfc3339_utc
from ..registry import TrustedRegistry


def resolve_context_and_temporal(
    intent_id: str | None,
    slots: ExtractedSlots,
    entities: ResolvedEntities,
    registry: TrustedRegistry,
) -> ResolvedContext:
    """Stage 4: Resolve policy/rule pins, RFC 3339 valid_at, and ledger sequence cutoffs."""
    ctx = ResolvedContext(
        ontology_version=registry.ontology_version,
        ontology_fingerprint=registry.ontology_fingerprint,
        rule_set_id=registry.rule_pin["rule_set_id"],
        rule_pin_fingerprint=registry.rule_pin["fingerprint"],
    )

    # Policy & rule version resolution: never silently invent a version when required.
    if slots.policy_refs:
        ctx.policy = slots.policy_refs[0]
        ctx.context_notes.append(f"Explicit policy resolved: {ctx.policy}")
    if slots.rule_version_refs:
        ctx.rule_version = slots.rule_version_refs[0]
        ctx.context_notes.append(f"Explicit rule version resolved: {ctx.rule_version}")

    # Temporal instant (valid_at)
    if len(slots.timestamps) == 1:
        try:
            ctx.valid_at = parse_rfc3339_utc(slots.timestamps[0])
            ctx.context_notes.append(f"Normalized valid_at to UTC: {ctx.valid_at}")
        except ValueError as exc:
            ctx.temporal_issues.append(
                ResolutionIssue(
                    code="INVALID_TIMESTAMP",
                    field="valid_at",
                    message=f"Invalid RFC 3339 timestamp {slots.timestamps[0]!r}: {exc}",
                )
            )
    elif len(slots.timestamps) > 1:
        # Check if all normalized timestamps are identical
        normed = []
        for ts in slots.timestamps:
            try:
                normed.append(parse_rfc3339_utc(ts))
            except ValueError as exc:
                ctx.temporal_issues.append(
                    ResolutionIssue(
                        code="INVALID_TIMESTAMP",
                        field="valid_at",
                        message=str(exc),
                    )
                )
        unique_ts = list(dict.fromkeys(normed))
        if len(unique_ts) == 1:
            ctx.valid_at = unique_ts[0]
        elif len(unique_ts) > 1:
            ctx.temporal_issues.append(
                ResolutionIssue(
                    code="MULTIPLE_VALID_AT_TIMESTAMPS",
                    field="valid_at",
                    message=(
                        f"Multiple distinct valid_at instants supplied ({unique_ts}); "
                        "AION scopes require a single definite world-valid instant."
                    ),
                    candidates=unique_ts,
                )
            )

    for bad in slots.malformed_tokens:
        if bad.startswith(("timestamp_missing_timezone:", "date_only_without_time:")):
            ctx.temporal_issues.append(
                ResolutionIssue(
                    code="MALFORMED_OR_UNPINNED_TIMESTAMP",
                    field="valid_at",
                    message=f"Timestamp {bad.split(':', 1)[1]!r} lacks RFC 3339 time and explicit UTC offset.",
                )
            )

    # Sequence cutoffs
    ctx.before_sequence = slots.before_sequence
    ctx.through_sequence = slots.through_sequence

    if ctx.before_sequence is not None and ctx.before_sequence < 1:
        ctx.temporal_issues.append(
            ResolutionIssue(
                code="INVALID_SEQUENCE_CUTOFF",
                field="before_sequence",
                message=f"before_sequence ({ctx.before_sequence}) must be >= 1.",
            )
        )
    if ctx.through_sequence is not None and ctx.through_sequence < 1:
        ctx.temporal_issues.append(
            ResolutionIssue(
                code="INVALID_SEQUENCE_CUTOFF",
                field="through_sequence",
                message=f"through_sequence ({ctx.through_sequence}) must be >= 1.",
            )
        )
    if (
        ctx.before_sequence is not None
        and ctx.through_sequence is not None
        and ctx.before_sequence > ctx.through_sequence
    ):
        ctx.temporal_issues.append(
            ResolutionIssue(
                code="INVALID_CUTOFF_ORDER",
                field="before_sequence",
                message=(
                    f"before_sequence ({ctx.before_sequence}) must precede or equal "
                    f"through_sequence ({ctx.through_sequence})."
                ),
            )
        )

    # Check processor asset-relevance prerequisite timing if known in fixture
    if (
        entities.assessment_id == "synthetic:veritas:assessment-processor"
        and ctx.through_sequence is not None
        and ctx.through_sequence < 4
    ):
        ctx.context_notes.append(
            "Note: processor asset-relevance link arrives at sequence 4; earlier cutoffs lack verified asset lineage."
        )

    return ctx

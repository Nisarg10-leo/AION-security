"""Typed wire contracts (D004-A authoritative) and 10-stage resolver pipeline models."""

from __future__ import annotations

from enum import Enum
from typing import Annotated, Any, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

from .normalization import parse_rfc3339_utc

RecordId = Annotated[
    str,
    StringConstraints(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$"),
]
SHA256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
RFC3339Timestamp = Annotated[str, AfterValidator(parse_rfc3339_utc)]
Limit = Annotated[int, Field(ge=0, le=10**10)]
Cutoff = Annotated[int, Field(ge=1, le=10**8)]
DashboardSequence = Annotated[int, Field(ge=2, le=4096)]


class StrictWireModel(BaseModel):
    """Base model matching D004-A WireModel strictness (extra fields forbidden)."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


# ---------------------------------------------------------------------------
# Authoritative D004-A Request Contracts (veritas.1, prevent.1, dashboard.1)
# ---------------------------------------------------------------------------


class Scope(StrictWireModel):
    valid_at: RFC3339Timestamp
    through_sequence: Cutoff


class AssessmentRequest(StrictWireModel):
    op: Literal["assess_exposure"]
    scope: Scope
    assessment_id: RecordId


class DecisionRequest(StrictWireModel):
    op: Literal["assess_risk_decision", "reconstruct_historical_assessment"]
    scope: Scope
    decision_id: RecordId


class ChangesRequest(StrictWireModel):
    op: Literal["list_affected_decisions", "explain_decision_change"]
    scope: Scope
    before_sequence: Cutoff
    decision_id: RecordId | None = None

    @model_validator(mode="after")
    def meaningful_order(self) -> Self:
        if self.before_sequence > self.scope.through_sequence:
            raise ValueError("the previous cutoff must precede or equal the current cutoff")
        if (self.op == "explain_decision_change") != (self.decision_id is not None):
            raise ValueError("a decision ID is required only for explain_decision_change")
        return self


class Action(StrictWireModel):
    option_id: RecordId
    estimated_cost_units: Limit
    estimated_downtime_minutes: Limit


class Options(StrictWireModel):
    actions: Annotated[tuple[Action, ...], Field(min_length=1, max_length=8)]
    required_assessment_ids: Annotated[tuple[RecordId, ...], Field(min_length=1, max_length=16)]
    max_downtime_minutes: Limit
    max_cost_units: Limit
    downtime_model: Literal["serial", "parallel"]
    compatible_pairs: Annotated[tuple[tuple[RecordId, RecordId], ...], Field(max_length=28)] = ()

    @model_validator(mode="after")
    def declared_choices(self) -> Self:
        ids = {entry.option_id for entry in self.actions}
        if len(ids) != len(self.actions) or len(set(self.required_assessment_ids)) != len(
            self.required_assessment_ids
        ):
            raise ValueError("option IDs and required assessment IDs must be distinct")
        pairs = {frozenset(pair) for pair in self.compatible_pairs}
        if len(pairs) != len(self.compatible_pairs) or any(
            len(pair) != 2 or not pair <= ids for pair in pairs
        ):
            raise ValueError("compatibility must name two distinct declared options, once per pair")
        return self


class OptionsRequest(StrictWireModel):
    op: Literal["evaluate_defensive_options"]
    scope: Scope
    request: Options


class VeritasRequest(StrictWireModel):
    """D004-A `veritas.1` Request envelope."""

    schema_version: Literal["veritas.1"] = "veritas.1"
    query: Annotated[
        AssessmentRequest | DecisionRequest | ChangesRequest | OptionsRequest,
        Field(discriminator="op"),
    ]


class GateRequest(StrictWireModel):
    """D004-A `prevent.1` GateRequest envelope."""

    schema_version: Literal["prevent.1"] = "prevent.1"
    change_id: RecordId
    scope: Scope


class DashboardState(StrictWireModel):
    scenario: Literal["veritas", "prevent"] = "prevent"
    sequence: DashboardSequence = 2


class DashboardRequest(StrictWireModel):
    """D004-A `dashboard.1` DashboardRequest envelope."""

    schema_version: Literal["dashboard.1"] = "dashboard.1"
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
    state: DashboardState = Field(default_factory=DashboardState)
    change_id: RecordId | None = None
    accepted_request_id: RecordId | None = None
    analytical: VeritasRequest | None = None


class GuardrailLookupSelector(StrictWireModel):
    """Non-wire Person 4 lookup selector accompanying `dashboard.1` for PREVENT lifecycle filtering.

    `DashboardRequest.schema.json` does not natively include `guardrail_id`, `revision_fingerprint`,
    or `valid_at` fields (`additionalProperties: false`). Person 4 passes those verified slots to the
    PREVENT lifecycle / dashboard adapter boundary without altering the authoritative wire schema.
    """

    change_id: RecordId
    scope: Scope
    guardrail_id: RecordId | None = None
    revision_fingerprint: SHA256 | None = None

    @model_validator(mode="after")
    def require_guardrail_identifier(self) -> Self:
        if self.guardrail_id is None and self.revision_fingerprint is None:
            raise ValueError("either guardrail_id or revision_fingerprint is required")
        return self


# ---------------------------------------------------------------------------
# Pipeline Stage Models & Resolution Outcomes
# ---------------------------------------------------------------------------


class ResolutionStatus(str, Enum):
    RESOLVED = "RESOLVED"
    CLARIFICATION_REQUIRED = "CLARIFICATION_REQUIRED"
    ABSTAINED_UNSUPPORTED = "ABSTAINED_UNSUPPORTED"
    ABSTAINED_CONFLICT = "ABSTAINED_CONFLICT"
    ABSTAINED_INVALID = "ABSTAINED_INVALID"


class IntentMatch(BaseModel):
    """Stage 1 output."""

    intent_id: str | None = None
    confidence: float = 0.0
    matched_signals: list[str] = Field(default_factory=list)
    candidate_intents: list[str] = Field(default_factory=list)
    unsupported_reason: str | None = None


class RawActionSpec(BaseModel):
    """Raw extracted action candidate before canonical resolution."""

    raw_name: str
    estimated_cost_units: int | None = None
    estimated_downtime_minutes: int | None = None
    cost_unit_explicit: bool = False
    downtime_unit_explicit: bool = False


class ExtractedSlots(BaseModel):
    """Stage 2 output: raw extracted entities, temporal values, and constraints."""

    assessment_refs: list[str] = Field(default_factory=list)
    deployment_refs: list[str] = Field(default_factory=list)
    finding_refs: list[str] = Field(default_factory=list)
    release_refs: list[str] = Field(default_factory=list)
    package_refs: list[str] = Field(default_factory=list)
    ecosystem_hints: list[str] = Field(default_factory=list)
    version_refs: list[str] = Field(default_factory=list)
    asset_refs: list[str] = Field(default_factory=list)
    configurations: list[str] = Field(default_factory=list)
    decision_refs: list[str] = Field(default_factory=list)
    policy_refs: list[str] = Field(default_factory=list)
    rule_version_refs: list[str] = Field(default_factory=list)
    change_refs: list[str] = Field(default_factory=list)
    guardrail_ids: list[str] = Field(default_factory=list)
    revision_digests: list[str] = Field(default_factory=list)
    timestamps: list[str] = Field(default_factory=list)
    unpinned_time_phrases: list[str] = Field(default_factory=list)
    unpinned_version_phrases: list[str] = Field(default_factory=list)
    sequence_cutoffs: list[int] = Field(default_factory=list)
    before_sequence: int | None = None
    through_sequence: int | None = None
    actions: list[RawActionSpec] = Field(default_factory=list)
    required_assessment_refs: list[str] = Field(default_factory=list)
    max_cost_units: int | None = None
    cost_limit_unit_explicit: bool = False
    max_downtime_minutes: int | None = None
    downtime_limit_unit_explicit: bool = False
    downtime_model: str | None = None
    compatible_pairs_raw: list[tuple[str, str]] = Field(default_factory=list)
    compatibility_explicitly_none: bool = False
    unmapped_proposed_change_phrases: list[str] = Field(default_factory=list)
    unsupported_operation_phrases: list[str] = Field(default_factory=list)
    raw_external_ids: list[str] = Field(default_factory=list)
    raw_repo_urls: list[str] = Field(default_factory=list)
    malformed_tokens: list[str] = Field(default_factory=list)
    extraction_notes: list[str] = Field(default_factory=list)


class ResolutionIssue(BaseModel):
    code: str
    field: str
    message: str
    candidates: list[str] = Field(default_factory=list)


class ResolvedEntities(BaseModel):
    """Stage 3 output: canonical IDs resolved through trusted registry lookup."""

    assessment_id: str | None = None
    assessment_ids_for_options: list[str] = Field(default_factory=list)
    deployment_id: str | None = None
    finding_id: str | None = None
    release_id: str | None = None
    release_purl: str | None = None
    package_id: str | None = None
    package_purl: str | None = None
    asset_id: str | None = None
    configuration: str | None = None
    decision_id: str | None = None
    change_id: str | None = None
    guardrail_id: str | None = None
    revision_fingerprint: str | None = None
    option_actions: list[dict[str, Any]] = Field(default_factory=list)
    compatible_pairs: list[tuple[str, str]] = Field(default_factory=list)
    normalized_external_ids: list[str] = Field(default_factory=list)
    normalized_repo_urls: list[str] = Field(default_factory=list)
    resolution_trace: list[str] = Field(default_factory=list)
    ambiguous_matches: list[ResolutionIssue] = Field(default_factory=list)
    unknown_identifiers: list[ResolutionIssue] = Field(default_factory=list)
    normalization_errors: list[ResolutionIssue] = Field(default_factory=list)


class ResolvedContext(BaseModel):
    """Stage 4 output: policy/rule pins, bitemporal valid_at, and cutoffs."""

    valid_at: str | None = None
    through_sequence: int | None = None
    before_sequence: int | None = None
    policy: str | None = None
    rule_set_id: str | None = None
    rule_version: str | None = None
    rule_pin_fingerprint: str | None = None
    ontology_version: str | None = None
    ontology_fingerprint: str | None = None
    temporal_issues: list[ResolutionIssue] = Field(default_factory=list)
    context_notes: list[str] = Field(default_factory=list)


class MissingSlotsReport(BaseModel):
    """Stage 5 output."""

    missing_slots: list[str] = Field(default_factory=list)
    details: list[ResolutionIssue] = Field(default_factory=list)


class AmbiguityConflictReport(BaseModel):
    """Stage 6 output."""

    ambiguities: list[ResolutionIssue] = Field(default_factory=list)
    conflicts: list[ResolutionIssue] = Field(default_factory=list)


class UnsupportedReport(BaseModel):
    """Stage 7 output."""

    unsupported: list[ResolutionIssue] = Field(default_factory=list)


class ValidationReport(BaseModel):
    """Stage 8 output."""

    valid: bool = False
    schema_name: str | None = None
    errors: list[str] = Field(default_factory=list)


class StructuredOutput(BaseModel):
    """Stage 9 output."""

    contract_version: str
    target_op: str
    payload: dict[str, Any]
    adapter_selector: dict[str, Any] | None = None
    context_pins: dict[str, Any] = Field(default_factory=dict)


class AbstentionOutput(BaseModel):
    """Stage 10 output when a valid request cannot safely be constructed."""

    status: ResolutionStatus
    reason_codes: list[str]
    message: str
    missing_slots: list[str] = Field(default_factory=list)
    clarifying_questions: list[str] = Field(default_factory=list)
    candidates: dict[str, list[str]] = Field(default_factory=dict)
    conflicts: list[str] = Field(default_factory=list)


class ResolutionTranscript(BaseModel):
    """Full end-to-end traceable record of all 10 resolver stages."""

    question: str
    status: ResolutionStatus
    stage01_intent: IntentMatch
    stage02_extraction: ExtractedSlots
    stage03_entity_resolution: ResolvedEntities
    stage04_context_temporal: ResolvedContext
    stage05_missing_slots: MissingSlotsReport
    stage06_ambiguity_conflict: AmbiguityConflictReport
    stage07_unsupported: UnsupportedReport
    stage08_validation: ValidationReport
    stage09_structured_request: StructuredOutput | None = None
    stage10_abstention: AbstentionOutput | None = None
    outcome_reason: str

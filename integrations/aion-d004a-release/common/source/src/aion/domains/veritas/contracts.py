"""Versioned, read-only application wire contracts for decision assurance."""

from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from aion.contracts.base import SHA256, Model, RecordId, SemanticId, Text, Timestamp, WireModel
from aion.synapse.contracts import RulePin

DecisionState = Literal[
    "SUPPORTED_UNDER_POLICY",
    "REVIEW_REQUIRED",
    "INSUFFICIENT_EVIDENCE",
    "CONFLICTING_EVIDENCE",
    "EXPIRED",
    "OUT_OF_SCOPE",
]
ExposureState = Literal[
    "POTENTIAL_EXPOSURE",
    "MITIGATED_UNDER_POLICY",
    "INSUFFICIENT_EVIDENCE",
    "CONFLICTING_EVIDENCE",
]
AssumptionState = Literal["SUPPORTED", "INEFFECTIVE", "MISSING", "STALE", "CONFLICTING"]
Limit = Annotated[int, Field(ge=0, le=10**10)]
Cutoff = Annotated[int, Field(ge=1, le=10**8)]


class Scope(Model):
    valid_at: Timestamp
    through_sequence: Cutoff


class Context(Model):
    scope: Scope
    policy: RecordId
    ontology_version: SemanticId
    ontology_fingerprint: SHA256
    rule_pin: RulePin
    snapshot_fingerprint: SHA256


class EvidenceRef(Model):
    claim_id: RecordId
    evidence_id: RecordId
    source_id: RecordId
    source_record_id: RecordId
    source_revision: Text
    observed_at: Timestamp | None


class Assumption(Model):
    assumption_id: RecordId
    control_id: RecordId
    state: AssumptionState
    independent_sources: tuple[Text, ...]
    supporting_controls: tuple[RecordId, ...]
    support_expires_at: Timestamp | None = None
    citations: tuple[EvidenceRef, ...]


class Exposure(Model):
    assessment_id: RecordId
    deployment_id: RecordId
    vulnerability_id: RecordId
    release_id: RecordId
    business_asset_id: RecordId
    status: ExposureState
    applicability_supported: bool
    asset_relevance_supported: bool
    reasons: tuple[Text, ...]
    citations: tuple[EvidenceRef, ...]
    proof_ids: tuple[RecordId, ...]


class Decision(Model):
    decision_id: RecordId
    revision: Annotated[int, Field(ge=1)]
    owner: Text
    made_at: Timestamp
    review_by: Timestamp
    residual_risk: Text
    recorded_policy: RecordId
    recorded_ontology_fingerprint: SHA256
    recorded_rule_fingerprint: SHA256
    status: DecisionState
    exposure: Exposure
    assumptions: tuple[Assumption, ...]
    reasons: tuple[Text, ...]
    citations: tuple[EvidenceRef, ...]


class DecisionChange(Model):
    event_ids: tuple[RecordId, ...]
    decision_id: RecordId
    previous_state: DecisionState
    current_state: DecisionState
    changed_evidence: tuple[RecordId, ...]
    invalidated_assumptions: tuple[RecordId, ...]
    remaining_source_families: tuple[Text, ...]
    affected_business_assets: tuple[RecordId, ...]
    review_action: Text
    reasons: tuple[Text, ...]
    previous_citations: tuple[EvidenceRef, ...]
    current_citations: tuple[EvidenceRef, ...]


class Action(Model):
    option_id: RecordId
    estimated_cost_units: Limit
    estimated_downtime_minutes: Limit


class Options(Model):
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


class Alternative(Model):
    options: tuple[RecordId, ...]
    cost_units: Annotated[int, Field(ge=0, le=8 * 10**10)]
    downtime_minutes: Annotated[int, Field(ge=0, le=8 * 10**10)]
    addressed_assessments: tuple[RecordId, ...]
    remaining_assessments: tuple[RecordId, ...]
    uncertain_assessments: tuple[RecordId, ...]
    violations: tuple[Text, ...]
    conditional_assumptions: tuple[Text, ...]
    evidence: tuple[EvidenceRef, ...]


class Counterfactual(Model):
    status: Literal["FEASIBLE", "NO_FEASIBLE_OPTION"]
    initial_exposures: tuple[Exposure, ...]
    recommended: Alternative | None
    alternatives: tuple[Alternative, ...]
    trusted_snapshot_preserved: bool


class AssessmentRequest(Model):
    op: Literal["assess_exposure"]
    scope: Scope
    assessment_id: RecordId


class DecisionRequest(Model):
    op: Literal["assess_risk_decision", "reconstruct_historical_assessment"]
    scope: Scope
    decision_id: RecordId


class ChangesRequest(Model):
    op: Literal["list_affected_decisions", "explain_decision_change"]
    scope: Scope
    before_sequence: Cutoff
    decision_id: RecordId | None = None

    @model_validator(mode="after")
    def meaningful_order(self) -> Self:
        if self.before_sequence > self.scope.through_sequence:
            raise ValueError("the previous cutoff must precede or equal the current cutoff")
        if (self.op == "explain_decision_change") != (self.decision_id is not None):
            raise ValueError("a decision ID is required only for explanation")
        return self


class OptionsRequest(Model):
    op: Literal["evaluate_defensive_options"]
    scope: Scope
    request: Options


class Request(WireModel):
    schema_version: Literal["veritas.1"]
    query: Annotated[
        AssessmentRequest | DecisionRequest | ChangesRequest | OptionsRequest,
        Field(discriminator="op"),
    ]


class Response(WireModel):
    schema_version: Literal["veritas.1"] = "veritas.1"
    context: Context | None = None
    previous_context: Context | None = None
    exposure: Exposure | None = None
    decision: Decision | None = None
    changes: tuple[DecisionChange, ...] = ()
    counterfactual: Counterfactual | None = None
    error: Literal["INVALID_REQUEST", "UNAVAILABLE_SCOPE", "UNKNOWN_ID", "INCOMPLETE"] | None = None
    message: Text | None = None

    @model_validator(mode="after")
    def complete_envelope(self) -> Self:
        payloads = sum(
            value is not None
            for value in (
                self.exposure,
                self.decision,
                self.counterfactual,
                self.previous_context,
            )
        )
        if self.error is not None:
            if not self.message or self.context is not None or payloads or self.changes:
                raise ValueError("an error cannot include a partial result")
        elif (
            self.context is None
            or payloads != 1
            or (self.changes and self.previous_context is None)
        ):
            raise ValueError("a successful response needs exactly one scoped result")
        return self

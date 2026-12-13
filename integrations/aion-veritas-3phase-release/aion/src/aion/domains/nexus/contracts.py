"""Additive NEXUS contracts. VERITAS single-finding records remain their existing types."""

from typing import Annotated, Literal

from pydantic import Field

from aion.contracts.base import SHA256, Model, RecordId, Text, WireModel
from aion.domains.veritas.contracts import Context, EvidenceRef, Exposure, Options, Scope

Status = Literal[
    "SUPPORTED_COMBINED_POTENTIAL_EXPOSURE",
    "MITIGATED_UNDER_POLICY",
    "INSUFFICIENT_EVIDENCE",
    "CONFLICTING_EVIDENCE",
    "NOT_ESTABLISHED",
]


class JointProof(Model):
    requirement_id: RecordId
    condition_id: RecordId
    witness_ids: tuple[RecordId, ...]
    source_families: tuple[Text, ...]
    citations: tuple[EvidenceRef, ...]


class FindingProof(Model):
    assessment_id: RecordId
    vulnerability_id: RecordId
    applicability_proof_ids: tuple[RecordId, ...]
    evidence: tuple[EvidenceRef, ...]


class ConditionReview(Model):
    condition_id: RecordId
    status: Literal["CONFIRMED", "REFUTED", "CONFLICT", "UNKNOWN"]
    witness_ids: tuple[RecordId, ...]
    citations: tuple[EvidenceRef, ...]


class DecisionImpact(Model):
    decision_id: RecordId
    current_decision_status: Text
    composition_requires_review: bool


class CombinedAssessment(WireModel):
    schema_version: Literal["nexus.1"] = "nexus.1"
    combined_id: RecordId
    status: Status
    context: Context
    ledger_snapshot_fingerprint: SHA256
    deployment_id: RecordId
    asset_id: RecordId
    configuration: Text
    findings: tuple[Exposure, Exposure]
    applicability_proofs: tuple[FindingProof, FindingProof]
    condition_reviews: tuple[ConditionReview, ...]
    joint_proofs: tuple[JointProof, ...]
    proof_ids: tuple[RecordId, ...]
    evidence: tuple[EvidenceRef, ...]
    dependent_decisions: tuple[DecisionImpact, ...]
    reason: Text


class Guardrail(WireModel):
    schema_version: Literal["nexus.1"] = "nexus.1"
    guardrail_id: RecordId
    change_id: RecordId
    combined_id: RecordId
    asset_id: RecordId
    status: Literal["ACTIVE", "RETIRED", "HELD_FOR_REVIEW"]
    before: CombinedAssessment
    hypothetical: CombinedAssessment
    supporting_proof_ids: tuple[RecordId, ...]
    reason: Text


class GateResult(Model):
    change_id: RecordId
    combined_id: RecordId
    status: Literal[
        "BLOCK_UNDER_MODELED_POLICY",
        "PASS_UNDER_MODELED_POLICY",
        "REVIEW_REQUIRED",
        "INSUFFICIENT_EVIDENCE",
    ]
    before: CombinedAssessment
    hypothetical: CombinedAssessment
    guardrail: Guardrail | None = None


class Alternative(Model):
    options: tuple[RecordId, ...]
    cost_units: int
    downtime_minutes: int
    individual: tuple[Exposure, ...]
    combined: tuple[CombinedAssessment, ...]
    unresolved_targets: tuple[RecordId, ...]
    violations: tuple[Text, ...]


class Optimization(Model):
    status: Literal["FEASIBLE", "NO_FEASIBLE_OPTION"]
    recommended: Alternative | None
    alternatives: tuple[Alternative, ...]
    trusted_log_sha256: SHA256


class AssessmentQuery(Model):
    op: Literal["assess_combined"]
    scope: Scope
    combined_id: RecordId


class GateQuery(Model):
    op: Literal["evaluate_combined_change"]
    scope: Scope
    change_id: RecordId


class OptimizeQuery(Model):
    op: Literal["evaluate_defensive_portfolio"]
    scope: Scope
    options: Options


class Request(WireModel):
    schema_version: Literal["nexus.1"]
    query: Annotated[AssessmentQuery | GateQuery | OptimizeQuery, Field(discriminator="op")]


class Response(WireModel):
    schema_version: Literal["nexus.1"] = "nexus.1"
    assessment: CombinedAssessment | None = None
    gate: GateResult | None = None
    optimization: Optimization | None = None
    error: (
        Literal[
            "INVALID_REQUEST",
            "INVALID_COMPOSITION",
            "UNAVAILABLE_SCOPE",
            "UNKNOWN_ID",
            "INCOMPLETE",
        ]
        | None
    ) = None
    message: Text | None = None

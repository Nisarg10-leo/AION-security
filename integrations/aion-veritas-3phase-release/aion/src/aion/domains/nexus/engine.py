"""Evidence eligibility and compositional proof over the existing temporal ledger."""

from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Literal

from aion.contracts import canonical_json
from aion.contracts.knowledge import EntityReference
from aion.cortex.contracts import ClaimInput
from aion.cortex.provenance import source_key, verify
from aion.cortex.registry import OntologyIndex
from aion.domains.cybersecurity.domain import DOMAIN, NS, Corpus, Facts, term
from aion.domains.veritas.contracts import Context, Decision, Exposure, Scope
from aion.domains.veritas.engine import Frame, Session, assess, for_assessment, references
from aion.mnemosyne.contracts import ClaimState, KnowledgeSnapshot, TemporalQuery
from aion.mnemosyne.store import ReasoningSnapshot, TemporalStore, fingerprint_snapshot
from aion.synapse.registry import RuleRegistry

from .contracts import (
    CombinedAssessment,
    ConditionReview,
    DecisionImpact,
    FindingProof,
    JointProof,
    Status,
)
from .vocabulary import FINGERPRINT, NEXUS_TERMS, OUTPUT, POLICY, SPEC, VERSION, program

Verdict = Literal["CONFIRMED", "REFUTED", "CONFLICT", "UNKNOWN"]


class CompositionError(ValueError):
    """A declared composition violates a domain identity or scope constraint."""


@dataclass(frozen=True, slots=True)
class Witness:
    status: Verdict
    chosen: tuple[str, ...]


class ValidatedPoint:
    def __init__(self, knowledge: KnowledgeSnapshot, index: OntologyIndex) -> None:
        self.knowledge = knowledge
        corpus = Corpus.from_snapshot(knowledge)
        self.facts = Facts(corpus, index)
        self.evidence = {row.evidence.record.evidence_id: row for row in knowledge.evidence}
        self._by_subject: dict[str, list[ClaimInput]] = defaultdict(list)
        witness_rows: dict[str, list[str]] = defaultdict(list)
        opinion_rows: dict[str, list[str]] = defaultdict(list)
        requirement_rows: dict[str, list[str]] = defaultdict(list)
        for row in corpus.claims:
            record = row.record
            self._by_subject[record.subject_id].append(row)
            name = record.predicate_id.removeprefix(NS)
            if name in OUTPUT:
                raise CompositionError("NEXUS inferred predicates cannot be asserted")
            if record.predicate_id in NEXUS_TERMS and not self.dates((row,)):
                raise CompositionError("NEXUS role lacks verified attributed evidence")
        for node in self.visible("CombinedExposureEvidence"):
            witness_rows[self.facts.target(node, "witnessForCondition")].append(node)
        for node in self.visible("ApplicabilityStatement"):
            opinion_rows[self.facts.target(node, "statementForAssessment")].append(node)
        for node in self.visible("JointExposureRequirement"):
            requirement_rows[self.facts.target(node, "jointForAssessment")].append(node)
        self.joints = {key: tuple(sorted(value)) for key, value in requirement_rows.items()}
        self.conditions = {
            node: self._resolve(witness_rows.get(node, []), "witness", "confirmed", "refuted")
            for node in self.visible("ExposureCondition")
        }
        self.conflicted = frozenset(
            assessment
            for assessment, candidates in opinion_rows.items()
            if self._resolve(
                [
                    node
                    for node in candidates
                    if (
                        self.facts.target(node, "statementRelease"),
                        self.facts.text(node, "statementConfiguration"),
                    )
                    == (
                        self.facts.target(assessment, "assessmentRelease"),
                        self.facts.text(assessment, "assessmentConfiguration"),
                    )
                ],
                "statement",
                "affected",
                "not-affected",
            ).status
            == "CONFLICT"
        )
        self.validate()

    def visible(self, name: str) -> tuple[str, ...]:
        return tuple(
            item for item in self.facts.select(name) if self.facts.claims(item, "identifier")
        )

    def rows(self, *subjects: str) -> tuple[ClaimInput, ...]:
        return tuple(
            row for node in dict.fromkeys(subjects) for row in self._by_subject.get(node, ())
        )

    def dates(self, claims: tuple[ClaimInput, ...]) -> tuple[datetime, ...]:
        at = self.knowledge.query.valid_at
        dates = set()
        for row in claims:
            record = row.record
            for ref in record.evidence_ids:
                found = self.evidence.get(ref)
                if found is None:
                    continue
                item = found.evidence
                stamp = found.source_times.modified_at or found.source_times.published_at
                if (
                    stamp is not None
                    and at is not None
                    and stamp <= at
                    and item.kind == "observed"
                    and verify(item).integrity == "verified"
                    and source_key(item.record) == source_key(record)
                ):
                    dates.add(stamp)
        return tuple(sorted(dates))

    def _resolve(self, nodes: list[str], prefix: str, yes: str, no: str) -> Witness:
        family: dict[str, list[tuple[datetime, str, str]]] = defaultdict(list)
        attribution: dict[str, str] = {}
        for node in nodes:
            claims = (
                self.facts.claims(node, prefix + "Verdict")
                if prefix == "statement"
                else (self.facts.claims(node, "witnessDisposition"))
            )
            if not claims:
                continue
            all_roles = self.rows(node)
            if len({source_key(row.record) for row in all_roles}) != 1:
                raise CompositionError("witness roles must share an attributed source revision")
            dates = self.dates(claims)
            if not dates:
                continue
            stance = self.facts.text(
                node, "statementVerdict" if prefix == "statement" else "witnessDisposition"
            )
            if stance not in {yes, no}:
                raise CompositionError("unknown witness disposition")
            key = self.facts.text(
                node, "statementSourceFamily" if prefix == "statement" else "witnessFamily"
            )
            for row in all_roles:
                source = row.record.source_id
                if attribution.setdefault(source, key) != key:
                    raise CompositionError(
                        "one source cannot supply multiple independent families for a condition"
                    )
            family[key].append((max(dates), stance, node))
        selected = tuple(
            row
            for values in family.values()
            for row in values
            if row[0] == max(candidate[0] for candidate in values)
        )
        stances = {row[1] for row in selected}
        status: Verdict = (
            "CONFLICT"
            if stances == {yes, no}
            else "CONFIRMED"
            if yes in stances
            else "REFUTED"
            if no in stances
            else "UNKNOWN"
        )
        return Witness(status, tuple(sorted({row[2] for row in selected})))

    def pair(self, combined: str) -> tuple[str, str]:
        return self.facts.target(combined, "combinedFirst"), self.facts.target(
            combined, "combinedSecond"
        )

    def scope(self, record: str, prefix: str) -> tuple[str, str, str]:
        return (
            self.facts.target(record, prefix + "Deployment"),
            self.facts.target(record, prefix + "Asset"),
            self.facts.text(record, prefix + "Configuration"),
        )

    def validate(self) -> None:
        facts = self.facts
        for combined in self.visible("CombinedExposureAssessment"):
            first, second = self.pair(combined)
            one = facts.target(first, "assessmentVulnerability")
            two = facts.target(second, "assessmentVulnerability")
            if one == two or facts.text(one, "identifier") == facts.text(two, "identifier"):
                raise CompositionError(
                    "a composition requires two distinct vulnerability identifiers"
                )
            scope = self.scope(combined, "combined")
            if (
                self.scope(first, "assessment") != scope
                or self.scope(second, "assessment") != scope
            ):
                raise CompositionError(
                    "the two assessments must share exact deployment, asset and configuration"
                )
            for decision in facts.links(combined, "combinedAffectsDecision"):
                if facts.target(decision, "decisionForAssessment") not in {first, second}:
                    raise CompositionError(
                        "dependent decision must refer to a participating assessment"
                    )
            for requirement in self.joints.get(combined, ()):
                condition = facts.target(requirement, "jointCondition")
                if (
                    (
                        facts.target(requirement, "jointFirst"),
                        facts.target(requirement, "jointSecond"),
                    )
                    != (first, second)
                    or self.scope(condition, "condition") != scope
                    or facts.text(condition, "conditionKind") != "shared-assurance-review"
                ):
                    raise CompositionError(
                        "joint requirement has incompatible participants or typed condition scope"
                    )

    def include(self, row: ClaimState) -> bool:
        claim = row.claim.observation.record
        if claim.predicate_id == term("assessmentPrerequisite"):
            return claim.subject_id not in self.conflicted
        if claim.predicate_id == term("witnessDisposition"):
            node = claim.subject_id
            if not self.facts.claims(node, "witnessForCondition"):
                return False
            condition = self.conditions.get(self.facts.target(node, "witnessForCondition"))
            return (
                condition is not None
                and condition.status == "CONFIRMED"
                and node in condition.chosen
            )
        return True


class NexusLedger(TemporalStore):
    """Use one MNEMOSYNE history with a read-only eligibility projection for SYNAPSE."""

    def __init__(
        self,
        index: OntologyIndex,
        *,
        token: object,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.index = index
        super().__init__(DOMAIN, write_token=token, clock=clock)

    def reasoning_snapshot(self, spec: TemporalQuery) -> ReasoningSnapshot:
        captured = super().reasoning_snapshot(spec)
        eligible = ValidatedPoint(captured.knowledge, self.index)
        claims = tuple(row for row in captured.knowledge.claims if eligible.include(row))
        projected = fingerprint_snapshot(captured.knowledge.model_copy(update={"claims": claims}))
        return replace(captured, knowledge=projected)


class NexusSession(Session):
    additional_application_types = frozenset(map(term, SPEC))

    def __init__(self, store: NexusLedger, index: OntologyIndex) -> None:
        if index.fingerprint != FINGERPRINT:
            raise CompositionError("expected the reviewed NEXUS ontology")
        self.store = store
        self.index = index
        authority = object()
        self.rules = RuleRegistry(approval_token=authority)
        self.pin = self.rules.register(
            canonical_json(program(index)), index.ontology, approval_token=authority
        )

    def temporal_query(self, valid_at: datetime, sequence: int | None) -> TemporalQuery:
        return TemporalQuery(
            schema_version="3.0",
            valid_at=valid_at,
            through_sequence=sequence,
            ontology_version=VERSION,
        )

    def original(self, scope: Scope) -> ValidatedPoint:
        return ValidatedPoint(
            self.store.query(self.temporal_query(scope.valid_at, scope.through_sequence)),
            self.index,
        )


def combined(
    session: NexusSession,
    frame: Frame,
    combined_id: str,
    raw: ValidatedPoint | None = None,
    decisions: dict[str, Decision] | None = None,
) -> CombinedAssessment:
    point = raw or session.original(frame.context.scope)
    if combined_id not in point.visible("CombinedExposureAssessment"):
        raise KeyError(combined_id)
    facts = frame.facts
    first, second = point.pair(combined_id)
    findings = (for_assessment(frame, first), for_assessment(frame, second))
    scope = point.scope(combined_id, "combined")
    support = frame.proof(combined_id, "combinedSupportedBy")
    requirement_rows = point.joints.get(combined_id, ())
    proven = set()
    for c in frame.view.conclusions:
        if (
            c.status == "SUPPORTED"
            and c.fact.subject_id == combined_id
            and c.fact.predicate_id == term("combinedSupportedBy")
        ):
            if isinstance(c.fact.object, EntityReference):
                proven.add(c.fact.object.entity_id)
    joints = []
    for requirement in sorted(proven):
        condition = facts.target(requirement, "jointCondition")
        witness = point.conditions[condition].chosen
        proof = frame.proof(requirement, "jointHasWitness")
        joints.append(
            JointProof(
                requirement_id=requirement,
                condition_id=condition,
                witness_ids=witness,
                source_families=tuple(
                    sorted({facts.text(node, "witnessFamily") for node in witness})
                ),
                citations=proof.citations,
            )
        )
    reviews = []
    for requirement in requirement_rows:
        condition_id = facts.target(requirement, "jointCondition")
        selected = point.conditions.get(condition_id, Witness("UNKNOWN", ()))
        reviews.append(
            ConditionReview(
                condition_id=condition_id,
                status=selected.status,
                witness_ids=selected.chosen,
                citations=frame.citations(point.rows(requirement, condition_id, *selected.chosen)),
            )
        )
    pending = [row.status for row in reviews]
    one = _applicability(frame, findings[0])
    two = _applicability(frame, findings[1])
    status: Status
    protected = set(facts.links(combined_id, "combinedProtectiveControl"))
    # A joint policy may name the shared protection relied on by both participating decisions.
    expected_decisions = facts.links(combined_id, "combinedAffectsDecision")
    scoped_decisions = {
        key: decisions[key] if decisions is not None and key in decisions else assess(frame, key)
        for key in expected_decisions
    }
    protected_scopes = {
        decision.exposure.assessment_id
        for decision in scoped_decisions.values()
        if decision.status == "SUPPORTED_UNDER_POLICY"
        and any(protected.intersection(a.supporting_controls) for a in decision.assumptions)
    }
    if point.conflicted.intersection((first, second)) or any(
        f.status == "CONFLICTING_EVIDENCE" for f in findings
    ):
        status, reason = (
            "CONFLICTING_EVIDENCE",
            "a participating assessment has conflicting evidence",
        )
    elif joints and protected_scopes >= {first, second}:
        status, reason = (
            "MITIGATED_UNDER_POLICY",
            "the combined proof is grounded and shared protection is verified in both scopes",
        )
    elif joints:
        status, reason = (
            "SUPPORTED_COMBINED_POTENTIAL_EXPOSURE",
            "both findings and an independently attributed joint condition are supported",
        )
    elif "CONFLICT" in pending:
        status, reason = "CONFLICTING_EVIDENCE", "the joint condition has opposed eligible evidence"
    elif (
        pending
        and all(state == "REFUTED" for state in pending)
        and all(
            item.applicability_supported
            and item.asset_relevance_supported
            and facts.text(item.assessment_id, "assessmentPrerequisite") == "known"
            for item in findings
        )
    ):
        status, reason = (
            "NOT_ESTABLISHED",
            "each declared joint condition is explicitly refuted in scope",
        )
    elif not pending:
        status, reason = "NOT_ESTABLISHED", "no explicit joint requirement is registered"
    else:
        status, reason = (
            "INSUFFICIENT_EVIDENCE",
            "required finding or joint condition lacks eligible point-in-time proof",
        )
    impacts = tuple(
        DecisionImpact(
            decision_id=key,
            current_decision_status=row.status,
            composition_requires_review=status
            in {
                "SUPPORTED_COMBINED_POTENTIAL_EXPOSURE",
                "CONFLICTING_EVIDENCE",
                "INSUFFICIENT_EVIDENCE",
            },
        )
        for key, row in sorted(scoped_decisions.items())
    )
    return CombinedAssessment(
        combined_id=combined_id,
        status=status,
        context=Context(
            scope=frame.context.scope,
            policy=POLICY,
            ontology_version=VERSION,
            ontology_fingerprint=frame.context.ontology_fingerprint,
            rule_pin=frame.context.rule_pin,
            snapshot_fingerprint=frame.context.snapshot_fingerprint,
        ),
        ledger_snapshot_fingerprint=point.knowledge.fingerprint,
        deployment_id=scope[0],
        asset_id=scope[1],
        configuration=scope[2],
        findings=findings,
        applicability_proofs=(one, two),
        condition_reviews=tuple(reviews),
        joint_proofs=tuple(joints),
        proof_ids=support.ids,
        evidence=references(
            [
                *support.citations,
                *frame.citations(frame.rows(combined_id)),
                *(cite for item in findings for cite in item.citations),
                *(cite for review in reviews for cite in review.citations),
            ]
        ),
        dependent_decisions=impacts,
        reason=reason,
    )


def _applicability(frame: Frame, finding: Exposure) -> FindingProof:
    proof = frame.proof(finding.assessment_id, "assessmentHasAffectedRelease")
    return FindingProof(
        assessment_id=finding.assessment_id,
        vulnerability_id=finding.vulnerability_id,
        applicability_proof_ids=proof.ids,
        evidence=proof.citations,
    )


class NexusTracker:
    """Reuse the released VERITAS tracker and its maintained SYNAPSE proof view."""

    def __init__(self, session: NexusSession, valid_at: datetime) -> None:
        self.session = session
        self.underlying = session.tracker(valid_at)

    def refresh(self) -> tuple[Frame, dict[str, Decision], dict[str, CombinedAssessment]]:
        frame, decisions = self.underlying.refresh()
        point = self.session.original(frame.context.scope)
        return (
            frame,
            decisions,
            {
                identifier: combined(self.session, frame, identifier, point, decisions)
                for identifier in point.visible("CombinedExposureAssessment")
            },
        )

"""Evidence-indexed decisions over the existing temporal ledger and grounded proofs."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from pydantic import TypeAdapter

from aion.contracts import canonical_json
from aion.contracts.base import Timestamp
from aion.contracts.knowledge import EntityReference
from aion.cortex.contracts import ClaimInput
from aion.cortex.provenance import source_key, verify
from aion.cortex.registry import OntologyIndex
from aion.domains.cybersecurity.domain import NS, Corpus, Facts, term
from aion.mnemosyne.contracts import KnowledgeSnapshot, TemporalQuery
from aion.mnemosyne.store import TemporalStore
from aion.synapse.contracts import ReasoningView
from aion.synapse.evaluator import prepare_snapshot, reference
from aion.synapse.maintenance import Maintenance
from aion.synapse.proof import explain
from aion.synapse.registry import RuleRegistry

from .contracts import (
    Assumption,
    AssumptionState,
    Context,
    Decision,
    DecisionChange,
    DecisionState,
    EvidenceRef,
    Exposure,
    ExposureState,
    Scope,
)
from .vocabulary import FINGERPRINT, OUTPUTS, POLICY, VERSION, VOCABULARY, program

_TIMESTAMP = TypeAdapter(Timestamp)
_VERITAS_KINDS = frozenset(map(term, VOCABULARY))
_OUTPUT_PREDICATES = frozenset(map(term, OUTPUTS))
_VERITAS_TERMS = frozenset(term(name) for specs in VOCABULARY.values() for name, *_ in specs)


class Incomplete(ValueError):
    """The selected information cannot support a complete policy evaluation."""


class Unavailable(ValueError):
    """The requested knowledge cutoff is unavailable."""


def query(valid_at: datetime, sequence: int | None) -> TemporalQuery:
    return TemporalQuery(
        schema_version="3.0",
        valid_at=valid_at,
        through_sequence=sequence,
        ontology_version=VERSION,
    )


def references(rows: list[EvidenceRef] | tuple[EvidenceRef, ...]) -> tuple[EvidenceRef, ...]:
    return tuple(sorted(set(rows), key=lambda row: (row.claim_id, row.evidence_id)))


@dataclass(frozen=True, slots=True)
class Support:
    ids: tuple[str, ...]
    citations: tuple[EvidenceRef, ...]


class Frame:
    """Index one validated point-in-time snapshot and its exact rule view."""

    def __init__(
        self,
        snapshot: KnowledgeSnapshot,
        view: ReasoningView,
        index: OntologyIndex,
        *,
        additional_application_types: frozenset[str] = frozenset(),
    ) -> None:
        if view.state != "COMPLETE" or (view.context.snapshot_fingerprint != snapshot.fingerprint):
            raise Incomplete("A complete matching SYNAPSE view is required")
        at = snapshot.query.valid_at
        if at is None:
            raise Incomplete("A definite world-valid instant is required")
        self.context = Context(
            scope=Scope(valid_at=at, through_sequence=snapshot.through_sequence),
            policy=POLICY,
            ontology_version=view.context.ontology_version,
            ontology_fingerprint=index.fingerprint,
            rule_pin=view.context.rule_pin,
            snapshot_fingerprint=snapshot.fingerprint,
        )
        self.view = view
        corpus = Corpus.from_snapshot(snapshot)
        domain_entities = tuple(
            item
            for item in corpus.entities
            if item.record.type_id not in _VERITAS_KINDS | additional_application_types
        )
        ids = {item.record.entity_id for item in domain_entities}
        base_claims = tuple(row for row in corpus.claims if row.record.subject_id in ids)
        evidence_ids = {item for row in base_claims for item in row.record.evidence_ids}
        self.d001_corpus = Corpus(
            domain_entities,
            tuple(item for item in corpus.evidence if item.record.evidence_id in evidence_ids),
            base_claims,
        )
        Facts(self.d001_corpus, index).validate()
        self.facts = Facts(corpus, index)
        self.sources = {row.evidence.record.evidence_id: row for row in snapshot.evidence}
        for row in corpus.claims:
            name = row.record.predicate_id
            if name in _OUTPUT_PREDICATES:
                raise Incomplete("SYNAPSE output predicates cannot be submitted as evidence")
            if name in _VERITAS_TERMS and not self.citations((row,)):
                raise Incomplete(
                    "a VERITAS assertion lacks verified evidence for its source revision"
                )
        self.incoming: dict[tuple[str, str], set[str]] = defaultdict(set)
        self._subject_rows: dict[str, list[ClaimInput]] = defaultdict(list)
        for row in corpus.claims:
            record = row.record
            self._subject_rows[record.subject_id].append(row)
            if isinstance(record.object, EntityReference):
                self.incoming[(record.predicate_id, record.object.entity_id)].add(record.subject_id)
        self._proofs: dict[tuple[str, str], Support] = {}

    def incoming_ids(self, name: str, obj: str) -> tuple[str, ...]:
        return tuple(sorted(self.incoming.get((term(name), obj), ())))

    def citations(self, assertions: tuple[ClaimInput, ...]) -> tuple[EvidenceRef, ...]:
        result = []
        for item in assertions:
            claim = item.record
            for eid in claim.evidence_ids:
                row = self.sources.get(eid)
                if row is None:
                    continue
                evidence = row.evidence
                if (
                    evidence.kind != "observed"
                    or verify(evidence).integrity != "verified"
                    or source_key(evidence.record) != source_key(claim)
                ):
                    continue
                key = source_key(evidence.record)
                result.append(
                    EvidenceRef(
                        claim_id=claim.claim_id,
                        evidence_id=eid,
                        source_id=key[0],
                        source_record_id=key[1],
                        source_revision=key[2],
                        observed_at=row.source_times.modified_at or row.source_times.published_at,
                    )
                )
        return references(result)

    def rows(self, *subjects: str) -> tuple[ClaimInput, ...]:
        return tuple(
            row
            for subject in dict.fromkeys(subjects)
            for row in self._subject_rows.get(subject, ())
        )

    def proof(self, subject: str, name: str) -> Support:
        key = (subject, name)
        if key in self._proofs:
            return self._proofs[key]
        origins: list[EvidenceRef] = []
        derivations: list[str] = []
        for item in self.view.conclusions:
            if (
                item.status != "SUPPORTED"
                or item.fact.subject_id != subject
                or item.fact.predicate_id != term(name)
            ):
                continue
            graph = explain(self.view, item.conclusion_id, max_nodes=384)
            if graph.truncated or graph.status != "SUPPORTED":
                raise Incomplete("the necessary proof exceeded its explanation bounds")
            derivations.extend(row.derivation_id for row in graph.derivations)
            for atom in graph.bases:
                claims = tuple(
                    row
                    for row in self.facts.claims(
                        atom.fact.subject_id, atom.fact.predicate_id.removeprefix(NS)
                    )
                    if row.record.claim_id == atom.claim_id
                )
                citations = self.citations(claims)
                if not citations:
                    raise Incomplete("a proof premise lacks verified evidence")
                origins.extend(citations)
        result = Support(tuple(sorted(set(derivations))), references(origins))
        self._proofs[key] = result
        return result

    def identifiers(self, kind: str) -> tuple[str, ...]:
        return tuple(
            entity for entity in self.facts.select(kind) if self.facts.claims(entity, "identifier")
        )

    def require(self, kind: str, identifier: str) -> None:
        if identifier not in self.identifiers(kind):
            raise KeyError(identifier)

    def evidence_group(
        self,
        record: str,
        property_name: str,
        at: datetime,
    ) -> tuple[str, datetime, tuple[EvidenceRef, ...]] | None:
        claims = self.facts.claims(record, property_name)
        if not claims:
            return None
        grouped = self.rows(record)
        if len({source_key(row.record) for row in grouped}) != 1:
            raise Incomplete("scope and verdict must be attributed to one source revision")
        cited = self.citations(grouped)
        dates = [
            item.observed_at
            for item in cited
            if item.observed_at is not None and item.observed_at <= at
        ]
        if not dates:
            return None
        return self.facts.text(record, property_name), max(dates), cited


def _normalized_scope(frame: Frame, subject: str) -> tuple[str, str]:
    return (
        frame.facts.target(subject, "assessmentRelease"),
        frame.facts.text(subject, "assessmentConfiguration"),
    )


def opinion_conflict(frame: Frame, assessment: str) -> tuple[bool, tuple[EvidenceRef, ...]]:
    """Compare only latest independently attributed opinions on the same modeled scope."""
    at = frame.context.scope.valid_at
    release, configuration = _normalized_scope(frame, assessment)
    families: dict[str, list[tuple[str, datetime, tuple[EvidenceRef, ...]]]] = defaultdict(list)
    for row in frame.incoming_ids("statementForAssessment", assessment):
        facts = frame.facts
        if (facts.target(row, "statementRelease"), facts.text(row, "statementConfiguration")) != (
            release,
            configuration,
        ):
            continue
        group = frame.evidence_group(row, "statementVerdict", at)
        if group is not None and group[0] in {"affected", "not-affected"}:
            families[facts.text(row, "statementSourceFamily")].append(group)
    latest: dict[str, set[str]] = {}
    citations: list[EvidenceRef] = []
    for family, rows in families.items():
        recent = max(row[1] for row in rows)
        latest[family] = {value for value, stamp, _ in rows if stamp == recent}
        citations.extend(ref for _, stamp, refs in rows if stamp == recent for ref in refs)
    conflict = any(
        values == {"affected"} and any(other == {"not-affected"} for other in latest.values())
        for values in latest.values()
    )
    return conflict, references(citations)


def evaluate_assumption(
    frame: Frame,
    assessment: str,
    identifier: str,
    restored: frozenset[str],
    omitted_controls: frozenset[str] = frozenset(),
) -> Assumption:
    facts = frame.facts
    at = frame.context.scope.valid_at
    requirement = facts.target(identifier, "assumptionEvidenceRequirement")
    age = int(facts.text(requirement, "requirementMaxAgeDays"))
    minimum = int(facts.text(requirement, "requirementMinSourceFamilies"))
    if not 1 <= age <= 366 or not 1 <= minimum <= 8:
        raise Incomplete("control evidence requirements are outside the supported profile")
    release, configuration = _normalized_scope(frame, assessment)
    primary = facts.target(identifier, "assumptionControl")
    controls = {
        primary,
        *facts.links(identifier, "assumptionAlternativeControl"),
    } - omitted_controls
    valid: dict[str, dict[str, list[tuple[str, datetime]]]] = defaultdict(lambda: defaultdict(list))
    stale = False
    evidence = list(frame.citations(frame.rows(identifier, requirement)))
    for row in frame.incoming_ids("attestationForExposure", assessment):
        if facts.target(row, "attestationAddressesAssumption") != identifier:
            continue
        control = facts.target(row, "attestationControl")
        if (
            control not in controls
            or facts.text(row, "attestationMethod") != "scoped-functional-test"
            or facts.target(row, "attestationRelease") != release
            or facts.text(row, "attestationConfiguration") != configuration
        ):
            continue
        group = frame.evidence_group(row, "attestationVerdict", at)
        if group is None:
            continue
        verdict, observed, citations = group
        if verdict not in {"effective", "ineffective"}:
            continue
        evidence.extend(citations)
        if at - observed > timedelta(days=age):
            stale = True
            continue
        valid[control][facts.text(row, "attestationSourceFamily")].append((verdict, observed))
    supporting: set[str] = set()
    independent: set[str] = set()
    ineffective_or_conflicting: set[AssumptionState] = set()
    expiry: list[datetime] = []
    for control, families in sorted(valid.items()):
        effective: dict[str, datetime] = {}
        ineffective = set()
        for family, rows in families.items():
            latest = max(stamp for _, stamp in rows)
            verdicts = {verdict for verdict, stamp in rows if stamp == latest}
            if "effective" in verdicts:
                effective[family] = latest
            if "ineffective" in verdicts:
                ineffective.add(family)
        if effective and ineffective:
            ineffective_or_conflicting.add("CONFLICTING")
        elif ineffective:
            ineffective_or_conflicting.add("INEFFECTIVE")
        elif len(effective) >= minimum:
            supporting.add(control)
            independent.update(effective)
            expiry.append(
                sorted(effective.values(), reverse=True)[minimum - 1] + timedelta(days=age)
            )
    if identifier in restored and primary in controls:
        supporting.add(primary)
        independent.add("hypothetical-verified-action")
    state: AssumptionState
    if supporting:
        state = "SUPPORTED"
    elif "CONFLICTING" in ineffective_or_conflicting:
        state = "CONFLICTING"
    elif "INEFFECTIVE" in ineffective_or_conflicting:
        state = "INEFFECTIVE"
    else:
        state = "STALE" if stale else "MISSING"
    return Assumption(
        assumption_id=identifier,
        control_id=primary,
        state=state,
        independent_sources=tuple(sorted(independent)),
        supporting_controls=tuple(sorted(supporting)),
        support_expires_at=max(expiry, default=None),
        citations=references(evidence),
    )


def exposure(
    frame: Frame,
    assessment: str,
    assumptions: tuple[Assumption, ...],
) -> Exposure:
    facts = frame.facts
    release = frame.proof(assessment, "assessmentHasAffectedRelease")
    asset = frame.proof(assessment, "assessmentHasVerifiedAsset")
    conflict, statements = opinion_conflict(frame, assessment)
    status: ExposureState
    if conflict or any(item.state == "CONFLICTING" for item in assumptions):
        status, reason = "CONFLICTING_EVIDENCE", "material scoped evidence conflict"
    elif (
        not release.ids
        or not asset.ids
        or not facts.claims(assessment, "assessmentPrerequisite")
        or facts.text(assessment, "assessmentPrerequisite") != "known"
    ):
        status, reason = (
            "INSUFFICIENT_EVIDENCE",
            "missing version, verified asset relevance or modeled prerequisite",
        )
    elif assumptions and all(item.state == "SUPPORTED" for item in assumptions):
        status, reason = (
            "MITIGATED_UNDER_POLICY",
            "every required scoped control has sufficient evidence",
        )
    else:
        status, reason = (
            "POTENTIAL_EXPOSURE",
            "affected release and asset relevance are supported; control coverage is incomplete",
        )
    return Exposure(
        assessment_id=assessment,
        deployment_id=facts.target(assessment, "assessmentDeployment"),
        vulnerability_id=facts.target(assessment, "assessmentVulnerability"),
        release_id=facts.target(assessment, "assessmentRelease"),
        business_asset_id=facts.target(assessment, "assessmentAsset"),
        status=status,
        applicability_supported=bool(release.ids),
        asset_relevance_supported=bool(asset.ids),
        reasons=(reason,),
        proof_ids=tuple(sorted(set(release.ids + asset.ids))),
        citations=references(
            [
                *release.citations,
                *asset.citations,
                *statements,
                *frame.citations(frame.rows(assessment)),
                *(citation for item in assumptions for citation in item.citations),
            ]
        ),
    )


def decisions_for(frame: Frame, assessment: str) -> tuple[str, ...]:
    return frame.incoming_ids("decisionForAssessment", assessment)


def assess(frame: Frame, identifier: str) -> Decision:
    facts = frame.facts
    assessment = facts.target(identifier, "decisionForAssessment")
    required = facts.links(identifier, "decisionRequiresAssumption")
    assumptions = tuple(
        evaluate_assumption(frame, assessment, key, frozenset()) for key in required
    )
    result = exposure(frame, assessment, assumptions)
    at = frame.context.scope.valid_at
    made_at = _TIMESTAMP.validate_python(facts.text(identifier, "decisionMadeAt"))
    review_by = _TIMESTAMP.validate_python(facts.text(identifier, "decisionReviewBy"))
    if review_by <= made_at:
        raise Incomplete("decision review deadline must follow the decision instant")
    policy = facts.text(identifier, "decisionPolicy")
    ontology = facts.text(identifier, "decisionOntologyPin")
    pin = facts.text(identifier, "decisionRulePin")
    status: DecisionState
    if made_at > at or facts.text(result.business_asset_id, "assetCriticality") != "critical":
        status, reason = "OUT_OF_SCOPE", "decision or critical asset outside the selected scope"
    elif at >= review_by:
        status, reason = "EXPIRED", "the recorded review deadline has passed"
    elif (policy, ontology, pin) != (
        frame.context.policy,
        frame.context.ontology_fingerprint,
        frame.context.rule_pin.fingerprint,
    ):
        status, reason = (
            "REVIEW_REQUIRED",
            "recorded decision policy or proof pin differs from active assessment",
        )
    elif result.status == "CONFLICTING_EVIDENCE":
        status, reason = "CONFLICTING_EVIDENCE", result.reasons[0]
    elif result.status == "INSUFFICIENT_EVIDENCE":
        status, reason = "INSUFFICIENT_EVIDENCE", result.reasons[0]
    elif any(item.state == "INEFFECTIVE" for item in assumptions):
        status, reason = (
            "REVIEW_REQUIRED",
            "current scoped test invalidates a mandatory control assumption",
        )
    elif not assumptions or any(item.state != "SUPPORTED" for item in assumptions):
        status, reason = "INSUFFICIENT_EVIDENCE", "mandatory control evidence is missing or stale"
    else:
        status, reason = (
            "SUPPORTED_UNDER_POLICY",
            "every mandatory assumption is supported under the recorded policy",
        )
    return Decision(
        decision_id=identifier,
        revision=int(facts.text(identifier, "decisionRevision")),
        owner=facts.text(identifier, "decisionOwner"),
        made_at=made_at,
        review_by=review_by,
        residual_risk=facts.text(identifier, "decisionResidualRisk"),
        recorded_policy=policy,
        recorded_ontology_fingerprint=ontology,
        recorded_rule_fingerprint=pin,
        status=status,
        exposure=result,
        assumptions=assumptions,
        reasons=(reason,),
        citations=references([*result.citations, *frame.citations(frame.rows(identifier))]),
    )


def inputs(frame: Frame, decision: str) -> tuple[tuple[EvidenceRef, ...], tuple[str, ...]]:
    """Dependency signature includes currently absent supports through their typed scope."""
    facts = frame.facts
    assessment = facts.target(decision, "decisionForAssessment")
    assumptions = facts.links(decision, "decisionRequiresAssumption")
    release = frame.proof(assessment, "assessmentHasAffectedRelease")
    asset = frame.proof(assessment, "assessmentHasVerifiedAsset")
    rows = frame.rows(
        decision,
        assessment,
        facts.target(assessment, "assessmentAsset"),
        *assumptions,
        *(facts.target(a, "assumptionEvidenceRequirement") for a in assumptions),
        *frame.incoming_ids("attestationForExposure", assessment),
        *frame.incoming_ids("statementForAssessment", assessment),
    )
    return references([*frame.citations(rows), *release.citations, *asset.citations]), (
        *release.ids,
        *asset.ids,
    )


class Session:
    additional_application_types: frozenset[str] = frozenset()

    def __init__(self, store: TemporalStore, index: OntologyIndex) -> None:
        if index.fingerprint != FINGERPRINT:
            raise ValueError("VERITAS requires the approved ontology fingerprint")
        authority = object()
        self.store = store
        self.index = index
        self.rules = RuleRegistry(approval_token=authority)
        self.pin = self.rules.register(
            canonical_json(program(index)),
            index.ontology,
            approval_token=authority,
        )

    def temporal_query(self, valid_at: datetime, sequence: int | None) -> TemporalQuery:
        return query(valid_at, sequence)

    def frame(self, scope: Scope, view: ReasoningView | None = None) -> Frame:
        captured = self.store.reasoning_snapshot(
            self.temporal_query(scope.valid_at, scope.through_sequence)
        )
        if captured.knowledge.through_sequence != scope.through_sequence:
            raise Unavailable("the requested cutoff does not exist")
        if view is None:
            view = reference(prepare_snapshot(captured, self.rules, self.pin))
        return Frame(
            captured.knowledge,
            view,
            self.index,
            additional_application_types=self.additional_application_types,
        )

    def tracker(self, valid_at: datetime) -> "Tracker":
        return Tracker(self, valid_at)


class Tracker:
    """Reuse SYNAPSE maintenance and reevaluate only decisions with new dependencies."""

    def __init__(self, session: Session, valid_at: datetime) -> None:
        self.session = session
        self.valid_at = valid_at
        self.maintenance = Maintenance(
            session.store,
            session.temporal_query(valid_at, None),
            session.rules,
            session.pin,
        )
        self.prior: dict[str, tuple[tuple[tuple[EvidenceRef, ...], tuple[str, ...]], Decision]] = {}
        self.reassessed: tuple[str, ...] = ()

    def refresh(self) -> tuple[Frame, dict[str, Decision]]:
        view = self.maintenance.refresh()
        frame = self.session.frame(
            Scope(valid_at=self.valid_at, through_sequence=view.context.through_sequence),
            view,
        )
        updated = {}
        evaluated = []
        for identifier in frame.identifiers("RiskAcceptanceDecision"):
            signature = inputs(frame, identifier)
            previous = self.prior.get(identifier)
            if previous is None or previous[0] != signature:
                value = assess(frame, identifier)
                evaluated.append(identifier)
            else:
                value = previous[1]
            updated[identifier] = (signature, value)
        self.prior = updated
        self.reassessed = tuple(evaluated)
        return frame, {key: entry[1] for key, entry in updated.items()}


def change_report(
    session: Session,
    before: Scope,
    after: Scope,
    earlier: dict[str, Decision],
    later: dict[str, Decision],
) -> tuple[DecisionChange, ...]:
    diff = session.store.diff(
        query(before.valid_at, before.through_sequence),
        query(after.valid_at, after.through_sequence),
    )
    changes = []
    for key in sorted(earlier.keys() & later.keys()):
        old, new = earlier[key], later[key]
        if old == new:
            continue
        previous_rules = {a.assumption_id for a in old.assumptions if a.state == "SUPPORTED"}
        current_rules = {a.assumption_id for a in new.assumptions if a.state == "SUPPORTED"}
        affected = set(old.citations) ^ set(new.citations)
        claim_ids = {value.claim_id for value in affected}
        evidence_ids = {value.evidence_id for value in affected}
        touches = claim_ids | evidence_ids
        event_ids = tuple(
            row.event.event_id
            for row in diff.changes
            if touches.intersection((*row.event.affected_ids, *row.event.evidence_ids))
        )
        changes.append(
            DecisionChange(
                event_ids=event_ids,
                decision_id=key,
                previous_state=old.status,
                current_state=new.status,
                changed_evidence=tuple(sorted(evidence_ids)),
                invalidated_assumptions=tuple(sorted(previous_rules - current_rules)),
                remaining_source_families=tuple(
                    sorted(
                        {
                            family
                            for assumption in new.assumptions
                            if assumption.state == "SUPPORTED"
                            for family in assumption.independent_sources
                        }
                    )
                ),
                affected_business_assets=(new.exposure.business_asset_id,),
                review_action=(
                    "retain and review at the recorded deadline"
                    if new.status == "SUPPORTED_UNDER_POLICY"
                    else "send to the named risk owner"
                ),
                reasons=new.reasons,
                previous_citations=old.citations,
                current_citations=new.citations,
            )
        )
    return tuple(changes)


def for_assessment(frame: Frame, assessment: str) -> Exposure:
    required = {
        key
        for row in decisions_for(frame, assessment)
        for key in frame.facts.links(row, "decisionRequiresAssumption")
    }
    assumptions = tuple(
        evaluate_assumption(frame, assessment, key, frozenset()) for key in sorted(required)
    )
    return exposure(frame, assessment, assumptions)

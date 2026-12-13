"""Freeze, validate, compare and rank experimental ontology proposals."""

from dataclasses import dataclass
from hashlib import sha256

from aion.contracts import canonical_json
from aion.cortex.registry import OntologyIndex, compare, index_ontology
from aion.mnemosyne.contracts import TemporalQuery
from aion.mnemosyne.store import ReasoningSnapshot, TemporalStore
from aion.synapse.contracts import ReasoningView, Rule, RulePin, RuleSet
from aion.synapse.evaluator import Limits, prepare_snapshot, reference
from aion.synapse.registry import RuleRegistry

from .contracts import (
    AdaptationReport,
    AdaptationRequest,
    CandidateEvaluation,
    CandidateSet,
    GapAssessment,
    NegativeAssertion,
    Proposal,
    QualifiedMapping,
    Reinterpretation,
    Representation,
)
from .gaps import AssessmentPolicy, assess, fits, types_for
from .generation import (
    DeterministicProvider,
    GenerationContext,
    ProposalProvider,
    SearchLimits,
    candidate_id,
    normalized,
)
from .sandbox import Rows, SandboxError, added_counts, admit, apply, reinterpret, validate


@dataclass(frozen=True, slots=True)
class _Frozen:
    capture: ReasoningSnapshot
    ontology: OntologyIndex
    program: RuleSet
    proof: ReasoningView
    assessment: tuple[GapAssessment, ...]
    questions: tuple[GapAssessment, ...]
    reuse_observations: tuple[str, ...]
    reuse_questions: tuple[str, ...]
    negative: dict[str, tuple[str, ...]]
    blockers: tuple[str, ...]


def _proof_graph(view: ReasoningView) -> set[tuple[object, ...]]:
    bases = {
        item.premise_id: (
            item.claim_id,
            item.admission_event_id,
            item.status,
            item.applicability,
            tuple(canonical_json(origin) for origin in item.evidence),
        )
        for item in view.bases
    }
    facts = {item.conclusion_id: canonical_json(item.fact) for item in view.conclusions}
    return {
        (
            facts[item.conclusion_id],
            item.rule_id,
            item.rule_version,
            item.rule_provenance,
            item.grounding,
            item.qualification,
            tuple(canonical_json(binding) for binding in item.bindings),
            tuple(
                (
                    premise.kind,
                    bases[premise.reference_id]
                    if premise.kind == "base"
                    else facts[premise.reference_id],
                )
                for premise in item.premises
            ),
            item.direct_evidence_ids,
            tuple(sorted(facts[ref] for ref in item.cyclic_premise_ids)),
        )
        for item in view.derivations
    }


def _facts(view: ReasoningView) -> set[bytes]:
    return {canonical_json(item.fact) for item in view.conclusions if item.status == "SUPPORTED"}


def _negative(check: NegativeAssertion, scope: ReasoningSnapshot) -> tuple[str, ...]:
    decision = validate(scope, negative=check.claim)
    codes = tuple(sorted({item.code for item in decision.diagnostics}))
    return codes if decision.outcome == "REJECTED" and check.expected_code in codes else ()


def _reuses(
    gaps: tuple[GapAssessment, ...], captured: ReasoningSnapshot, ontology: OntologyIndex
) -> tuple[str, ...]:
    available = []
    for gap in gaps:
        if gap.state != "NO_GAP":
            continue
        mapping = next(
            item
            for item in gap.mappings
            if fits(gap.observation, item, ontology, types_for(captured))
        )
        try:
            admit(captured, ontology, (reinterpret(gap.observation, mapping, ontology, captured),))
        except SandboxError:
            continue
        available.append(gap.observation.observation_id)
    return tuple(sorted(available))


def _pin_program(
    captured: ReasoningSnapshot,
    original: RuleSet,
    limits: Limits,
    extra: tuple[Rule, ...] = (),
) -> ReasoningView:
    if {item.rule_id for item in extra} & {item.rule_id for item in original.rules}:
        raise SandboxError("supplemental rules cannot replace existing rule identities")
    authority = object()
    registry = RuleRegistry(approval_token=authority)
    program = RuleSet.model_validate(
        original.model_copy(
            update={
                "ontology_version": captured.ontology.definition.version,
                "ontology_fingerprint": captured.knowledge.ontologies[0].fingerprint,
                "rules": (*original.rules, *extra),
                "version": "sandbox:extended" if extra else original.version,
            }
        )
    )
    pin = registry.register(canonical_json(program), captured.ontology, approval_token=authority)
    return reference(prepare_snapshot(captured, registry, pin), limits)


def _freeze(
    captured: ReasoningSnapshot,
    registry: RuleRegistry,
    pin: RulePin,
    request: AdaptationRequest,
    policy: AssessmentPolicy,
    limits: Limits,
) -> _Frozen:
    ontology = index_ontology(captured.ontology)
    program = registry.resolve(pin)
    baseline = reference(prepare_snapshot(captured, registry, pin), limits)
    blockers = []
    if baseline.state != "COMPLETE":
        blockers.append("mandatory baseline reasoning incomplete")
    if validate(captured).outcome != "VALIDATED":
        blockers.append("existing corpus failed structural replay")
    negatives = {}
    for check in request.negative_assertions:
        negatives[check.check_id] = _negative(check, captured)
        if not negatives[check.check_id]:
            blockers.append(f"invalid baseline negative control: {check.check_id}")
    if any(canonical_json(check) in _facts(baseline) for check in request.unsupported_conclusions):
        blockers.append("baseline violates unsupported conclusion control")
    assessment = tuple(
        assess(
            obs,
            captured,
            ontology,
            policy,
            tuple(
                sorted(
                    q.question_id
                    for q in request.questions
                    if q.observation.semantic_key == obs.semantic_key
                )
            ),
        )
        for obs in request.observations
    )
    questions = tuple(
        assess(item.observation, captured, ontology, policy) for item in request.questions
    )
    return _Frozen(
        captured,
        ontology,
        program,
        baseline,
        assessment,
        questions,
        _reuses(assessment, captured, ontology),
        _reuses(questions, captured, ontology),
        negatives,
        tuple(blockers),
    )


def _rows(
    gaps: tuple[GapAssessment, ...],
    candidates: dict[str, Representation],
    scope: ReasoningSnapshot,
    index: OntologyIndex,
    *,
    questions: bool = False,
) -> tuple[Rows, ...]:
    eligible = (
        {"SUPPORTED_SCHEMA_GAP", "SUSPECTED_SCHEMA_GAP"} if questions else {"SUPPORTED_SCHEMA_GAP"}
    )
    entities = types_for(scope)
    return tuple(
        reinterpret(gap.observation, mapping, index, scope)
        for gap in sorted(gaps, key=lambda item: item.observation.observation_id)
        if gap.state in eligible
        and (mapping := candidates.get(gap.observation.semantic_key)) is not None
        and fits(gap.observation, mapping, index, entities)
    )


def _evaluate(
    frozen: _Frozen,
    request: AdaptationRequest,
    proposal: Proposal,
    limits: Limits,
    supplemental: tuple[Rule, ...],
) -> CandidateEvaluation:
    identity = candidate_id(frozen.ontology.fingerprint, proposal)
    blockers = list(frozen.blockers)
    scope = frozen.capture
    questions_by_observation = {
        q.observation.observation_id: q.question_id for q in request.questions
    }
    if not proposal.operations:
        if proposal.mappings:
            return CandidateEvaluation(
                candidate_id="INVALID_NO_CHANGE",
                proposal=proposal,
                gates_failed=("no-change proposal cannot install mappings",),
            )
        return CandidateEvaluation(
            candidate_id=identity,
            proposal=proposal,
            gates_failed=tuple(blockers),
            candidate_version=frozen.ontology.ontology.definition.version,
            candidate_fingerprint=frozen.ontology.fingerprint,
            observation_ids=frozen.reuse_observations,
            competency_ids=tuple(
                sorted(questions_by_observation[key] for key in frozen.reuse_questions)
            ),
            preserved_assertions=len(scope.all_claims),
            preserved_negative_assertions=sum(bool(n) for n in frozen.negative.values()),
            preserved_conclusions=len(_facts(frozen.proof)),
            proof_graph_preserved=not blockers,
            preserved_unsupported_conclusions=len(request.unsupported_conclusions)
            if not blockers
            else 0,
            candidate_rule_pin=frozen.proof.context.rule_pin,
        )
    if blockers:
        return CandidateEvaluation(
            candidate_id=identity, proposal=proposal, gates_failed=tuple(blockers)
        )
    try:
        ontology = apply(frozen.ontology, proposal, identity)
        mappings = {item.semantic_key: item.representation for item in proposal.mappings}
        approved = {
            item.observation.semantic_key
            for item in frozen.assessment
            if item.state == "SUPPORTED_SCHEMA_GAP"
        }
        if not mappings.keys() <= approved:
            raise SandboxError(
                "candidate tries to reinterpret an observation without a supported gap"
            )
        before_new = admit(scope, ontology, ())
        rows = _rows(frozen.assessment, mappings, scope, ontology)
        staged = admit(scope, ontology, rows)
    except (ValueError, RecursionError) as error:
        return CandidateEvaluation(
            candidate_id=identity, proposal=proposal, gates_failed=(str(error),)
        )
    delta = compare(frozen.ontology, ontology)
    negatives = sum(
        _negative(check, before_new) == frozen.negative[check.check_id]
        and _negative(check, staged) == frozen.negative[check.check_id]
        for check in request.negative_assertions
    )
    if negatives != len(request.negative_assertions):
        blockers.append("negative assertion regression")
    evaluated: ReasoningView | None = None
    try:
        evaluated = _pin_program(staged, frozen.program, limits)
    except ValueError as error:
        blockers.append(f"existing rule compatibility incomplete: {error}")
    if evaluated is None or evaluated.state != "COMPLETE":
        blockers.append("mandatory candidate reasoning incomplete")
    after_facts = (
        _facts(evaluated) if evaluated is not None and evaluated.state == "COMPLETE" else set()
    )
    base_facts = _facts(frozen.proof)
    lost = len(base_facts - after_facts)
    added = len(after_facts - base_facts)
    unchanged = (
        evaluated is not None
        and evaluated.state == "COMPLETE"
        and _proof_graph(evaluated) == _proof_graph(frozen.proof)
    )
    if lost or added or not unchanged:
        blockers.append("existing-rule conclusion or proof regression")
    negatives_reasoning = sum(
        canonical_json(case) not in after_facts for case in request.unsupported_conclusions
    )
    if negatives_reasoning != len(request.unsupported_conclusions):
        blockers.append("previously unsupported conclusion gained support")
    covered_questions = set(frozen.reuse_questions)
    for item in _rows(frozen.questions, mappings, scope, ontology, questions=True):
        try:
            admit(staged, ontology, (item,))
        except SandboxError:
            continue
        covered_questions.add(item.record.observation.observation_id)
    supplementary: ReasoningView | None = None
    if supplemental:
        try:
            supplementary = _pin_program(staged, frozen.program, limits, supplemental)
        except ValueError:
            supplementary = None
    extra_ok = supplementary is not None and supplementary.state == "COMPLETE"
    sidecars: tuple[Reinterpretation, ...] = tuple(row.record for row in rows)
    added_classes, added_properties = added_counts(ontology.ontology, frozen.ontology.ontology)
    provenance_count = sum(_preserves_source(row) for row in sidecars)
    if provenance_count != len(sidecars):
        blockers.append("candidate provenance did not preserve source data")
    return CandidateEvaluation(
        candidate_id=identity,
        proposal=proposal,
        candidate_version=ontology.ontology.definition.version,
        candidate_fingerprint=ontology.fingerprint,
        gates_failed=tuple(blockers),
        observation_ids=tuple(
            sorted(
                {*frozen.reuse_observations, *(row.observation.observation_id for row in sidecars)}
            )
        ),
        competency_ids=tuple(sorted(questions_by_observation[key] for key in covered_questions)),
        reinterpretations=sidecars,
        preserved_assertions=len(scope.all_claims),
        preserved_negative_assertions=negatives,
        preserved_unsupported_conclusions=negatives_reasoning,
        preserved_conclusions=len(base_facts & after_facts),
        unexpected_conclusions=added,
        lost_conclusions=lost,
        proof_graph_preserved=unchanged,
        added_definitions=delta.added,
        added_classes=added_classes,
        added_properties=added_properties,
        provenance_preserved=provenance_count,
        candidate_rule_pin=evaluated.context.rule_pin if evaluated is not None else None,
        supplemental_rule_ids=tuple(sorted(rule.rule_id for rule in supplemental)),
        supplemental_pin=supplementary.context.rule_pin if supplementary is not None else None,
        supplemental_new_conclusions=len(_facts(supplementary) - after_facts)
        if supplementary is not None and extra_ok
        else 0,
        supplemental_status="COMPLETE"
        if extra_ok
        else "INCOMPLETE"
        if supplemental
        else "NOT_REQUESTED",
    )


def _preserves_source(row: Reinterpretation) -> bool:
    original = row.observation
    return all(
        (
            claim.observation.record.source_id,
            claim.observation.record.source_record_id,
            claim.observation.record.source_fingerprint,
            claim.observation.record.evidence_ids,
            claim.observation.record.valid_time,
            claim.observation.record.transaction_time.recorded_at,
            claim.source_times,
            claim.validity,
            claim.observation.record.extraction_method,
        )
        == (
            original.source_id,
            original.source_record_id,
            original.source_fingerprint,
            original.evidence_ids,
            original.valid_time,
            original.recorded_at,
            original.source_times,
            original.validity,
            original.extraction_method,
        )
        for claim in row.claims
    )


def _rank(item: CandidateEvaluation) -> tuple[bool, int, int, int, int, int, str]:
    return (
        bool(item.gates_failed),
        -len(item.observation_ids),
        -len(item.competency_ids),
        len(item.added_definitions),
        len(item.proposal.operations),
        len(item.reinterpretations),
        item.candidate_id,
    )


def evaluate(
    store: TemporalStore,
    query: TemporalQuery,
    registry: RuleRegistry,
    pin: RulePin,
    data: str | bytes,
    *,
    policy: AssessmentPolicy = AssessmentPolicy(),
    provider: ProposalProvider | None = None,
    search: SearchLimits = SearchLimits(),
    reasoning: Limits = Limits(),
    supplemental_rules: tuple[tuple[str, tuple[Rule, ...]], ...] = (),
) -> AdaptationReport:
    request = AdaptationRequest.from_json(data)
    initial = store.reasoning_snapshot(query)
    pinned_query = initial.knowledge.query.model_copy(
        update={"through_sequence": initial.knowledge.through_sequence}
    )
    capture = store.reasoning_snapshot(pinned_query)
    event_fingerprint = sha256(store.export_log()).digest()
    frozen = _freeze(capture, registry, pin, request, policy, reasoning)
    baseline = _evaluate(frozen, request, Proposal(operations=()), reasoning, ())
    evaluated = [baseline]
    options = [baseline.proposal]
    incomplete = bool(frozen.blockers)
    duplicates = 0
    if not incomplete:
        selected = provider if provider is not None else DeterministicProvider(search)
        try:
            supplied = CandidateSet.from_json(
                selected.propose(
                    GenerationContext(
                        frozen.ontology,
                        tuple(sorted(types_for(capture).items())),
                        frozen.assessment,
                    )
                )
            )
            options = sorted(
                (normalized(proposal) for proposal in supplied.proposals), key=canonical_json
            )
            incomplete = supplied.incomplete or len(options) > search.max_candidates
            if incomplete:
                evaluated.append(
                    CandidateEvaluation(
                        candidate_id="SEARCH_INCOMPLETE",
                        proposal=baseline.proposal,
                        gates_failed=(supplied.reason or "candidate count exceeds budget",),
                    )
                )
        except (ValueError, TypeError, RecursionError, RuntimeError) as error:
            incomplete = True
            evaluated.append(
                CandidateEvaluation(
                    candidate_id="PROVIDER_REJECTED",
                    proposal=baseline.proposal,
                    gates_failed=(str(error) or "invalid provider output",),
                )
            )
    grouped: dict[str, Proposal] = {}
    supplementary = dict(supplemental_rules)
    for option in options[: search.max_candidates]:
        key = candidate_id(frozen.ontology.fingerprint, option)
        if key in grouped:
            duplicates += 1
            previous = grouped[key]
            mappings = set((*previous.mappings, *option.mappings))
            if len(mappings) > 32:
                incomplete = True
                evaluated.append(
                    CandidateEvaluation(
                        candidate_id=key,
                        proposal=previous,
                        gates_failed=("merged interpretation budget exceeded",),
                    )
                )
                continue
            grouped[key] = normalized(
                Proposal(
                    operations=previous.operations,
                    mappings=tuple(sorted(mappings, key=canonical_json)),
                )
            )
        else:
            grouped[key] = option
    for identity, proposal in grouped.items():
        if identity == "NO_CHANGE" and not proposal.mappings:
            continue
        if len(proposal.operations) > search.max_operations or (
            search.max_depth == 1
            and any(isinstance(item.representation, QualifiedMapping) for item in proposal.mappings)
        ):
            incomplete = True
            evaluated.append(
                CandidateEvaluation(
                    candidate_id=identity,
                    proposal=proposal,
                    gates_failed=("candidate operation or depth budget exceeded",),
                )
            )
            continue
        row = _evaluate(frozen, request, proposal, reasoning, supplementary.get(identity, ()))
        incomplete |= any(
            "reasoning incomplete" in gate or "compatibility incomplete" in gate
            for gate in row.gates_failed
        )
        evaluated.append(row)

    latest = store.reasoning_snapshot(pinned_query)
    replayed = reference(prepare_snapshot(latest, registry, pin), reasoning)
    isolated = (
        latest == capture
        and replayed == frozen.proof
        and registry.resolve(pin) == frozen.program
        and sha256(store.export_log()).digest() == event_fingerprint
    )
    ranked = tuple(sorted(evaluated, key=_rank))
    winner = ranked[0]
    improves = (len(winner.observation_ids), len(winner.competency_ids)) > (
        len(baseline.observation_ids),
        len(baseline.competency_ids),
    )
    recommend = (
        winner.candidate_id
        if isolated and not incomplete and not winner.gates_failed and improves
        else "NO_CHANGE"
    )
    selected_eval = winner if recommend != "NO_CHANGE" else baseline
    report = AdaptationReport(
        schema_version="5.0",
        base_version=frozen.ontology.ontology.definition.version,
        base_fingerprint=frozen.ontology.fingerprint,
        snapshot_fingerprint=capture.knowledge.fingerprint,
        through_sequence=capture.knowledge.through_sequence,
        query=pinned_query,
        original_rule_pin=pin,
        assessments=frozen.assessment,
        ranked=ranked,
        recommendation=recommend,
        isolated=isolated,
        incomplete=incomplete or not isolated,
        redundant_candidates=duplicates,
        unresolved_observations=tuple(
            sorted(
                {item.observation_id for item in request.observations}
                - set(selected_eval.observation_ids)
            )
        ),
    )
    if len(canonical_json(report)) <= AdaptationReport.max_wire_bytes:
        return report
    exhausted = CandidateEvaluation(
        candidate_id="REPORT_INCOMPLETE",
        proposal=baseline.proposal,
        gates_failed=("report byte budget exceeded",),
    )
    return report.model_copy(
        update={
            "ranked": (baseline, exhausted),
            "recommendation": "NO_CHANGE",
            "incomplete": True,
            "unresolved_observations": tuple(
                sorted(
                    {item.observation_id for item in request.observations}
                    - set(baseline.observation_ids)
                )
            ),
        }
    )

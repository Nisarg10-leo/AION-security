"""Shared rule matching, proof normalization, and independent closure strategies."""

from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from hashlib import sha256
from itertools import product
from typing import Literal

from aion.contracts import canonical_json
from aion.contracts.knowledge import EntityReference
from aion.cortex.provenance import source_key
from aion.cortex.registry import index_ontology
from aion.mnemosyne.contracts import TemporalQuery
from aion.mnemosyne.store import ReasoningSnapshot, TemporalStore

from .contracts import (
    BaseAssertion,
    Binding,
    Conclusion,
    Constant,
    Derivation,
    EvidenceOrigin,
    Fact,
    Premise,
    ReasoningContext,
    ReasoningView,
    Rule,
    RulePin,
    RuleSet,
    Variable,
)
from .registry import ReasoningError, RuleRegistry

Trust = Literal["accepted_only", "accepted_and_reported"]

LIMITATIONS = (
    "Logical support under the pinned rule set; external truth and source independence are unassessed.",
    "Rule approval history is not modeled; results are reconstructions under the explicit pin.",
)
KNOWLEDGE_ONLY = "With no valid instant this view reasons over recorded assertions; temporal co-applicability is unassessed."


class Exhausted(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class Limits:
    max_steps: int = 200_000
    max_facts: int = 2048
    max_justifications: int = 4096

    def __post_init__(self) -> None:
        if min(self.max_steps, self.max_facts, self.max_justifications) <= 0:
            raise ValueError("reasoning limits must be positive")


@dataclass(slots=True)
class Meter:
    limits: Limits
    steps: int = 0

    def step(self) -> None:
        self.steps += 1
        if self.steps > self.limits.max_steps:
            raise Exhausted("inference step budget exceeded")

    def facts(self, count: int) -> None:
        if count > self.limits.max_facts:
            raise Exhausted("ground fact budget exceeded")

    def justifications(self, count: int) -> None:
        if count > self.limits.max_justifications:
            raise Exhausted("justification budget exceeded")


@dataclass(frozen=True, slots=True)
class Evaluation:
    context: ReasoningContext
    program: RuleSet
    bases: tuple[BaseAssertion, ...]
    entity_types: dict[str, frozenset[str]]

    def fact_id(self, fact: Fact) -> str:
        return _identity(
            "fact",
            self.context.domain_id,
            self.context.ontology_fingerprint,
            fact.model_dump_json(),
        )


def _identity(prefix: str, *parts: str) -> str:
    return prefix + ":" + sha256("\n".join(parts).encode()).hexdigest()


def prepare(
    store: TemporalStore,
    query: TemporalQuery,
    registry: RuleRegistry,
    pin: RulePin,
    trust: Trust = "accepted_and_reported",
) -> Evaluation:
    return prepare_snapshot(store.reasoning_snapshot(query), registry, pin, trust)


def prepare_snapshot(
    captured: ReasoningSnapshot,
    registry: RuleRegistry,
    pin: RulePin,
    trust: Trust = "accepted_and_reported",
) -> Evaluation:
    """Bind an explicit snapshot supplied by trusted history or sandbox composition."""
    program = registry.resolve(pin)
    snapshot = captured.knowledge
    query = snapshot.query
    index = index_ontology(captured.ontology)
    if (program.domain_id, program.ontology_version, program.ontology_fingerprint) != (
        snapshot.domain_id,
        query.ontology_version,
        index.fingerprint,
    ):
        raise ReasoningError(
            "approved rule set is incompatible with the selected domain or ontology"
        )
    context = ReasoningContext(
        domain_id=snapshot.domain_id,
        ontology_version=program.ontology_version,
        ontology_fingerprint=index.fingerprint,
        snapshot_fingerprint=snapshot.fingerprint,
        through_sequence=snapshot.through_sequence,
        query=snapshot.query,
        rule_pin=pin,
        trust=trust,
    )
    entity_types = {
        row.entity.record.entity_id: index.types_of(
            (row.entity.record.type_id, *row.entity.additional_types)
        )
        for row in snapshot.entities
    }
    evidence = {}
    for row in snapshot.evidence:
        record = row.evidence.record
        origin = source_key(record)
        evidence[record.evidence_id] = EvidenceOrigin(
            evidence_id=record.evidence_id,
            source_id=origin[0],
            source_record_id=origin[1],
            revision=origin[2],
        )
    events = dict(captured.claim_events)
    bases = []
    for claim in snapshot.claims:
        status = claim.epistemic_status
        if status != "accepted" and (status != "reported" or trust == "accepted_only"):
            continue
        claim_record = claim.claim.observation.record
        if (
            any(evidence_id not in evidence for evidence_id in claim_record.evidence_ids)
            or claim_record.claim_id not in events
        ):
            raise ReasoningError("snapshot has unresolved committed dependencies")
        applicability: Literal["definite", "possible", "knowledge_only"] = "knowledge_only"
        if snapshot.query.valid_at is not None:
            applicability = "possible" if claim.remaining is None else "definite"
        event_id = events[claim_record.claim_id]
        bases.append(
            BaseAssertion(
                premise_id=_identity("base", snapshot.domain_id, index.fingerprint, event_id),
                claim_id=claim_record.claim_id,
                admission_event_id=event_id,
                fact=Fact(
                    predicate_id=claim_record.predicate_id,
                    subject_id=claim_record.subject_id,
                    object=claim_record.object,
                ),
                status=status,
                applicability=applicability,
                evidence=tuple(evidence[i] for i in claim_record.evidence_ids),
            )
        )
    return Evaluation(
        context, program, tuple(sorted(bases, key=lambda row: row.premise_id)), entity_types
    )


@dataclass(frozen=True, slots=True)
class Firing:
    rule: Rule
    head: Fact
    premises: tuple[Fact, ...]
    bindings: tuple[Binding, ...]


@dataclass(slots=True)
class Facts:
    rows: dict[str, set[Fact]] = field(default_factory=lambda: defaultdict(set))
    count: int = 0

    def add(self, fact: Fact, meter: Meter) -> bool:
        bucket = self.rows[fact.predicate_id]
        if fact in bucket:
            return False
        meter.facts(self.count + 1)
        bucket.add(fact)
        self.count += 1
        return True


def _firings(rule: Rule, facts: Facts, evaluation: Evaluation, meter: Meter) -> Iterator[Firing]:
    meter.step()
    declarations = {v.name: v.type_id for v in rule.variables}
    rows = [
        tuple(sorted(facts.rows.get(atom.predicate_id, ()), key=lambda f: f.model_dump_json()))
        for atom in rule.body
    ]
    if not all(rows):
        return

    def bind(term: Variable | Constant, value: Constant, env: dict[str, Constant]) -> bool:
        if not isinstance(term, Variable):
            return term == value
        if term.name in env:
            return env[term.name] == value
        required = declarations[term.name]
        if isinstance(value, EntityReference):
            allowed = required in evaluation.entity_types.get(value.entity_id, ())
        else:
            allowed = required == value.datatype
        if allowed:
            env[term.name] = value
        return allowed

    def join(
        position: int, env: dict[str, Constant], matched: tuple[Fact, ...]
    ) -> Iterator[Firing]:
        if position == len(rule.body):
            subject = env[rule.head.subject.name]
            if not isinstance(subject, EntityReference):
                raise ReasoningError("validated rule produced a non-entity subject")
            obj = rule.head.object
            yield Firing(
                rule,
                Fact(
                    predicate_id=rule.head.predicate_id,
                    subject_id=subject.entity_id,
                    object=env[obj.name] if isinstance(obj, Variable) else obj,
                ),
                matched,
                tuple(Binding(name=key, value=env[key]) for key in sorted(env)),
            )
            return
        atom = rule.body[position]
        for fact in rows[position]:
            meter.step()
            local = env.copy()
            if bind(
                atom.subject, EntityReference(kind="entity", entity_id=fact.subject_id), local
            ) and bind(atom.object, fact.object, local):
                yield from join(position + 1, local, (*matched, fact))

    yield from join(0, {}, ())


def _seed(bases: tuple[BaseAssertion, ...], meter: Meter) -> Facts:
    result = Facts()
    for base in bases:
        meter.step()
        result.add(base.fact, meter)
    return result


def reference_closure(
    rules: tuple[Rule, ...], bases: tuple[BaseAssertion, ...], evaluation: Evaluation, meter: Meter
) -> Facts:
    """Synchronous whole-program rounds. Independent of partitioning and maintenance."""
    facts = _seed(bases, meter)
    while True:
        produced: set[Fact] = set()
        for rule in rules:
            for firing in _firings(rule, facts, evaluation, meter):
                if firing.head not in facts.rows.get(firing.head.predicate_id, ()):
                    produced.add(firing.head)
                    meter.facts(facts.count + len(produced))
        if not produced:
            return facts
        for fact in sorted(produced, key=lambda f: f.model_dump_json()):
            facts.add(fact, meter)


def scheduled_closure(
    rules: tuple[Rule, ...], bases: tuple[BaseAssertion, ...], evaluation: Evaluation, meter: Meter
) -> Facts:
    """Rule worklist over one affected predicate component, seeded from base claims."""
    facts = _seed(bases, meter)
    pending = deque(range(len(rules)))
    scheduled = set(pending)
    dependents: dict[str, set[int]] = defaultdict(set)
    for i, rule in enumerate(rules):
        for atom in rule.body:
            dependents[atom.predicate_id].add(i)
    while pending:
        i = pending.popleft()
        scheduled.remove(i)
        for firing in _firings(rules[i], facts, evaluation, meter):
            if facts.add(firing.head, meter):
                for j in sorted(dependents[firing.head.predicate_id] - scheduled):
                    scheduled.add(j)
                    pending.append(j)
    return facts


@dataclass(frozen=True, slots=True)
class Supported:
    conclusions: tuple[Conclusion, ...]
    derivations: tuple[Derivation, ...]
    fact_count: int


def normalize(
    rules: tuple[Rule, ...],
    bases: tuple[BaseAssertion, ...],
    evaluation: Evaluation,
    facts: Facts,
    meter: Meter,
) -> Supported:
    base_paths: dict[Fact, list[BaseAssertion]] = defaultdict(list)
    for base in bases:
        base_paths[base.fact].append(base)
    grounded = []
    heads = set()
    for rule in rules:
        for firing in _firings(rule, facts, evaluation, meter):
            grounded.append(firing)
            heads.add(firing.head)
            meter.justifications(len(grounded))
    levels = {fact: 0 for fact in base_paths}
    strict = {base.fact for base in bases if _strict(base)}
    changed = True
    while changed:
        changed = False
        for firing in grounded:
            meter.step()
            if all(fact in levels for fact in firing.premises):
                level = 1 + max(levels[fact] for fact in firing.premises)
                if firing.head not in levels or level < levels[firing.head]:
                    levels[firing.head] = level
                    changed = True
            if firing.head not in strict and all(fact in strict for fact in firing.premises):
                strict.add(firing.head)
                changed = True

    head_levels: dict[Fact, int] = {}
    strict_heads: set[Fact] = set()
    for firing in grounded:
        meter.step()
        level = 1 + max(levels[fact] for fact in firing.premises)
        head_levels[firing.head] = min(head_levels.get(firing.head, level), level)
        if all(fact in strict for fact in firing.premises):
            strict_heads.add(firing.head)

    ids = {fact: evaluation.fact_id(fact) for fact in heads}
    justifications: dict[str, Derivation] = {}
    per_head: dict[Fact, list[str]] = defaultdict(list)
    for firing in grounded:
        refs = [
            [(Premise(kind="base", reference_id=row.premise_id), row) for row in base_paths[fact]]
            + (
                [(Premise(kind="conclusion", reference_id=ids[fact]), None)]
                if fact in heads
                else []
            )
            for fact in firing.premises
        ]
        for alternatives in product(*refs):
            meter.step()
            premises = tuple(ref for ref, _ in alternatives)
            rule = firing.rule
            conclusion_id = ids[firing.head]
            key = _identity(
                "why",
                conclusion_id,
                rule.rule_id,
                rule.version,
                *(item.model_dump_json() for item in firing.bindings),
                *(item.model_dump_json() for item in premises),
            )
            if key in justifications:
                continue
            direct = tuple(
                sorted(
                    {
                        item.evidence_id
                        for _, base in alternatives
                        if base is not None
                        for item in base.evidence
                    }
                )
            )
            rank_decreasing = all(
                base is not None or head_levels[fact] < head_levels[firing.head]
                for fact, (_, base) in zip(firing.premises, alternatives, strict=True)
            )
            qualified = all(
                _strict(base) if base is not None else fact in strict_heads
                for fact, (_, base) in zip(firing.premises, alternatives, strict=True)
            )
            meter.justifications(len(justifications) + 1)
            justifications[key] = Derivation(
                derivation_id=key,
                conclusion_id=conclusion_id,
                rule_id=rule.rule_id,
                rule_version=rule.version,
                rule_provenance=rule.provenance,
                premises=premises,
                bindings=firing.bindings,
                direct_evidence_ids=direct,
                grounding="rank_decreasing" if rank_decreasing else "recursive_or_nonminimal",
                qualification="accepted_definite_path" if qualified else "policy_qualified",
            )
            per_head[firing.head].append(key)
    parts = _cyclic_components(justifications.values(), meter)
    for key, derivation in justifications.items():
        component = parts[derivation.conclusion_id]
        cycles = tuple(
            sorted(
                {
                    ref.reference_id
                    for ref in derivation.premises
                    if ref.kind == "conclusion" and parts[ref.reference_id] == component
                }
            )
        )
        if cycles:
            justifications[key] = derivation.model_copy(update={"cyclic_premise_ids": cycles})
    conclusions = tuple(
        Conclusion(
            conclusion_id=ids[fact],
            fact=fact,
            status="SUPPORTED",
            justification_ids=tuple(sorted(ders)),
            qualification="accepted_definite_path"
            if any(justifications[key].qualification == "accepted_definite_path" for key in ders)
            else "policy_qualified",
        )
        for fact, ders in sorted(per_head.items(), key=lambda item: ids[item[0]])
    )
    return Supported(
        conclusions, tuple(justifications[key] for key in sorted(justifications)), facts.count
    )


def _cyclic_components(derivations: Iterable[Derivation], meter: Meter) -> dict[str, str]:
    """Iterative strongly connected components of the derived-premise graph."""
    forward: dict[str, set[str]] = defaultdict(set)
    reverse: dict[str, set[str]] = defaultdict(set)
    for der in derivations:
        origin = der.conclusion_id
        forward[origin]
        for ref in der.premises:
            if ref.kind == "conclusion":
                forward[origin].add(ref.reference_id)
                reverse[ref.reference_id].add(origin)
    visited: set[str] = set()
    finished = []
    for root in sorted(forward):
        if root in visited:
            continue
        visited.add(root)
        stack = [(root, iter(sorted(forward[root])))]
        while stack:
            meter.step()
            node, children = stack[-1]
            child = next(children, None)
            if child is None:
                finished.append(node)
                stack.pop()
            elif child not in visited:
                visited.add(child)
                stack.append((child, iter(sorted(forward[child]))))
    parts: dict[str, str] = {}
    for root in reversed(finished):
        if root in parts:
            continue
        parts[root] = root
        pending = [root]
        while pending:
            meter.step()
            for child in sorted(reverse[pending.pop()]):
                if child not in parts:
                    parts[child] = root
                    pending.append(child)
    return parts


def _strict(base: BaseAssertion) -> bool:
    return base.status == "accepted" and base.applicability == "definite"


def active_rules(program: RuleSet) -> tuple[Rule, ...]:
    disabled = set(program.disabled_rule_ids)
    return tuple(
        sorted(
            (rule for rule in program.rules if rule.rule_id not in disabled),
            key=lambda item: item.rule_id,
        )
    )


def limitations(evaluation: Evaluation) -> tuple[str, ...]:
    return LIMITATIONS + ((KNOWLEDGE_ONLY,) if evaluation.context.query.valid_at is None else ())


def result(evaluation: Evaluation, supported: Iterable[Supported]) -> ReasoningView:
    components = tuple(supported)
    return ReasoningView(
        schema_version="4.0",
        state="COMPLETE",
        context=evaluation.context,
        bases=evaluation.bases,
        conclusions=tuple(
            sorted(
                (c for item in components for c in item.conclusions), key=lambda c: c.conclusion_id
            )
        ),
        derivations=tuple(
            sorted(
                (d for item in components for d in item.derivations), key=lambda d: d.derivation_id
            )
        ),
        limitations=limitations(evaluation),
    )


def incomplete(evaluation: Evaluation, error: Exhausted) -> ReasoningView:
    return ReasoningView(
        schema_version="4.0",
        state="EVALUATION_INCOMPLETE",
        context=evaluation.context,
        limitations=(*limitations(evaluation), str(error)),
    )


def check_view_size(view: ReasoningView) -> ReasoningView:
    if len(canonical_json(view)) > ReasoningView.max_wire_bytes:
        raise Exhausted("reasoning output byte budget exceeded")
    return view


def reference(evaluation: Evaluation, limits: Limits = Limits()) -> ReasoningView:
    meter = Meter(limits)
    try:
        rules = active_rules(evaluation.program)
        facts = reference_closure(rules, evaluation.bases, evaluation, meter)
        return check_view_size(
            result(evaluation, (normalize(rules, evaluation.bases, evaluation, facts, meter),))
        )
    except Exhausted as error:
        return incomplete(evaluation, error)

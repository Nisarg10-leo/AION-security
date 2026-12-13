"""Conservative affected-component recomputation with atomic publication."""

from collections import defaultdict
from dataclasses import dataclass
from threading import Lock

from aion.mnemosyne.contracts import TemporalQuery
from aion.mnemosyne.store import TemporalStore

from .contracts import (
    BaseAssertion,
    Conclusion,
    Derivation,
    Invalidated,
    ReasoningContext,
    ReasoningView,
    Rule,
    RulePin,
)
from .evaluator import (
    Evaluation,
    Exhausted,
    Limits,
    Meter,
    Supported,
    Trust,
    active_rules,
    check_view_size,
    incomplete,
    limitations,
    normalize,
    prepare,
    result,
    scheduled_closure,
)
from .registry import ReasoningError, RuleRegistry


@dataclass(frozen=True, slots=True)
class _Component:
    rules: tuple[Rule, ...]
    bases: tuple[BaseAssertion, ...]
    supported: Supported


def _partitions(evaluation: Evaluation) -> tuple[tuple[str, ...], ...]:
    # Use disabled rules too, so removing one rule does not repartition unrelated work.
    adjacent: dict[str, set[str]] = defaultdict(set)
    for base in evaluation.bases:
        adjacent[base.fact.predicate_id]
    for rule in evaluation.program.rules:
        head = rule.head.predicate_id
        for atom in rule.body:
            adjacent[head].add(atom.predicate_id)
            adjacent[atom.predicate_id].add(head)
    visited: set[str] = set()
    parts = []
    for predicate in sorted(adjacent):
        if predicate in visited:
            continue
        pending = [predicate]
        group = {predicate}
        while pending:
            added = adjacent[pending.pop()] - group
            group.update(added)
            pending.extend(added)
        visited.update(group)
        parts.append(tuple(sorted(group)))
    return tuple(parts)


def _maintained(
    evaluation: Evaluation,
    prior: dict[tuple[str, ...], _Component],
    limits: Limits,
) -> tuple[ReasoningView, dict[tuple[str, ...], _Component]]:
    meter = Meter(limits)
    active = active_rules(evaluation.program)
    components = {}
    reused = 0
    fact_count = 0
    derivation_count = 0
    for part in _partitions(evaluation):
        rules = tuple(rule for rule in active if rule.head.predicate_id in part)
        bases = tuple(base for base in evaluation.bases if base.fact.predicate_id in part)
        cached = prior.get(part)
        if cached is not None and cached.rules == rules and cached.bases == bases:
            component = cached
            reused += 1
        else:
            facts = scheduled_closure(rules, bases, evaluation, meter)
            component = _Component(rules, bases, normalize(rules, bases, evaluation, facts, meter))
        components[part] = component
        fact_count += component.supported.fact_count
        derivation_count += len(component.supported.derivations)
        meter.facts(fact_count)
        meter.justifications(derivation_count)
    complete = result(evaluation, (component.supported for component in components.values()))
    return complete.model_copy(
        update={
            "evaluated_components": len(components) - reused,
            "reused_components": reused,
        }
    ), components


class Maintenance:
    """One current query scope; historical evaluation is done through the reference API."""

    def __init__(
        self,
        store: TemporalStore,
        query: TemporalQuery,
        registry: RuleRegistry,
        pin: RulePin,
        *,
        trust: Trust = "accepted_and_reported",
    ) -> None:
        query = TemporalQuery.model_validate(query)
        if query.known_at is not None or query.through_sequence is not None:
            raise ReasoningError(
                "maintenance scope must select current knowledge; use reference for historical queries"
            )
        self._store = store
        self._query = query
        self._registry = registry
        self._pin = pin
        self._trust = trust
        self._components: dict[tuple[str, ...], _Component] = {}
        self._previous: ReasoningView | None = None
        self._current: ReasoningView | None = None
        self._retired: dict[str, Invalidated] = {}
        self._lock = Lock()

    def refresh(self, *, pin: RulePin | None = None, limits: Limits = Limits()) -> ReasoningView:
        with self._lock:
            chosen = self._pin if pin is None else pin
            evaluation = prepare(self._store, self._query, self._registry, chosen, self._trust)
            try:
                view, components = _maintained(evaluation, self._components, limits)
                view, retired = self._changes(view, active_rules(evaluation.program))
                check_view_size(view)
            except Exhausted as error:
                self._pin = chosen
                self._current = incomplete(evaluation, error)
                return self._current
            self._pin = chosen
            self._components = components
            self._retired = retired
            self._previous = self._current = view
            return view

    def current(self) -> ReasoningView:
        """Check against a newly captured current context before exposing published support."""
        with self._lock:
            evaluation = prepare(self._store, self._query, self._registry, self._pin, self._trust)
            if self._current is None or self._current.context != evaluation.context:
                return ReasoningView(
                    schema_version="4.0",
                    state="STALE",
                    context=evaluation.context,
                    limitations=(
                        *limitations(evaluation),
                        "Refresh required for the selected knowledge and rule pin.",
                    ),
                )
            return self._current

    def _changes(
        self, now: ReasoningView, rules: tuple[Rule, ...]
    ) -> tuple[ReasoningView, dict[str, Invalidated]]:
        old = self._previous
        enabled = {(rule.rule_id, rule.version) for rule in rules}
        active_bases = {base.premise_id for base in now.bases}
        active_conclusions = {item.conclusion_id: item for item in now.conclusions}
        active_derivations = {item.derivation_id: item for item in now.derivations}
        old_status = {item.conclusion_id: item for item in old.conclusions} if old else {}
        old_derivations = {item.derivation_id: item for item in old.derivations} if old else {}
        catalog = dict(active_conclusions)
        for key in old_status.keys() - catalog.keys():
            catalog[key] = old_status[key].model_copy(
                update={
                    "status": "UNSUPPORTED",
                    "justification_ids": (),
                    "qualification": None,
                }
            )
        retired = {
            key: item for key, item in self._retired.items() if key not in active_derivations
        }
        for key in old_derivations.keys() - active_derivations.keys():
            der = old_derivations[key]
            retired[key] = _lost(der, active_bases, active_conclusions, enabled, now.context)
        changed = {key for key, new in catalog.items() if old_status.get(key) != new}
        for key in old_derivations.keys() | active_derivations.keys():
            previous, present = old_derivations.get(key), active_derivations.get(key)
            if previous != present:
                item = present or previous
                if item is not None:
                    changed.add(item.conclusion_id)
        if len(retired) + len(catalog) > 16384:
            raise Exhausted("maintenance history budget exceeded")
        return now.model_copy(
            update={
                "conclusions": tuple(catalog[key] for key in sorted(catalog)),
                "invalidated": tuple(retired[key] for key in sorted(retired)),
                "affected_conclusion_ids": tuple(sorted(changed)),
            }
        ), retired


def _lost(
    derivation: Derivation,
    active_bases: set[str],
    active: dict[str, Conclusion],
    enabled: set[tuple[str, str]],
    context: ReasoningContext,
) -> Invalidated:
    return Invalidated(
        at_sequence=context.through_sequence,
        rule_pin=context.rule_pin,
        derivation_id=derivation.derivation_id,
        conclusion_id=derivation.conclusion_id,
        unavailable_premise_ids=tuple(
            sorted(
                {
                    ref.reference_id
                    for ref in derivation.premises
                    if (
                        ref.reference_id not in active_bases
                        if ref.kind == "base"
                        else ref.reference_id not in active
                    )
                }
            )
        ),
        rule_unavailable=(derivation.rule_id, derivation.rule_version) not in enabled,
    )

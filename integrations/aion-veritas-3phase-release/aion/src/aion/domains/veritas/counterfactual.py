"""Exhaustive, read-only search over supplied and evidenced defensive alternatives."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from itertools import combinations

from .contracts import Alternative, Assumption, Counterfactual, EvidenceRef, Exposure, Options
from .engine import Frame, decisions_for, evaluate_assumption, exposure, for_assessment, references


class DuplicateScope(ValueError):
    """Several requested IDs resolved to the same exposure scope."""


@dataclass(frozen=True, slots=True)
class Effect:
    removes: tuple[str, ...]
    restores: tuple[tuple[str, str], ...]
    citations: tuple[EvidenceRef, ...]

    @property
    def evidenced(self) -> bool:
        return bool(self.removes or self.restores)


def _replacement_matches(frame: Frame, assessment: str, replacement: str) -> bool:
    facts = frame.facts
    original = facts.target(assessment, "assessmentRelease")
    package = facts.target(original, "versionOfPackage")
    if facts.target(replacement, "versionOfPackage") != package:
        return False
    vulnerability = facts.target(assessment, "assessmentVulnerability")
    owned: list[str] = []
    for advisory in frame.incoming_ids("advisoryDescribesVulnerability", vulnerability):
        for rev in frame.incoming_ids("revisionOfAdvisory", advisory):
            owned.extend(
                affected
                for affected in facts.links(rev, "advisoryDefinesAffectedRange")
                if facts.target(affected, "affectedRangeTargetsPackage") == package
            )
    return bool(owned) and all(
        facts.applicability(affected, replacement).outcome == "NO_MATCH" for affected in owned
    )


def proven_effect(frame: Frame, name: str, requested: set[str]) -> Effect:
    facts = frame.facts
    frame.require("RemediationOption", name)
    cited = frame.citations(frame.rows(name))
    at = frame.context.scope.valid_at
    if not cited or not all(
        row.observed_at is not None and timedelta(0) <= at - row.observed_at <= timedelta(days=10)
        for row in cited
    ):
        return Effect((), (), cited)
    effect = facts.text(name, "optionEffect")
    configuration = facts.text(name, "optionConfiguration")
    targets = {
        item
        for item in facts.links(name, "optionAddresses")
        if item in requested and facts.text(item, "assessmentConfiguration") == configuration
    }
    if effect == "remove-modeled-finding":
        release = facts.target(name, "optionReplacementRelease")
        removes = tuple(sorted(t for t in targets if _replacement_matches(frame, t, release)))
        evidence = list(cited)
        for target in removes:
            # Existing exposure proofs identify the eligible advisory sources. The hypothetical
            # version's own source and active range bounds are also retained.
            evidence.extend(frame.proof(target, "assessmentHasAffectedRelease").citations)
            evidence.extend(frame.citations(frame.rows(release)))
        return Effect(removes, (), references(evidence))
    if effect == "restore-control":
        assumption = facts.target(name, "optionRestoresAssumption")
        release = facts.target(name, "optionOriginalRelease")
        requirement = facts.target(assumption, "assumptionEvidenceRequirement")
        if int(facts.text(requirement, "requirementMinSourceFamilies")) != 1:
            return Effect((), (), cited)
        restores = tuple(
            sorted(
                (target, assumption)
                for target in targets
                if facts.target(target, "assessmentRelease") == release
                and any(
                    assumption in facts.links(dec, "decisionRequiresAssumption")
                    for dec in decisions_for(frame, target)
                )
            )
        )
        return Effect((), restores, cited)
    return Effect((), (), cited)


def simulate_controls(
    frame: Frame,
    assessment: str,
    required: tuple[str, ...],
    *,
    restored: frozenset[str] = frozenset(),
    omitted: frozenset[str] = frozenset(),
) -> tuple[Exposure, tuple[Assumption, ...]]:
    """Evaluate only given synthetic control deltas over a read-only validated frame."""
    assumptions = tuple(
        evaluate_assumption(frame, assessment, key, restored, omitted) for key in required
    )
    return exposure(frame, assessment, assumptions), assumptions


def optimize(frame: Frame, options: Options) -> Counterfactual:
    required = tuple(sorted(options.required_assessment_ids))
    scopes = set()
    for row in required:
        frame.require("ExposureAssessment", row)
        facts = frame.facts
        scopes.add(
            (
                *(
                    facts.target(row, col)
                    for col in (
                        "assessmentDeployment",
                        "assessmentVulnerability",
                        "assessmentRelease",
                        "assessmentAsset",
                    )
                ),
                facts.text(row, "assessmentConfiguration"),
            )
        )
    if len(scopes) != len(required):
        raise DuplicateScope("required assessments must identify distinct modeled exposure scopes")
    initial = {row: for_assessment(frame, row) for row in required}
    assumptions = {
        row: tuple(
            sorted(
                {
                    assumption
                    for dec in decisions_for(frame, row)
                    for assumption in frame.facts.links(dec, "decisionRequiresAssumption")
                }
            )
        )
        for row in required
    }
    effects = {
        item.option_id: proven_effect(frame, item.option_id, set(required))
        for item in options.actions
    }
    action_by_id = {item.option_id: item for item in options.actions}
    eligible_pairs = {frozenset(pair) for pair in options.compatible_pairs}
    uncertainty = {
        row
        for row, assessed in initial.items()
        if assessed.status in {"CONFLICTING_EVIDENCE", "INSUFFICIENT_EVIDENCE"}
    }

    alternatives = []
    for count in range(len(action_by_id) + 1):
        for option_ids in combinations(sorted(action_by_id), count):
            cost = sum(action_by_id[name].estimated_cost_units for name in option_ids)
            durations = [action_by_id[name].estimated_downtime_minutes for name in option_ids]
            downtime = (
                sum(durations) if options.downtime_model == "serial" else max(durations, default=0)
            )
            violations = []
            if cost > options.max_cost_units:
                violations.append("cost exceeds supplied limit")
            if downtime > options.max_downtime_minutes:
                violations.append("downtime exceeds supplied limit")
            if any(frozenset(pair) not in eligible_pairs for pair in combinations(option_ids, 2)):
                violations.append("combination includes undeclared compatibility")
            if any(not effects[name].evidenced for name in option_ids):
                violations.append("one or more options lack adequate scoped effect evidence")

            hypothetical_controls: dict[str, set[str]] = defaultdict(set)
            hypothetically_removed: set[str] = set()
            for name in option_ids:
                hypothetically_removed.update(effects[name].removes)
                for row, assumption in effects[name].restores:
                    hypothetical_controls[row].add(assumption)
            addressed, remaining = set(), set()
            for row in required:
                if row in uncertainty:
                    continue
                if row in hypothetically_removed or initial[row].status == "MITIGATED_UNDER_POLICY":
                    addressed.add(row)
                    continue
                restored = frozenset(hypothetical_controls[row])
                reevaluated, _ = simulate_controls(
                    frame,
                    row,
                    assumptions[row],
                    restored=restored,
                )
                if reevaluated.status == "MITIGATED_UNDER_POLICY":
                    addressed.add(row)
                else:
                    remaining.add(row)
            if remaining or uncertainty:
                violations.append("required distinct modeled exposures are unresolved")
            alternatives.append(
                Alternative(
                    options=option_ids,
                    cost_units=cost,
                    downtime_minutes=downtime,
                    addressed_assessments=tuple(sorted(addressed)),
                    remaining_assessments=tuple(sorted(remaining)),
                    uncertain_assessments=tuple(sorted(uncertainty)),
                    violations=tuple(violations),
                    conditional_assumptions=(
                        "Supplied synthetic cost, downtime and compatibility apply to the hypothetical actions.",
                        "Scope is the requested assessed exposures. Unmodeled exposures are unassessed.",
                        "A human owner must confirm effectiveness and operational feasibility.",
                    ),
                    evidence=references(
                        [item for name in option_ids for item in effects[name].citations]
                    ),
                )
            )
    alternatives.sort(
        key=lambda row: (bool(row.violations), row.cost_units, row.downtime_minutes, row.options)
    )
    best = alternatives[0] if not alternatives[0].violations else None
    return Counterfactual(
        status="FEASIBLE" if best is not None else "NO_FEASIBLE_OPTION",
        initial_exposures=tuple(initial[row] for row in required),
        recommended=best,
        alternatives=tuple(alternatives),
        trusted_snapshot_preserved=True,
    )

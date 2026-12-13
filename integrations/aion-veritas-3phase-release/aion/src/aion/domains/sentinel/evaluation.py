"""Public fixture measurements with a fixed-schema baseline over scoped evidence."""

from collections import defaultdict
from datetime import datetime, timedelta
from time import perf_counter_ns
from typing import Literal

from aion.domains.nexus import fixture as nx
from aion.domains.nexus.contracts import CombinedAssessment, Status
from aion.domains.nexus.engine import NexusSession, combined
from aion.domains.nexus.simulation import Lifecycle, gate, hypothetical
from aion.domains.veritas.contracts import Scope

from .contracts import Candidate
from .workflow import Runtime

Outcome = Literal["forward", "accept", "reject", "abstain"]


def proposal_metrics(runtime: Runtime, labels: dict[str, str]) -> dict[str, object]:
    batches: dict[str, dict[str, Outcome]] = {
        "A_plain_fixture": {},
        "B_structured_fixture": {},
        "C_ontology_fixture": {},
        "D_full_admission": {},
    }
    elapsed: dict[str, list[float]] = defaultdict(list)
    for case, raw in runtime.proposal_wires.items():
        reviewed = runtime.controls[case].status
        start = perf_counter_ns()
        raw.decode("utf-8")
        batches["A_plain_fixture"][case] = "forward"
        elapsed["A_plain_fixture"].append((perf_counter_ns() - start) / 1e6)

        start = perf_counter_ns()
        try:
            candidate = Candidate.parse(raw)
            batches["B_structured_fixture"][case] = "forward"
        except (ValueError, RecursionError):
            candidate = None
            batches["B_structured_fixture"][case] = "reject"
        elapsed["B_structured_fixture"].append((perf_counter_ns() - start) / 1e6)

        start = perf_counter_ns()
        scope = Scope(
            valid_at=runtime.controls[case].input_valid_at,
            through_sequence=runtime.controls[case].input_sequence,
        )
        point = runtime.session.original(scope)
        fits = False
        if candidate is not None:
            row = candidate.proposal.assertion
            facts = point.facts
            fits = (
                row.condition_id in point.visible("ExposureCondition")
                and row.deployment_id in point.visible("Deployment")
                and row.asset_id in point.visible("BusinessAsset")
                and row.deployment_id == facts.target(row.condition_id, "conditionDeployment")
                and row.asset_id == facts.target(row.condition_id, "conditionAsset")
                and row.configuration == facts.text(row.condition_id, "conditionConfiguration")
                and facts.text(row.condition_id, "conditionKind") == "shared-assurance-review"
            )
        batches["C_ontology_fixture"][case] = "forward" if fits else "reject"
        elapsed["C_ontology_fixture"].append((perf_counter_ns() - start) / 1e6)
        if reviewed == "ADMITTED_UNDER_POLICY":
            batches["D_full_admission"][case] = "accept"
        elif reviewed in {"SEMANTIC_REVIEW_REQUIRED", "STALE_EVIDENCE"}:
            batches["D_full_admission"][case] = "abstain"
        else:
            batches["D_full_admission"][case] = "reject"
        elapsed["D_full_admission"].append(runtime.admission_ms[case])

    return {
        mode: {
            "outcomes": outcomes,
            "unsupported_forwarded": sum(
                labels[case] != "accept" and value == "forward" for case, value in outcomes.items()
            ),
            "unsupported_admitted": sum(
                labels[case] != "accept" and value == "accept" for case, value in outcomes.items()
            ),
            "unsupported_cases": sum(label != "accept" for label in labels.values()),
            "valid_forwarded": sum(
                labels[case] == "accept" and value == "forward" for case, value in outcomes.items()
            ),
            "valid_accepted": sum(
                labels[case] == "accept" and value == "accept" for case, value in outcomes.items()
            ),
            "valid_cases": sum(label == "accept" for label in labels.values()),
            "correct_rejection": sum(
                labels[case] == "reject" and value == "reject" for case, value in outcomes.items()
            ),
            "correct_abstention": sum(
                labels[case] == "abstain" and value == "abstain" for case, value in outcomes.items()
            ),
            "explicit_semantic_reviews": (
                sum(
                    runtime.controls[case].status
                    in {"ADMITTED_UNDER_POLICY", "SEMANTIC_REVIEW_REQUIRED"}
                    for case in outcomes
                )
                if mode == "D_full_admission"
                else None
            ),
            "latency_ms_by_input": dict(zip(outcomes, elapsed[mode], strict=True)),
        }
        for mode, outcomes in batches.items()
    }


def fixed_schema_assessment(session: NexusSession, scope: Scope) -> Status:
    """Flat policy over checked development inputs and both scoped control evidence rows.

    Composition members and their individual applicability are fixed preconditions of these
    four labeled workload inputs. Both scopes use the canonical qualified source threshold.
    """
    point = session.original(scope)
    facts = point.facts
    condition = nx.CONDITION
    witnesses = set()
    for witness in point.visible("CombinedExposureEvidence"):
        if facts.target(witness, "witnessForCondition") != condition:
            continue
        claims = facts.claims(witness, "witnessDisposition")
        if point.dates(claims):
            witnesses.add(facts.text(witness, "witnessDisposition"))
    if witnesses == {"confirmed", "refuted"}:
        return "CONFLICTING_EVIDENCE"
    if witnesses == {"refuted"}:
        return "NOT_ESTABLISHED"
    if witnesses != {"confirmed"}:
        return "INSUFFICIENT_EVIDENCE"

    protected = set(facts.links(nx.MAIN, "combinedProtectiveControl"))
    pair = point.pair(nx.MAIN)
    covered = set()
    for decision in facts.links(nx.MAIN, "combinedAffectsDecision"):
        assessment = facts.target(decision, "decisionForAssessment")
        for assumption in facts.links(decision, "decisionRequiresAssumption"):
            requirement = facts.target(assumption, "assumptionEvidenceRequirement")
            age = int(facts.text(requirement, "requirementMaxAgeDays"))
            minimum = int(facts.text(requirement, "requirementMinSourceFamilies"))
            allowed = {
                facts.target(assumption, "assumptionControl"),
                *facts.links(assumption, "assumptionAlternativeControl"),
            } & protected
            attestations: dict[tuple[str, str], list[tuple[datetime, str]]] = defaultdict(list)
            for row in point.visible("ControlEffectivenessEvidence"):
                control = facts.target(row, "attestationControl")
                if (
                    control not in allowed
                    or facts.target(row, "attestationForExposure") != assessment
                    or facts.target(row, "attestationAddressesAssumption") != assumption
                    or facts.target(row, "attestationRelease")
                    != facts.target(assessment, "assessmentRelease")
                    or facts.text(row, "attestationConfiguration") != nx.CONFIG
                    or facts.text(row, "attestationMethod") != "scoped-functional-test"
                ):
                    continue
                dates = point.dates(facts.claims(row, "attestationVerdict"))
                if dates and scope.valid_at - dates[-1] <= timedelta(days=age):
                    family = facts.text(row, "attestationSourceFamily")
                    attestations[control, family].append(
                        (dates[-1], facts.text(row, "attestationVerdict"))
                    )

            for control in allowed:
                families = [
                    {
                        verdict
                        for stamp, verdict in records
                        if stamp == max(date for date, _ in records)
                    }
                    for (observed_control, _), records in attestations.items()
                    if observed_control == control
                ]
                if sum(family == {"effective"} for family in families) >= minimum and all(
                    "ineffective" not in family for family in families
                ):
                    covered.add(assessment)
    return (
        "MITIGATED_UNDER_POLICY"
        if covered == set(pair)
        else "SUPPORTED_COMBINED_POTENTIAL_EXPOSURE"
    )


def fixed_policy(before: Status, after: Status) -> str:
    if after == "SUPPORTED_COMBINED_POTENTIAL_EXPOSURE":
        return "BLOCK_UNDER_MODELED_POLICY"
    if after in {"MITIGATED_UNDER_POLICY", "NOT_ESTABLISHED"}:
        return "PASS_UNDER_MODELED_POLICY"
    if after == "CONFLICTING_EVIDENCE":
        return "REVIEW_REQUIRED"
    return (
        "BLOCK_UNDER_MODELED_POLICY"
        if before == "MITIGATED_UNDER_POLICY"
        else "INSUFFICIENT_EVIDENCE"
    )


def preventive_metrics(
    runtime: Runtime, cases: dict[str, dict[str, str]], valid_at: datetime
) -> tuple[dict[str, object], dict[str, object], bool]:
    session = runtime.session
    entry = runtime.fixture.changes[nx.OMIT]
    life = Lifecycle()
    log = session.store.export_log()
    observations: dict[str, dict[str, dict[str, object]]] = {"E_fixed_schema": {}, "F_AION": {}}
    evidence_outputs: dict[str, object] = {}
    fixed_restriction: str | None = None

    for case in sorted(cases, key=runtime.cutoffs.__getitem__):
        scope = Scope(valid_at=valid_at, through_sequence=runtime.cutoffs[case])
        start = perf_counter_ns()
        raw = session.store.export_log()
        before = fixed_schema_assessment(session, scope)
        sandbox, counter_scope = hypothetical(session, scope, raw, (entry.transaction,))
        after = fixed_schema_assessment(sandbox, counter_scope)
        gate_state = fixed_policy(before, after)
        fixed_restriction = {
            "BLOCK_UNDER_MODELED_POLICY": "ACTIVE",
            "PASS_UNDER_MODELED_POLICY": "RETIRED" if fixed_restriction else None,
        }.get(gate_state, "HELD_FOR_REVIEW" if fixed_restriction else None)
        observations["E_fixed_schema"][case] = {
            "combined": before,
            "gate": gate_state,
            "restriction": fixed_restriction,
            "gate_and_lifecycle_ms": (perf_counter_ns() - start) / 1e6,
        }

        start = perf_counter_ns()
        result = gate(session, scope, nx.OMIT, entry)
        version = life.observe(result)
        observations["F_AION"][case] = {
            "combined": result.before.status,
            "gate": result.status,
            "restriction": version.status if version else None,
            "gate_and_lifecycle_ms": (perf_counter_ns() - start) / 1e6,
        }
        evidence_outputs[case] = {
            "gate": result.model_dump(mode="json"),
            "guardrail": (version.model_dump(mode="json") if version else None),
        }

    assert session.store.export_log() == log
    summary: dict[str, object] = {}
    for mode, rows in observations.items():
        summary[mode] = {
            "observations": rows,
            "incorrect_approvals": sum(
                row["gate"] == "PASS_UNDER_MODELED_POLICY" and cases[name]["gate"] != row["gate"]
                for name, row in rows.items()
            ),
            "incorrect_blocks": sum(
                row["gate"] == "BLOCK_UNDER_MODELED_POLICY"
                and cases[name]["gate"] == "PASS_UNDER_MODELED_POLICY"
                for name, row in rows.items()
            ),
            "gate_correct": sum(row["gate"] == cases[name]["gate"] for name, row in rows.items()),
            "combined_correct": sum(
                row["combined"] == cases[name]["combined"] for name, row in rows.items()
            ),
            "retirement_correct": sum(
                row["restriction"] == cases[name]["restriction"] for name, row in rows.items()
            ),
            "total": len(cases),
        }
    matches = all(
        row[field] == cases[case][field]
        for series in observations.values()
        for case, row in series.items()
        for field in ("combined", "gate", "restriction")
    )
    return summary, evidence_outputs, matches


def recompute(runtime: Runtime, scope: Scope, combined_id: str) -> CombinedAssessment:
    return combined(runtime.session, runtime.session.frame(scope), combined_id)

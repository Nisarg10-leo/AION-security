"""Compare evidence-dependent reassessment with severity and full recomputation."""

import json
import math
import platform
import statistics
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from time import perf_counter_ns

from aion.cortex.registry import OntologyIndex

from . import fixture as f
from .contracts import Decision
from .counterfactual import optimize
from .demo import PAYMENTS, options, point, transactions
from .engine import Frame, Session, assess


def full(frame: Frame) -> dict[str, Decision]:
    return {row: assess(frame, row) for row in frame.identifiers("RiskAcceptanceDecision")}


@dataclass
class Scores:
    decision_correct: int = 0
    exposure_correct: int = 0
    expected_abstentions: int = 0
    correct_abstentions: int = 0
    incorrectly_retained: int = 0
    incorrectly_invalidated: int = 0
    observations: int = 0
    evidence_complete: int = 0
    independent_historical_cases: int = 0
    preserved_unrelated_case: int = 0
    modeled_counterfactual_correct: int = 0
    latencies_ms: list[float] = field(default_factory=list)

    def record(
        self,
        expected: list[str],
        observed: tuple[str, str],
        evidence: Decision | None = None,
    ) -> None:
        self.observations += 1
        decision, exposure = observed
        wanted_decision, wanted_exposure = expected
        self.decision_correct += decision == wanted_decision
        self.exposure_correct += exposure == wanted_exposure
        self.incorrectly_retained += (
            decision == "SUPPORTED_UNDER_POLICY" and wanted_decision != decision
        )
        self.incorrectly_invalidated += (
            wanted_decision == "SUPPORTED_UNDER_POLICY" and decision != wanted_decision
        )
        if wanted_decision in {"CONFLICTING_EVIDENCE", "INSUFFICIENT_EVIDENCE"}:
            self.expected_abstentions += 1
            self.correct_abstentions += decision == wanted_decision
        if evidence is not None:
            self.evidence_complete += (
                bool(evidence.citations)
                and bool(evidence.exposure.citations)
                and all(
                    ref.source_id and ref.source_revision and ref.claim_id
                    for ref in evidence.citations
                )
                and all(bool(row.citations) for row in evidence.assumptions)
            )

    def report(self, *, deterministic_policy: bool) -> dict[str, object]:
        ordered = sorted(self.latencies_ms)
        return {
            "decision_correct": [self.decision_correct, self.observations],
            "exposure_correct": [self.exposure_correct, self.observations],
            "correct_abstention": [self.correct_abstentions, self.expected_abstentions],
            "incorrectly_retained_exceptions": self.incorrectly_retained,
            "incorrectly_invalidated_exceptions": self.incorrectly_invalidated,
            "traceable_and_complete_evidence": [self.evidence_complete, self.observations],
            "unrelated_decision_preserved": [self.preserved_unrelated_case, 1],
            "historical_reconstruction_correct": (
                [self.independent_historical_cases, 3] if deterministic_policy else None
            ),
            "counterfactual_correct": (
                [self.modeled_counterfactual_correct, 2] if deterministic_policy else None
            ),
            "latency": {
                "samples_ms": self.latencies_ms,
                "sample_count": len(self.latencies_ms),
                "p50_ms": round(statistics.median(ordered), 3),
                "p95_ms": round(ordered[math.ceil(len(ordered) * 0.95) - 1], 3),
            },
        }


def compare(
    root: Path, index: OntologyIndex, *, repeats: int = 8, warmup: int = 2
) -> dict[str, object]:
    fixture_file = root / "development-expectations.json"
    expected = json.loads(fixture_file.read_bytes())
    ranks = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    parameters = expected["severity_only_input"]

    def severity() -> tuple[str, str]:
        if (
            ranks[parameters["unchanged_finding_severity"]]
            >= ranks[parameters["prior_assessment_threshold"]]
        ):
            return "REVIEW_REQUIRED", "POTENTIAL_EXPOSURE"
        return "SUPPORTED_UNDER_POLICY", "INSUFFICIENT_EVIDENCE"

    baseline_a, baseline_b, system_c = Scores(), Scores(), Scores()
    events = transactions(root)
    ledger, token = f.store()
    for tx in events[:2]:
        f.commit(ledger, token, tx)
    session = Session(ledger, index)
    tracker = session.tracker(f.AT)
    initial: dict[str, Decision] = {}
    baseline_b_history: dict[str, Decision] = {}
    for sequence in range(2, len(events) + 1):
        if sequence > 2:
            f.commit(ledger, token, events[sequence - 1])
        frame, observed = tracker.refresh()
        reference = full(session.frame(point(sequence)))
        if observed != reference:
            raise AssertionError(f"incremental results diverge at cutoff {sequence}")
        if sequence == 2:
            initial, baseline_b_history = observed, reference
        if sequence == 3:
            system_c.preserved_unrelated_case = int(observed[PAYMENTS] == initial[PAYMENTS])
            baseline_b.preserved_unrelated_case = int(reference[PAYMENTS] == initial[PAYMENTS])
        for label, desired in expected["expected_status"][str(sequence)].items():
            key = f.naming("decision", label)
            baseline_a.record(desired, severity())
            for metrics, values in ((baseline_b, reference), (system_c, observed)):
                record = values[key]
                metrics.record(desired, (record.status, record.exposure.status), record)
        if sequence == 4:
            expected_options = expected["expected_defensive_outcomes"]
            for metrics, world in ((baseline_b, session.frame(point(4))), (system_c, frame)):
                result = optimize(world, options())
                best = result.recommended
                metrics.modeled_counterfactual_correct += (
                    best is not None
                    and tuple(expected_options["feasible_option_ids"]) == best.options
                    and expected_options["cost_units"] == best.cost_units
                    and expected_options["parallel_minutes"] == best.downtime_minutes
                )
                strict = optimize(world, options().model_copy(update={"max_downtime_minutes": 14}))
                metrics.modeled_counterfactual_correct += (
                    strict.status == expected_options["tight_downtime_status"]
                )
    archived = full(session.frame(point(2)))
    for metrics, earlier in ((baseline_b, baseline_b_history), (system_c, initial)):
        metrics.independent_historical_cases = sum(archived[k] == earlier[k] for k in earlier)

    for cycle in range(warmup + repeats):
        for label, measures in (("A", baseline_a), ("B", baseline_b), ("C", system_c)):
            history, authority = f.store()
            for tx in events[:2]:
                f.commit(history, authority, tx)
            trial = Session(history, index)
            incremental = trial.tracker(f.AT)
            if label == "C":
                incremental.refresh()
            elif label == "B":
                full(trial.frame(point(2)))
            t0 = perf_counter_ns()
            f.commit(history, authority, events[2])
            if label == "C":
                incremental.refresh()
            elif label == "B":
                full(trial.frame(point(3)))
            else:
                severity()
            dt = (perf_counter_ns() - t0) / 1e6
            if cycle >= warmup:
                measures.latencies_ms.append(round(dt, 3))
    return {
        "development_fixture": expected["fixture"],
        "fixture_sha256": sha256(fixture_file.read_bytes()).hexdigest(),
        "warmups_discarded_per_system": warmup,
        "environment": {
            "python": platform.python_version(),
            "system": platform.system(),
            "architecture": platform.machine(),
        },
        "scope": "Synthetic public development cases using one policy and one ledger. Severity-only has no historical, proof or optimization interface.",
        "timing_scope": "Wall time for ingestion of the same authorized event through reassessment, including core validation. Initial setup is outside samples for each system.",
        "latency_percentiles": "p50 median, p95 nearest rank. Small in-memory fixture and local process only.",
        "evidence_metric": "Decision and assessment citations, all assumption groups cited, and each emitted citation carries source/revision/claim identity. Authenticity is outside this metric.",
        "systems": {
            "A_severity_only": baseline_a.report(deterministic_policy=False),
            "B_full_recomputation": baseline_b.report(deterministic_policy=True),
            "C_dependency_reassessment": system_c.report(deterministic_policy=True),
            "D_optional_llm": {
                "status": "NOT_RUN",
                "sample_count": 0,
                "latency_overhead_ms": None,
                "reason": "No LLM provider was used.",
            },
        },
    }

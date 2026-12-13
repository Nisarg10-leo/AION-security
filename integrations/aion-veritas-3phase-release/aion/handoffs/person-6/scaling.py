"""Reproduce released VERITAS full vs maintenance scaling over validated fixtures."""

import argparse
import cProfile
import importlib.metadata
import itertools
import json
import math
import os
import platform
import pstats
import statistics
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter_ns

from aion.domains.cybersecurity import sample as d001
from aion.domains.cybersecurity.domain import DOMAIN
from aion.domains.veritas import fixture
from aion.domains.veritas.contracts import Scope
from aion.domains.veritas.engine import Session, query
from aion.domains.veritas.evaluation import full
from aion.domains.veritas.vocabulary import POLICY, VERSION, checked_index
from aion.mnemosyne.contracts import RetractClaim
from aion.mnemosyne.limits import MAX_EVENTS, MAX_LOG_BYTES, MAX_OPERATIONS
from aion.mnemosyne.store import TemporalStore
from aion.synapse.evaluator import Limits, prepare_snapshot, reference
from aion.synapse.maintenance import Maintenance

SIZES = (10, 50, 100, 250, 500, 1000)
STAGES = {
    "admission_validation": (("mnemosyne/projection.py", "validate_admissions"),),
    "knowledge_snapshot": (("mnemosyne/store.py", "reasoning_snapshot"),),
    "rule_input_preparation": (("synapse/evaluator.py", "prepare_snapshot"),),
    "domain_validation": (("cybersecurity/domain.py", "validate"),),
    "evidence_and_dependency_index": (
        ("veritas/engine.py", "__init__"),
        ("veritas/engine.py", "inputs"),
        ("synapse/maintenance.py", "_partitions"),
    ),
    "inference": (
        ("synapse/evaluator.py", "reference_closure"),
        ("synapse/evaluator.py", "scheduled_closure"),
        ("synapse/evaluator.py", "normalize"),
    ),
}


@dataclass
class Population:
    ledger: bytes
    before: int
    decision_ids: tuple[str, ...]
    withdrawals: tuple[RetractClaim, ...]
    size: dict[str, int]


def records(index, count):
    # A shared immutable inventory anchors rights to one known package/asset. Each risk
    # decision has separate assessment, control, invariant and source record.
    scope_data = fixture.Records.attributed(
        "scale-shared",
        "Synthetic development profile with shared immutable product and asset.",
    )
    asset, service, deployment, requirement = map(
        fixture.key,
        (
            "scale-asset",
            "scale-service",
            "scale-deployment",
            "scale-requirement",
        ),
    )
    scope_data.add("BusinessAsset", asset, assetCriticality=d001.lit("critical"))
    scope_data.add("Service", service, serviceSupportsAsset=d001.ref(asset))
    scope_data.add(
        "Deployment",
        deployment,
        deploymentHostsService=d001.ref(service),
        deploymentUsesRepository=d001.ref(d001.DIRECT),
    )
    scope_data.add(
        "EvidenceRequirement",
        requirement,
        requirementMinSourceFamilies=d001.lit(1),
        requirementMaxAgeDays=d001.lit(10),
    )
    blank, _ = fixture.store()
    pin = Session(blank, index).pin.fingerprint
    groups, decisions, withdrawals = [], [], []
    for i in range(count):
        suffix = f"{i:04d}"
        asset_assessment = fixture.key("scale-assessment-" + suffix)
        decision = fixture.key("scale-decision-" + suffix)
        invariant = fixture.key("scale-invariant-" + suffix)
        control = fixture.key("scale-control-" + suffix)
        row = fixture.Records.attributed(
            "scale-" + suffix,
            f"Independent scoped functional and decision evidence for fixture {suffix}.",
        )
        row.add(
            "ExposureAssessment",
            asset_assessment,
            assessmentDeployment=d001.ref(deployment),
            assessmentVulnerability=d001.ref(d001.VULN),
            assessmentRelease=d001.ref(d001.V12),
            assessmentAsset=d001.ref(asset),
            assessmentConfiguration=d001.lit("normal-payment-mode"),
            assessmentPrerequisite=d001.lit("known"),
        )
        row.add("SecurityControl", control)
        row.add(
            "DecisionAssumption",
            invariant,
            assumptionControl=d001.ref(control),
            assumptionEvidenceRequirement=d001.ref(requirement),
        )
        row.add(
            "RiskAcceptanceDecision",
            decision,
            decisionForAssessment=d001.ref(asset_assessment),
            decisionRequiresAssumption=d001.ref(invariant),
            decisionOwner=d001.lit("synthetic:scale:owner"),
            decisionRevision=d001.lit(1),
            decisionMadeAt=d001.lit(fixture.START.isoformat()),
            decisionReviewBy=d001.lit(fixture.REVIEW.isoformat()),
            decisionPolicy=d001.lit(POLICY),
            decisionOntologyPin=d001.lit(index.fingerprint),
            decisionRulePin=d001.lit(pin),
            decisionResidualRisk=d001.lit("Synthetic modeled decision."),
        )
        report = fixture.key("scale-attestation-" + suffix)
        row.add(
            "ControlEffectivenessEvidence",
            report,
            attestationAddressesAssumption=d001.ref(invariant),
            attestationForExposure=d001.ref(asset_assessment),
            attestationRelease=d001.ref(d001.V12),
            attestationControl=d001.ref(control),
            attestationConfiguration=d001.lit("normal-payment-mode"),
            attestationMethod=d001.lit("scoped-functional-test"),
            attestationSourceFamily=d001.lit("independent-" + suffix),
        )
        verdict = row.claim(report, "attestationVerdict", d001.lit("effective"))
        withdrawals.append(
            RetractClaim(
                type="claim_retracted",
                ontology_version=VERSION,
                claim_id=verdict.record.claim_id,
                reason="Withdraw this independent scoped test from the current fixture",
            )
        )
        groups.append(row.operations())
        decisions.append(decision)
    bootstrap = fixture.revisions(index)["initial"]
    return bootstrap, scope_data.operations(), tuple(groups), tuple(decisions), tuple(withdrawals)


def preflight(index, count, broad):
    bootstrap, shared, groups, decisions, withdrawals = records(index, count)
    size = len(bootstrap.operations) + len(shared) + sum(map(len, groups))
    return {
        "decisions": len(decisions),
        "initial_operations": size,
        "update_operations": len(withdrawals) if broad else 1,
        "per_decision_operations": len(groups[0]),
    }, (bootstrap, shared, groups, decisions, withdrawals)


def population(index, count):
    facts, plan = preflight(index, count, False)
    bootstrap, shared, groups, decisions, withdrawals = plan
    ledger, token = fixture.store()
    fixture.commit(ledger, token, bootstrap)
    last = fixture.commit(ledger, token, fixture.tx("scale-shared-inventory", *shared))
    for number, batch in enumerate(
        itertools.batched(groups, MAX_OPERATIONS // facts["per_decision_operations"])
    ):
        last = fixture.commit(
            ledger,
            token,
            fixture.tx(
                f"scale-enroll-{number}",
                *(op for group in batch for op in group),
            ),
        )
    raw = ledger.export_log()
    captured = ledger.reasoning_snapshot(query(fixture.AT, last.sequence))
    session = Session(ledger, index)
    evaluation = prepare_snapshot(captured, session.rules, session.pin)
    from aion.synapse.evaluator import limitations

    ref = reference(evaluation)
    maint = Maintenance(ledger, query(fixture.AT, None), session.rules, session.pin).refresh()
    size = {
        **facts,
        "commits": last.sequence,
        "ledger_bytes": len(raw),
        "entities": len(captured.knowledge.entities),
        "visible_claims": len(captured.knowledge.claims),
        "evidence": len(captured.knowledge.evidence),
        "baseline_fact_count": len({a.fact for a in evaluation.bases}),
        "supported_conclusions": sum(row.status == "SUPPORTED" for row in ref.conclusions),
    }
    if ref.state != "COMPLETE" or maint.state != "COMPLETE":
        return None, {
            "status": "LIMIT_REACHED",
            **size,
            "reference": ref.state,
            "incremental": maint.state,
            "reasons": sorted(
                set((*ref.limitations, *maint.limitations)) - set(limitations(evaluation))
            ),
        }
    return Population(raw, last.sequence, decisions, withdrawals, size), {"status": "READY", **size}


def start(index, pop, approach):
    token = object()
    ledger = TemporalStore(DOMAIN, write_token=token, clock=fixture.Clock(n=2 * pop.before))
    ledger.replay(pop.ledger, write_token=token)
    session = Session(ledger, index)
    track = session.tracker(fixture.AT) if approach == "incremental" else None
    if track is not None:
        frame, before = track.refresh()
    else:
        frame = session.frame(Scope(valid_at=fixture.AT, through_sequence=pop.before))
        before = full(frame)
    if len(before) != len(pop.decision_ids) or any(
        row.status != "SUPPORTED_UNDER_POLICY" for row in before.values()
    ):
        raise AssertionError(
            "population setup failed to establish all independent decision supports"
        )
    return ledger, token, session, track, before


def run(index, pop, mode, approach, *, profiled=False):
    ledger, token, session, track, before = start(index, pop, approach)
    withdrawals = pop.withdrawals if mode == "broad" else pop.withdrawals[:1]
    transaction = fixture.tx(f"scale-{mode}-withdrawal", *withdrawals)
    profiler = cProfile.Profile() if profiled else None
    if profiler is not None:
        profiler.enable()
    started = perf_counter_ns()
    commit = fixture.commit(ledger, token, transaction)
    if track is not None:
        frame, after = track.refresh()
        reassessed = track.reassessed
    else:
        frame = session.frame(Scope(valid_at=fixture.AT, through_sequence=commit.sequence))
        after = full(frame)
        reassessed = tuple(after)
    elapsed = round((perf_counter_ns() - started) / 1e6, 3)
    if profiler is not None:
        profiler.disable()
    expected = set(pop.decision_ids[: len(withdrawals)])
    observed = {key for key in before if before[key] != after[key]}
    if observed != expected or any(
        after[key].status != "INSUFFICIENT_EVIDENCE" for key in expected
    ):
        raise AssertionError(
            f"{mode} reassessment did not match independent expected changed decisions"
        )
    support = sorted(
        row.conclusion_id for row in frame.view.conclusions if row.status == "SUPPORTED"
    )
    stages = summarize_profile(profiler) if profiler is not None else None
    return {
        "elapsed_ms": elapsed,
        "after": after,
        "support": support,
        "reassessed": len(reassessed),
        "profile": stages,
        "proof_components_reused": frame.view.reused_components,
        "proof_components_evaluated": frame.view.evaluated_components,
    }


def summarize_profile(profiler):
    stats = pstats.Stats(profiler).stats
    return {
        name: [
            {
                "function": f"{module}:{function}",
                "calls": calls,
                "self_ms": round(own * 1000, 3),
                "inclusive_ms": round(total * 1000, 3),
            }
            for (file, _line, function), (_primitive, calls, own, total, _callers) in stats.items()
            for module, key in functions
            if file.endswith("/" + module) and function == key
        ]
        for name, functions in STAGES.items()
    }


def metric(samples):
    ordered = sorted(samples)
    return {
        "samples_ms": samples,
        "n": len(samples),
        "p50_ms": round(statistics.median(ordered), 3),
        "p95_ms": ordered[math.ceil(0.95 * len(ordered)) - 1],
    }


def measure(index, pop, mode, warmups, repeats, do_profile):
    samples = {"full": [], "incremental": []}
    diagnostics = {}
    for iteration in range(warmups + repeats):
        order = ("full", "incremental") if iteration % 2 == 0 else ("incremental", "full")
        outcome = {}
        for approach in order:
            outcome[approach] = run(index, pop, mode, approach)
        if (outcome["full"]["after"], outcome["full"]["support"]) != (
            outcome["incremental"]["after"],
            outcome["incremental"]["support"],
        ):
            raise AssertionError("incremental and full results diverged")
        if iteration >= warmups:
            for approach in samples:
                samples[approach].append(outcome[approach]["elapsed_ms"])
        diagnostics = {
            method: {
                key: example[key]
                for key in (
                    "reassessed",
                    "proof_components_reused",
                    "proof_components_evaluated",
                )
            }
            for method, example in outcome.items()
        }
    profiles = (
        {
            approach: run(index, pop, mode, approach, profiled=True)["profile"]
            for approach in samples
        }
        if do_profile
        else {}
    )
    return {
        **pop.size,
        "mode": mode,
        "status": "VERIFIED",
        "outcomes_equal": True,
        "affected_decisions": len(pop.decision_ids) if mode == "broad" else 1,
        "update_operations": len(pop.withdrawals) if mode == "broad" else 1,
        "timing": {method: metric(rows) for method, rows in samples.items()},
        "work": diagnostics,
        "profiles": profiles,
    }


def benchmark(index, sizes, warmups, repeats, do_profile):
    protected = []
    first_large = False
    for count in sizes:
        measured, _ = preflight(index, count, False)
        if measured["initial_operations"] > MAX_EVENTS:
            demonstrated = None
            if not first_large:
                first_large = True
                try:
                    population(index, count)
                except ValueError as error:
                    demonstrated = str(error)
                else:
                    raise AssertionError("predicted temporal budget rejection did not occur")
            for mode in ("localized", "broad"):
                protected.append(
                    {
                        **measured,
                        "update_operations": None,
                        "planned_update_operations": 1 if mode == "localized" else count,
                        "mode": mode,
                        "status": "LIMIT_REACHED",
                        "reason": f"Required initial operations exceed the {MAX_EVENTS} event cap.",
                        "observed_engine_rejection_at_first_exceeding_size": demonstrated,
                    }
                )
            continue
        pop, limit = population(index, count)
        print(f"{count} decisions: {limit}", flush=True)
        if pop is None:
            for mode in ("localized", "broad"):
                protected.append(
                    {
                        **limit,
                        "mode": mode,
                        "update_operations": None,
                        "planned_update_operations": 1 if mode == "localized" else count,
                    }
                )
            continue
        for mode in ("localized", "broad"):
            if (
                pop.size["initial_operations"] + (len(pop.withdrawals) if mode == "broad" else 1)
                > MAX_EVENTS
            ):
                protected.append(
                    {
                        **pop.size,
                        "mode": mode,
                        "status": "LIMIT_REACHED",
                        "reason": "The event log cannot admit the requested update.",
                        "update_operations": None,
                        "planned_update_operations": 1 if mode == "localized" else count,
                    }
                )
                continue
            case = measure(index, pop, mode, warmups, repeats, do_profile)
            protected.append(case)
            print(count, mode, case["timing"], flush=True)
    return protected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", type=Path, default=Path("domains/cybersecurity/veritas"))
    parser.add_argument("--sizes", nargs="+", type=int, default=SIZES)
    parser.add_argument("--warmups", type=int, default=2)
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--no-profile", action="store_true")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if (
        not 1 <= args.samples <= 30
        or not 0 <= args.warmups <= 10
        or any(not 1 <= n <= 1000 for n in args.sizes)
    ):
        parser.error("choose bounds of 1–1000 decisions, 1–30 samples and 0–10 warmups")
    index = checked_index(args.adapter)
    results = benchmark(index, args.sizes, args.warmups, args.samples, not args.no_profile)
    cpu = platform.processor()
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        cpu = next(
            (
                line.split(":", 1)[1].strip()
                for line in cpuinfo.read_text().splitlines()
                if line.startswith("model name")
            ),
            cpu,
        )
    wire = {
        "ontology_fingerprint": index.fingerprint,
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu": cpu,
            "logical_cpus": os.cpu_count(),
            "affinity": (
                sorted(os.sched_getaffinity(0))
                if hasattr(os, "sched_getaffinity")
                else None
            ),
            **{key: importlib.metadata.version(key) for key in ("pydantic", "rdflib", "packaging")},
        },
        "bounds": {
            "max_events": MAX_EVENTS,
            "max_operations": MAX_OPERATIONS,
            "max_log_bytes": MAX_LOG_BYTES,
            "synapse": vars_from_limits(),
        },
        "method": {
            "warmups_per_method_and_configuration": args.warmups,
            "measured_samples": args.samples,
            "clock": "perf_counter_ns; reported in milliseconds",
            "order": "Alternate full-first and incremental-first. Fresh replay and untimed initial assessment per run.",
            "timed": "Authorized evidence transaction commit through completed decision view.",
            "p50": "median",
            "p95": "nearest rank",
            "profile": "One additional cProfile run per path and configuration, excluded from latencies. Inclusive stages overlap.",
        },
        "results": results,
    }
    args.out.write_text(json.dumps(wire, sort_keys=True, indent=2) + "\n")


def vars_from_limits():
    limits = Limits()
    return {
        name: getattr(limits, name) for name in ("max_facts", "max_steps", "max_justifications")
    }


if __name__ == "__main__":
    main()

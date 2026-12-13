"""S001–S011 interventions with per-step reference comparisons."""

from collections.abc import Callable
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
from platform import python_version
from time import perf_counter

from aion.contracts import canonical_json
from aion.cortex.adapter import ADAPTER_FILES
from aion.mnemosyne.fixtures import record

from .contracts import Conclusion, ReasoningView
from .evaluator import Limits, prepare, reference
from .fixtures import Fixture, build_fixture, bundle_bytes
from .maintenance import Maintenance
from .proof import explain


def equivalent(left: ReasoningView, right: ReasoningView) -> bool:
    return (
        left.state == right.state == "COMPLETE"
        and tuple(c for c in left.conclusions if c.status == "SUPPORTED") == right.conclusions
        and left.derivations == right.derivations
        and left.bases == right.bases
    )


def _supported(view: ReasoningView, predicate: str) -> tuple[Conclusion, ...]:
    return tuple(
        item
        for item in view.conclusions
        if item.status == "SUPPORTED" and item.fact.predicate_id == predicate
    )


def _measure(
    execute: Callable[[], dict[str, object]], expected: dict[str, object]
) -> dict[str, object]:
    start = perf_counter()
    observed = execute()
    return {
        "expected": expected,
        "observed": observed,
        "passed": expected == observed,
        "elapsed_seconds": round(perf_counter() - start, 6),
    }


def _domain(fixture: Fixture) -> tuple[dict[str, object], dict[str, dict[str, object]]]:
    registry, permit = fixture.approval()
    pin = registry.register(bundle_bytes(fixture), fixture.ontology, approval_token=permit)
    store, token, clock = fixture.history()
    current = Maintenance(store, fixture.query(), registry, pin)
    historical = reference(prepare(store, fixture.query(1), registry, pin))
    results: dict[str, dict[str, object]] = {}
    comparisons: dict[str, bool] = {}
    seen: list[ReasoningView] = []
    decision = fixture.prefix + "decision"
    followup = fixture.prefix + "followup"

    def refresh(label: str) -> ReasoningView:
        view = current.refresh()
        comparisons[label] = equivalent(
            view, reference(prepare(store, fixture.query(), registry, pin))
        )
        seen.append(view)
        return view

    def first() -> dict[str, object]:
        view = refresh("initial")
        target = next(
            item
            for item in _supported(view, decision)
            if len(item.justification_ids) >= 2
            and any(
                d.conclusion_id == item.conclusion_id and d.rule_id == "backup-path"
                for d in view.derivations
            )
        )
        proof = explain(view, target.conclusion_id)
        return {
            "supported_decisions": len(_supported(view, decision)),
            "bounded_proof_complete": not proof.truncated,
            "sources_reported": len(proof.source_ids),
            "qualified": target.qualification,
        }

    results["S001"] = _measure(
        first,
        {
            "supported_decisions": 2,
            "bounded_proof_complete": True,
            "sources_reported": 2,
            "qualified": "policy_qualified",
        },
    )
    baseline = seen[0]
    target = next(d.conclusion_id for d in baseline.derivations if d.rule_id == "backup-path")

    def flag_withdrawal() -> dict[str, object]:
        clock.select(1)
        record(store, token, fixture.remove_flag)
        stale = current.current().state
        view = refresh("flag-withdrawal")
        original_primary = {d.derivation_id for d in baseline.derivations if d.rule_id == "primary"}
        return {
            "primary_removed": not any(d.rule_id == "primary" for d in view.derivations),
            "primary_invalidations": sum(
                d.derivation_id in original_primary for d in view.invalidated
            ),
            "stale_before_refresh": stale,
        }

    results["S002"] = _measure(
        flag_withdrawal,
        {
            "primary_removed": True,
            "primary_invalidations": 2,
            "stale_before_refresh": "STALE",
        },
    )

    def alternative() -> dict[str, object]:
        view = seen[-1]
        proof = explain(view, target)
        return {
            "status": proof.status,
            "backup_remains": any(d.rule_id == "backup-path" for d in proof.derivations),
            "decisions": len(_supported(view, decision)),
            "components_reused": view.reused_components,
        }

    results["S003"] = _measure(
        alternative,
        {
            "status": "SUPPORTED",
            "backup_remains": True,
            "decisions": 1,
            "components_reused": 1,
        },
    )

    def last_ground() -> dict[str, object]:
        clock.select(2)
        record(store, token, fixture.remove_backup)
        view = refresh("last-ground-withdrawal")
        return {
            "decisions": len(_supported(view, decision)),
            "followups": len(_supported(view, followup)),
            "prior_followups_unsupported": sum(
                c.status == "UNSUPPORTED" and c.fact.predicate_id == followup
                for c in view.conclusions
            ),
        }

    results["S004"] = _measure(
        last_ground, {"decisions": 0, "followups": 0, "prior_followups_unsupported": 2}
    )

    def cycles() -> dict[str, object]:
        current_view = seen[-1]
        return {
            "grounded_cycle_edges_recorded": any(
                d.rule_id in {"cycle", "self"}
                and d.grounding == "recursive_or_nonminimal"
                and bool(d.cyclic_premise_ids)
                for d in baseline.derivations
            ),
            "circular_edges_after_withdrawal": sum(
                d.rule_id in {"cycle", "self"} for d in current_view.derivations
            ),
            "target": explain(current_view, target).status,
        }

    results["S005"] = _measure(
        cycles,
        {
            "grounded_cycle_edges_recorded": True,
            "circular_edges_after_withdrawal": 0,
            "target": "UNSUPPORTED",
        },
    )

    def restoration() -> dict[str, object]:
        clock.select(3)
        record(store, token, fixture.restore)
        view = refresh("restoration")
        return {
            "same_id_restored": any(
                c.conclusion_id == target and c.status == "SUPPORTED" for c in view.conclusions
            ),
            "followups": len(_supported(view, followup)),
        }

    results["S006"] = _measure(restoration, {"same_id_restored": True, "followups": 1})

    def past() -> dict[str, object]:
        original, auth, time = fixture.history(alternatives=False)
        maintenance = Maintenance(original, fixture.query(), registry, pin)
        first_view = maintenance.refresh()
        comparisons["pre-correction"] = equivalent(
            first_view, reference(prepare(original, fixture.query(), registry, pin))
        )
        old = reference(prepare(original, fixture.query(1), registry, pin))
        time.select(1)
        record(original, auth, fixture.correction)
        after = maintenance.refresh()
        comparisons["retroactive-correction"] = equivalent(
            after, reference(prepare(original, fixture.query(), registry, pin))
        )
        rerun = reference(prepare(original, fixture.query(1), registry, pin))
        corrected_id = fixture.scenario.corrected_id
        return {
            "original_snapshot_unchanged": old == rerun,
            "corrected_base_early": any(b.claim_id == corrected_id for b in rerun.bases),
            "corrected_base_later": any(b.claim_id == corrected_id for b in after.bases),
            "current_projection_isolated": maintenance.current() == after,
            "reasoning_remains_pinned": rerun.context.reconstruction,
        }

    results["S007"] = _measure(
        past,
        {
            "original_snapshot_unchanged": True,
            "corrected_base_early": False,
            "corrected_base_later": True,
            "current_projection_isolated": True,
            "reasoning_remains_pinned": "pinned_rule_set",
        },
    )

    def intervention() -> dict[str, object]:
        disabled = registry.deactivate(
            pin, ("backup-path",), "2", fixture.ontology, approval_token=permit
        )
        view = current.refresh(pin=disabled)
        comparisons["rule-deactivation"] = equivalent(
            view, reference(prepare(store, fixture.query(), registry, disabled))
        )
        return {
            "new_version": disabled.version,
            "decisions": len(_supported(view, decision)),
            "rule_invalidation_recorded": any(d.rule_unavailable for d in view.invalidated),
            "old_pin_reconstructs": reference(prepare(store, fixture.query(1), registry, pin))
            == historical,
        }

    results["S008"] = _measure(
        intervention,
        {
            "new_version": "2",
            "decisions": 0,
            "rule_invalidation_recorded": True,
            "old_pin_reconstructs": True,
        },
    )
    results["S009"] = _measure(
        lambda: dict(comparisons),
        dict.fromkeys(
            (
                "initial",
                "flag-withdrawal",
                "last-ground-withdrawal",
                "restoration",
                "pre-correction",
                "retroactive-correction",
                "rule-deactivation",
            ),
            True,
        ),
    )

    def replay() -> dict[str, object]:
        restored, auth, _ = fixture.scenario.store()
        restored.replay(store.export_log(), write_token=auth)
        first = reference(prepare(restored, fixture.query(1), registry, pin))
        return {
            "historical_equality_after_replay": first == historical,
            "initial_has_grounded_proofs": bool(first.derivations),
        }

    results["S010"] = _measure(
        replay, {"historical_equality_after_replay": True, "initial_has_grounded_proofs": True}
    )

    def resource() -> dict[str, object]:
        limited = current.refresh(limits=Limits(max_facts=1))
        proof = explain(baseline, target, max_nodes=1)
        return {
            "inference": limited.state,
            "partial_results": len(limited.conclusions) + len(limited.derivations),
            "fresh_read": current.current().state,
            "proof_truncated": proof.truncated,
            "proof_partial_steps": len(proof.derivations),
            "recovers": current.refresh().state,
        }

    results["S011"] = _measure(
        resource,
        {
            "inference": "EVALUATION_INCOMPLETE",
            "partial_results": 0,
            "fresh_read": "EVALUATION_INCOMPLETE",
            "proof_truncated": True,
            "proof_partial_steps": 0,
            "recovers": "COMPLETE",
        },
    )

    context: dict[str, object] = {
        "initial_snapshot": baseline.context.snapshot_fingerprint,
        "original_rule_sha256": pin.fingerprint,
        "current_rule_sha256": current.current().context.rule_pin.fingerprint,
        "ontology_sha256": baseline.context.ontology_fingerprint,
        "canonical_initial_request_sha256": sha256(canonical_json(fixture.initial)).hexdigest(),
        "initial_claim_ids": sorted(base.claim_id for base in baseline.bases),
        "interventions": [
            fixture.remove_flag.request_id,
            fixture.remove_backup.request_id,
            fixture.restore.request_id,
            fixture.correction.request_id,
            "deactivate:backup-path",
        ],
    }
    return context, results


def run_experiments(root: Path) -> tuple[dict[str, object], bool]:
    domains = ("library", "garden")
    fixtures = {domain: root / domain / "cortex" for domain in domains}
    metadata = {}
    runs: dict[str, dict[str, dict[str, object]]] = {}
    for domain, path in fixtures.items():
        context, results = _domain(build_fixture(path))
        context["input_sha256"] = {
            name: sha256((path / name).read_bytes()).hexdigest() for name in ADAPTER_FILES
        }
        metadata[domain] = context
        for key, result in results.items():
            runs.setdefault(key, {})[domain] = result
    report: dict[str, object] = {
        "configuration": "Finite positive binary Horn rules; deterministic clocks; both CORTEX synthetic domains.",
        "versions": {
            "python": python_version(),
            "pydantic": version("pydantic"),
            "rdflib": version("rdflib"),
        },
        "inputs": metadata,
        "results": runs,
        "limitations": [
            "Fixture-specific local times, no performance comparison or downstream reasoning result."
        ],
    }
    return report, all(result["passed"] for states in runs.values() for result in states.values())

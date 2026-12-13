"""Release the single synthetic SENTINEL timeline and evidence-backed results."""

import json
from hashlib import sha256
from pathlib import Path
from time import perf_counter_ns

from aion.contracts import canonical_json
from aion.cortex.limits import read_bounded
from aion.domains.cybersecurity.domain import term
from aion.domains.nexus import fixture as nx
from aion.domains.nexus.demo import options, point, save
from aion.domains.nexus.engine import NexusSession, combined
from aion.domains.nexus.simulation import optimize
from aion.domains.nexus.vocabulary import OUTPUT, SPEC
from aion.domains.veritas import fixture as v
from aion.domains.veritas.demo import PAYMENTS
from aion.domains.veritas.engine import assess
from aion.mnemosyne.contracts import EventLog

from .admission import POLICY
from .command import (
    ChangeQuery,
    GuardrailRecord,
    HistoryQuery,
    ListQuery,
    OptionsQuery,
    ProofQuery,
    ReplayQuery,
    Request,
    Response,
    run_request,
)
from .contracts import Admission, Candidate
from .evaluation import preventive_metrics, proposal_metrics
from .projection import SCENARIO, Projection, export_projection
from .workflow import PROVIDER_ID, Runtime, curated_review

CASES = (
    "supported-condition",
    "admitted",
    "source-withdrawn",
    "last-withdrawal",
    "standby",
    "standby-withdrawn",
    "shared-control-withdrawn",
)


def demonstrate(runtime: Runtime, adapter: Path, output: Path) -> dict[str, object]:
    oracle = json.loads(read_bounded(adapter / "development-expectations.json", 64 * 1024))
    session, fixture = runtime.session, runtime.fixture
    trusted = session.store.export_log()
    accepted = runtime.trajectory["admitted"][nx.NEW]
    lost = runtime.trajectory["source-withdrawn"][nx.NEW]
    original = runtime.trajectory["supported-condition"][nx.MAIN]
    review = runtime.controls["S006"]
    checks = {
        key: runtime.controls[key].status == label
        for key, label in oracle["semantic_checks"].items()
        if "-" not in key
    }
    checks["S003"] &= (
        runtime.controls["S003-bytes"].status == oracle["semantic_checks"]["S003-bytes"]
    )
    checks["S005"] &= (
        runtime.controls["S005-withdrawn"].status == oracle["semantic_checks"]["S005-withdrawn"]
    )
    checks["S006"] &= (
        runtime.controls["S006-authorization"].status
        == oracle["semantic_checks"]["S006-authorization"]
        and review.receipt is not None
    )
    checks["S007"] = (
        all(
            runtime.trajectory[label][nx.NEW].status == state
            for label, state in oracle["admitted_condition"].items()
        )
        and bool(accepted.proof_ids)
        and bool(review.receipt)
        and any(
            review.receipt is not None and review.receipt.witness_id in joint.witness_ids
            for joint in accepted.joint_proofs
        )
        and all(
            row.applicability_proof_ids and row.evidence for row in accepted.applicability_proofs
        )
    )
    checks["S008"] = not lost.proof_ids and bool(
        set(runtime.invalidated_after_withdrawal).intersection(accepted.proof_ids)
    )
    checks["S009"] = all(
        value == runtime.unrelated_decisions["supported-condition"]
        for value in runtime.unrelated_decisions.values()
    )
    # Validate the exported log into a fresh Core store and compare independently rebuilt historical proofs.
    replayed, token = nx.fresh(session.index)
    replayed.replay(trusted, write_token=token)
    rebuilt = NexusSession(replayed, session.index)
    start = perf_counter_ns()
    admitted_scope = point(runtime.cutoffs["admitted"])
    historical = combined(rebuilt, rebuilt.frame(admitted_scope), nx.NEW)
    start_scope = point(runtime.cutoffs["supported-condition"])
    historical_decision = assess(rebuilt.frame(start_scope), PAYMENTS)
    history_ms = (perf_counter_ns() - start) / 1e6
    checks["S010"] = (
        historical == accepted
        and historical_decision == runtime.unrelated_decisions["supported-condition"]
    )
    checks["S011"] = runtime.unchanged_during_quarantine and runtime.unchanged_policy_results

    policy, evidence, policy_matches = preventive_metrics(
        runtime, oracle["scoped_policy_cases"], v.AT
    )
    final_scope = point(runtime.cutoffs["shared-control-withdrawn"])
    start = perf_counter_ns()
    portfolio = optimize(session, final_scope, options(), fixture)
    portfolio_ms = (perf_counter_ns() - start) / 1e6
    expected = oracle["portfolio"]
    portfolio_matches = (
        portfolio.recommended is not None
        and portfolio.recommended.cost_units == expected["estimated_cost_units"]
        and portfolio.recommended.downtime_minutes
        == expected["estimated_parallel_downtime_minutes"]
    )
    checks["S012"] = not runtime.provider_available and portfolio_matches and checks["S010"]
    criteria = {
        "initial_state_supported": bool(original.proof_ids)
        and original.status == "MITIGATED_UNDER_POLICY"
        and len(original.findings) == 2
        and all(
            item.applicability_supported and item.asset_relevance_supported
            for item in original.findings
        ),
        "portfolio_matches_oracle": portfolio_matches,
        "both_preventive_modes_match_oracle": policy_matches,
        "isolated_policy_and_read_only_requests": trusted == session.store.export_log(),
    }
    measured = proposal_metrics(runtime, oracle["candidate_labels"])
    latest = EventLog.from_json(trusted)
    output.mkdir(parents=True, exist_ok=True)
    (output / "EventLog.json").write_bytes(trusted)
    candidates = output / "fixture-proposals"
    candidates.mkdir(exist_ok=True)
    for label, raw in runtime.proposal_wires.items():
        (candidates / f"{label}.json").write_bytes(raw)
    cited_evidence = {
        attempt.candidate.proposal.passage.evidence_id
        for attempt in runtime.queue
        if attempt.candidate is not None
    }
    source_point = session.original(point(runtime.cutoffs["source-recorded"]))
    save(
        output / "synthetic-sources.json",
        [source_point.evidence[item].model_dump(mode="json") for item in sorted(cited_evidence)],
    )
    save(
        output / "admission-audit.json", [entry.model_dump(mode="json") for entry in runtime.queue]
    )
    save(output / "guardrail-evidence.json", evidence)
    save(output / "portfolio.json", portfolio.model_dump(mode="json"))
    save(
        output / "composition-timeline.json",
        {
            label: {key: row.model_dump(mode="json") for key, row in entries.items()}
            for label, entries in runtime.trajectory.items()
        },
    )
    save(
        output / "scenario-manifest.json",
        {
            "scenario": SCENARIO,
            "built_on": "72bdcbfcfc61e1ba62e59b06562754ec4b898a03",
            "validated_event_log_checksum": latest.content_sha256,
            "event_log_file_sha256": sha256(trusted).hexdigest(),
            "ontology_fingerprint": session.index.fingerprint,
            "rule_fingerprint": session.pin.fingerprint,
            "admission_policy": POLICY,
            "reviewed_interpretation_sha256": curated_review().interpretation_sha256,
            "proposal_provider": PROVIDER_ID,
            "live_model": False,
            "valid_at": v.AT.isoformat(),
            "cutoffs": runtime.cutoffs,
            "commit_ids": runtime.event_ids,
            "proposal_sha256": {
                key: sha256(wire).hexdigest() for key, wire in runtime.proposal_wires.items()
            },
            "public_oracle_sha256": sha256(
                (adapter / "development-expectations.json").read_bytes()
            ).hexdigest(),
            "change_ids": sorted(fixture.changes),
            "option_ids": sorted(fixture.options),
            "business_constraints": options().model_dump(mode="json"),
        },
    )
    command = output / "command-center"
    command.mkdir(exist_ok=True)
    guards = command_examples(runtime, command)
    criteria["isolated_policy_and_read_only_requests"] &= trusted == session.store.export_log()
    graph = output / "neo4j"
    graph.mkdir(exist_ok=True)
    for label in CASES:
        export = export_projection(runtime, label, guards)
        save(graph / f"{label}.json", export.model_dump(mode="json"))
    save(graph / "Projection.schema.json", Projection.model_json_schema())
    save(
        graph / "ontology-delta.json",
        {
            "ontology_version": original.context.ontology_version,
            "classes": {
                term(kind): [
                    {
                        "predicate_iri": term(name),
                        "range": "http://www.w3.org/2001/XMLSchema#string"
                        if target == "string"
                        else term(target),
                        "role": "derived" if name in OUTPUT else "asserted",
                        "cardinality": cardinality,
                    }
                    for name, target, cardinality in roles
                ]
                for kind, roles in SPEC.items()
            },
            "additional_derived_predicate": term("nexusEligibleMember"),
            "sentinel_new_authoritative_ontology_terms": [],
            "sentinel_external_contracts": [
                "Candidate",
                "Admission",
                "GuardrailRecord",
                "Projection",
            ],
        },
    )
    result: dict[str, object] = {
        "scenario": SCENARIO,
        "passed": sum(checks.values()),
        "total": len(checks),
        "semantic_checks": checks,
        "admission_statuses": {key: row.status for key, row in runtime.controls.items()},
        "development_criteria": criteria,
        "provider": "fixture-driven; unavailable-provider continuation exercised",
        "proposal_stage_comparison": measured,
        "preventive_comparison": policy,
        "authoritative_historical_reconstruction": {
            "exact_combined_assessment": historical == accepted,
            "exact_unrelated_decision": historical_decision
            == runtime.unrelated_decisions["supported-condition"],
            "decision_and_combined_ms_after_initial_log_import": history_ms,
            "fixed_schema_historical": "Combined point-in-time status reported under E at older cutoffs; E has no separate decision archive.",
        },
        "withdrawal_invalidated_combined_derivations": len(
            set(runtime.invalidated_after_withdrawal).intersection(accepted.proof_ids)
        ),
        "portfolio": {
            "status": portfolio.status,
            "units": portfolio.recommended.cost_units if portfolio.recommended else None,
            "minutes": portfolio.recommended.downtime_minutes if portfolio.recommended else None,
            "latency_ms": portfolio_ms,
        },
        "undemonstrated": [
            "Live LLM inference",
            "Person 6 held-out evaluation",
            "Neo4j load and PROFILE",
        ],
    }
    save(output / "results.json", result)
    return result


def command_examples(runtime: Runtime, output: Path) -> tuple[GuardrailRecord, ...]:
    start = point(runtime.cutoffs["supported-condition"])
    recorded = point(runtime.cutoffs["source-recorded"])
    admitted = point(runtime.cutoffs["admitted"])
    final = point(runtime.cutoffs["shared-control-withdrawn"])
    requests: dict[
        str, ListQuery | ProofQuery | ChangeQuery | ReplayQuery | HistoryQuery | OptionsQuery
    ] = {
        "findings": ListQuery(op="list_vulnerability_findings", scope=start),
        "combined": ListQuery(op="list_combined_assessments", scope=admitted),
        "proof": ProofQuery(op="inspect_supporting_proofs", scope=admitted, combined_id=nx.NEW),
        "guardrail-history": ListQuery(op="list_preventive_guardrails", scope=final),
        "block": ChangeQuery(op="evaluate_proposed_change", scope=start, change_id=nx.OMIT),
        "pass": ChangeQuery(
            op="evaluate_proposed_change",
            scope=point(runtime.cutoffs["standby"]),
            change_id=nx.OMIT,
        ),
        "insufficient": ChangeQuery(
            op="evaluate_proposed_change",
            scope=point(runtime.cutoffs["last-withdrawal"]),
            change_id=nx.OMIT,
        ),
        "review": ChangeQuery(
            op="evaluate_proposed_change",
            scope=point(runtime.cutoffs["contradiction"]),
            change_id=nx.OMIT,
        ),
        "replay": ReplayQuery(
            op="replay_evidence_event",
            scope=recorded,
            commit_id=runtime.event_ids[admitted.through_sequence],
        ),
        "historical-decision": HistoryQuery(
            op="reconstruct_historical_decision", scope=start, decision_id=PAYMENTS
        ),
        "options": OptionsQuery(op="compare_defensive_options", scope=final, options=options()),
        "quarantine": ListQuery(op="inspect_quarantine", scope=admitted),
    }
    for schema in (Request, Response, Candidate, Admission, GuardrailRecord):
        save(output / f"{schema.__name__}.schema.json", schema.model_json_schema())
    guards: tuple[GuardrailRecord, ...] = ()
    for label, query in requests.items():
        request = Request(schema_version="sentinel.1", query=query)
        response = run_request(runtime, canonical_json(request))
        if response.error:
            raise ValueError(f"Command Center example {label}: {response.message}")
        save(output / f"{label}.request.json", request.model_dump(mode="json"))
        save(output / f"{label}.response.json", response.model_dump(mode="json"))
        if response.guardrails is not None:
            guards = response.guardrails
    return guards

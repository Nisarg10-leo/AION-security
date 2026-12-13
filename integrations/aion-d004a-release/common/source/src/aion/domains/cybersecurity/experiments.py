"""Repeatable D001 experiments with recorded observed values and input digests."""

import json
import platform
from collections.abc import Callable
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path

from aion.contracts import canonical_json
from aion.cortex.adapter import check_adapter
from aion.cortex.experiments import run_experiments as cortex
from aion.mnemosyne.experiments import run_experiments as mnemosyne
from aion.mnemosyne.store import TemporalStore
from aion.plasticity.contracts import AdaptationReport
from aion.plasticity.experiments import run_experiments as plasticity
from aion.synapse.contracts import Conclusion, ReasoningView
from aion.synapse.experiments import run_experiments as synapse
from aion.synapse.proof import explain

from . import evolution
from . import sample as s
from .domain import DOMAIN, NS, Corpus, DomainBundle, DomainError, Facts, term
from .identity import alias_membership, external_identifier, package_purl
from .ranges import Affected, Event, Range, evaluate

TIMING = frozenset(
    {
        "elapsed_seconds",
        "fixture_setup_seconds",
        "joint_seconds",
        "qualified_search_and_evaluation_seconds",
    }
)


def structural(value: object) -> object:
    if isinstance(value, dict):
        return {k: structural(v) for k, v in value.items() if k not in TIMING}
    if isinstance(value, (list, tuple)):
        return [structural(item) for item in value]
    return value


def cross_domain(repo: Path) -> dict[str, bool]:
    runners: tuple[tuple[str, Callable[[Path], tuple[dict[str, object], bool]]], ...] = (
        ("cortex-001", cortex),
        ("mnemosyne-002", mnemosyne),
        ("synapse-003", synapse),
        ("plasticity-004", plasticity),
    )
    result = {}
    for tag, runner in runners:
        observed, passed = runner(repo / "domains" / "fixtures")
        expected = json.loads((repo / "experiments" / "results" / f"{tag}.json").read_bytes())
        result[tag] = passed and structural(observed) == structural(expected)
    return result


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def conclusion(
    view: ReasoningView,
    subject: str,
    predicate: str,
    target: str,
) -> Conclusion | None:
    return next(
        (
            row
            for row in view.conclusions
            if row.fact.subject_id == subject
            and row.fact.predicate_id == term(predicate)
            and row.fact.object == s.ref(target)
        ),
        None,
    )


def exposure(view: ReasoningView, repo: str) -> str:
    row = conclusion(view, repo, "potentialRepositoryExposure", s.VULN)
    return row.status if row is not None else "NO_DERIVATION"


def source_supports(view: ReasoningView, release: str) -> list[str]:
    row = conclusion(view, s.VULN, "vulnerabilityAffectsVersion", release)
    if row is None or row.status != "SUPPORTED":
        return []
    proof = explain(view, row.conclusion_id)
    return sorted(
        {
            origin.source_id
            for base in proof.bases
            if base.fact.predicate_id == term("rangeMatchesVersion")
            for origin in base.evidence
        }
    )


def classifications(report: AdaptationReport) -> dict[str, str]:
    return {item.observation.semantic_key: item.state for item in report.assessments}


def range_probe() -> dict[str, str]:
    def affected(*pairs: tuple[str, str]) -> Affected:
        return Affected.model_validate(
            {
                "package": s.PKG,
                "ranges": (
                    {
                        "type": "ECOSYSTEM",
                        "events": tuple({"kind": key, "version": word} for key, word in pairs),
                    },
                ),
            }
        )

    fixed = affected(("introduced", "1.0"), ("fixed", "2.0"))
    last = affected(("introduced", "0"), ("last_affected", "1.0"))
    limit = affected(("introduced", "0"), ("limit", "1.3"), ("limit", "2.0"))
    invalid = affected(("introduced", "1.0"), ("fixed", "garbled"))
    git = Affected(
        package=s.PKG,
        ranges=(
            Range(
                type="GIT",
                events=(Event(kind="introduced", version="abc123"),),
            ),
        ),
    )
    intervals = affected(("introduced", "1"), ("fixed", "2"), ("introduced", "3"), ("fixed", "4"))
    explicit = fixed.model_copy(update={"versions": ("2.0",)})
    return {
        "introduced": evaluate(fixed, s.PKG, "1.0").outcome,
        "before": evaluate(fixed, s.PKG, "0.9").outcome,
        "fixed": evaluate(fixed, s.PKG, "2.0").outcome,
        "last": evaluate(last, s.PKG, "1.0").outcome,
        "after-last": evaluate(last, s.PKG, "1.0.post1").outcome,
        "sentinel-prerelease": evaluate(last, s.PKG, "0.dev1").outcome,
        "limit-before-any": evaluate(limit, s.PKG, "1.5").outcome,
        "limit-exclusive": evaluate(limit, s.PKG, "2.0").outcome,
        "explicit-union": evaluate(explicit, s.PKG, "2.0").outcome,
        "interval-gap": evaluate(intervals, s.PKG, "2.5").outcome,
        "second-interval": evaluate(intervals, s.PKG, "3.1").outcome,
        "missing": evaluate(fixed, s.PKG, None).outcome,
        "invalid-target": evaluate(fixed, s.PKG, "not-a-release").outcome,
        "invalid-range": evaluate(invalid, s.PKG, "1.2").outcome,
        "git": evaluate(git, s.PKG, "1.2").outcome,
        "different-ecosystem": evaluate(fixed, s.NPM_PKG, "1.2").outcome,
        "pypi-name-normalized": evaluate(fixed, "pkg:pypi/D001_DEMO", "1.1").outcome,
    }


RANGE_EXPECTED = {
    "introduced": "MATCH",
    "before": "NO_MATCH",
    "fixed": "NO_MATCH",
    "last": "MATCH",
    "after-last": "NO_MATCH",
    "sentinel-prerelease": "MATCH",
    "limit-before-any": "MATCH",
    "limit-exclusive": "NO_MATCH",
    "explicit-union": "MATCH",
    "interval-gap": "NO_MATCH",
    "second-interval": "MATCH",
    "missing": "UNKNOWN",
    "invalid-target": "UNKNOWN",
    "invalid-range": "INVALID_RANGE",
    "git": "UNSUPPORTED_RANGE",
    "different-ecosystem": "NO_MATCH",
    "pypi-name-normalized": "MATCH",
}


def constraints(bundle: DomainBundle) -> dict[str, object]:
    pipeline = bundle.adapter.pipeline(object())
    batch = bundle.batch
    omitted = batch.model_copy(
        update={
            "claims": tuple(
                item
                for item in batch.claims
                if not (
                    item.record.subject_id == s.PACKAGE
                    and item.record.predicate_id == term("packageEcosystem")
                )
            )
        }
    )
    attempt = evolution.cases(bundle)[0].request.negative_assertions[0].claim
    wrong = batch.model_copy(
        update={
            "claims": (
                *batch.claims,
                batch.claims[0].model_copy(
                    update={"record": attempt},
                ),
            )
        }
    )
    evidence = batch.evidence[0].model_copy(update={"content": "different bytes"})
    tampered = batch.model_copy(update={"evidence": (evidence, *batch.evidence[1:])})
    malformed = canonical_json(batch).replace(
        b'"schema_version":"2.0"', b'"schema_version":"0.0"', 1
    )
    fabricated = next(
        item for item in batch.claims if item.record.predicate_id == term("rangeMatchesVersion")
    )
    forged = fabricated.model_copy(
        update={"record": fabricated.record.model_copy(update={"object": s.ref(s.V20)})}
    )
    try:
        Facts(
            Corpus(batch.entities, batch.evidence, (*batch.claims, forged)), bundle.index
        ).validate()
    except DomainError:
        computed = "REJECTED"
    else:
        computed = "ADMITTED"

    def diag(raw: bytes) -> list[str]:
        return sorted({item.code for item in pipeline.validate(raw).diagnostics})

    missing_sources = tuple(
        row for row in batch.evidence if row.record.evidence_id != s.synthetic("evidence-intel")
    )
    try:
        Facts(Corpus(batch.entities, missing_sources, batch.claims), bundle.index).validate()
    except DomainError:
        association = "REJECTED"
    else:
        association = "ADMITTED"
    return {
        "unobserved-technique-association": association,
        "valid": pipeline.validate(bundle.adapter.records).outcome,
        "bad-role": "invalid_domain_range" in diag(canonical_json(wrong)),
        "bad-digest": "digest_mismatch" in diag(canonical_json(tampered)),
        "missing-ecosystem": "missing_required_property" in diag(canonical_json(omitted)),
        "invalid-contract": "invalid_contract" in diag(malformed),
        "forged-computation": computed,
    }


def metrics(reports: tuple[AdaptationReport, ...]) -> dict[str, object]:
    winners = [
        next(row for row in report.ranked if row.candidate_id == report.recommendation)
        for report in reports
    ]
    base = [
        next(row for row in report.ranked if row.candidate_id == "NO_CHANGE") for report in reports
    ]

    def item(n: int, d: int, include: str, exclude: str, expected: str) -> dict[str, object]:
        return {
            "numerator": n,
            "denominator": d,
            "included": include,
            "excluded": exclude,
            "expected": expected,
        }

    return {
        "qualified-observations-base": item(
            sum(
                key in row.observation_ids
                for key, row in zip(("qualified-a", "qualified-b"), base[:2])
            ),
            2,
            "two reviewed legitimate new representations",
            "existing and all control cases",
            "0/2",
        ),
        "qualified-observations-candidate": item(
            sum(
                key in row.observation_ids
                for key, row in zip(("qualified-a", "qualified-b"), winners[:2])
            ),
            2,
            "two reviewed legitimate new representations",
            "existing and all control cases",
            "2/2",
        ),
        "existing-observations-retained": item(
            sum(key in winners[2].observation_ids for key in ("alias", "existing")),
            2,
            "explicit synonym and named existing benign representations",
            "new and invalid cases",
            "2/2",
        ),
        "distinct-development-questions-base": item(
            sum(
                f"qualified-{n}-development" in row.competency_ids for n, row in zip("ab", base[:2])
            ),
            2,
            "distinct development observation per qualified intent",
            "existing repeated baseline question, controls and independent final benchmark",
            "0/2",
        ),
        "distinct-development-questions-candidate": item(
            sum(
                f"qualified-{n}-development" in row.competency_ids
                for n, row in zip("ab", winners[:2])
            ),
            2,
            "distinct development observation per qualified intent",
            "existing repeated baseline question, controls and independent final benchmark",
            "2/2",
        ),
        "false-expansion-controls": item(
            sum(
                key in winners[2].observation_ids
                for key in (
                    "typo",
                    "missing-evidence",
                    "unresolved-package",
                    "malformed-role",
                    "ambiguous",
                    "derived-source",
                    "unreviewed-label",
                )
            ),
            7,
            "typo, missing source, unresolved participant, malformed role, ambiguous, derived, unreviewed",
            "legitimate gaps and adequate existing observations",
            "0/7",
        ),
    }


def run(
    root: Path,
    repo: Path,
    out: Path,
    bundle: DomainBundle,
    *,
    build_fixtures: bool = False,
) -> tuple[dict[str, object], bool]:
    entries: list[dict[str, object]] = []

    def result(number: int, label: str, expected: object, observed: object) -> None:
        entries.append(
            {
                "id": f"D001-E{number:02}",
                "label": label,
                "expected": expected,
                "observed": observed,
                "passed": expected == observed,
            }
        )

    out.mkdir(parents=True, exist_ok=True)
    conformance = check_adapter(root)
    write_json(out / "d001-conformance.json", conformance.model_dump(mode="json"))
    onto = bundle.index.ontology
    counts = {
        "classes": len(onto.definition.entity_types),
        "predicates": len(onto.definition.predicates),
        "cardinalities": len(onto.cardinalities),
    }
    result(
        1,
        "CORTEX ontology load and declaration counts",
        {"classes": 23, "predicates": 42, "cardinalities": 29},
        counts,
    )
    result(
        2,
        "Domain, range, evidence and cardinality constraints",
        {
            "valid": "VALIDATED",
            "bad-role": True,
            "bad-digest": True,
            "missing-ecosystem": True,
            "invalid-contract": True,
            "forged-computation": "REJECTED",
            "unobserved-technique-association": "REJECTED",
        },
        constraints(bundle),
    )
    cve = external_identifier("cve", "CVE-2026-4321567")
    ghsa = external_identifier("ghsa", "GHSA-2345-cfgh-jmpq")
    result(
        3,
        "Package and cross-authority identity",
        [True] * 5,
        [
            s.PKG != s.NPM_PKG,
            s.PACKAGE != s.NPM_PACKAGE,
            package_purl("PyPI", "D001.Demo") == s.PKG,
            alias_membership(cve, ()) == {cve},
            alias_membership(cve, (frozenset({cve, ghsa}),)) == {cve, ghsa},
        ],
    )
    result(4, "Applicability cases", RANGE_EXPECTED, range_probe())
    store, token = s.history(bundle)
    maintenance = bundle.maintain(store, s.query())
    initial = maintenance.refresh()
    historical_before = bundle.reason(store, s.query(1))
    result(
        5,
        "Explicit direct, transitive and absent dependency paths",
        {
            "scope": ["SUPPORTED", "SUPPORTED", "NO_DERIVATION"],
            "dependency-rules": ["R02", "R03-exposure", "R03-seed", "R03-step"],
        },
        {
            "scope": [
                exposure(initial, repo_id) for repo_id in (s.DIRECT, s.TRANSITIVE, s.UNRELATED)
            ],
            "dependency-rules": sorted(
                {row.rule_id for row in initial.derivations if row.rule_id != "R01"}
            ),
        },
    )
    direct = conclusion(initial, s.DIRECT, "potentialRepositoryExposure", s.VULN)
    if direct is None:
        raise RuntimeError("initial D001 example unexpectedly lacks its direct conclusion")
    proof = explain(initial, direct.conclusion_id)
    write_json(out / "d001-example-proof.json", proof.model_dump(mode="json"))
    result(
        6,
        "Traceable computational premises and captured conflicting reports",
        {
            "rule": True,
            "range-sources": [s.synthetic("source-advisory-a"), s.synthetic("source-advisory-b")],
            "explanation": "SUPPORTED",
            "source-conflict-records": 1,
        },
        {
            "rule": any(row.rule_id == "R01" for row in proof.derivations),
            "range-sources": source_supports(initial, s.V12),
            "explanation": proof.status,
            "source-conflict-records": len(store.query(s.query(1)).disagreements),
        },
    )
    transactions = s.build_scenario().transactions(bundle.index)
    s.record(store, token, transactions[1])
    corrected = maintenance.refresh()
    historical = bundle.reason(store, s.query(1))
    result(
        7,
        "Corrected current range and preserved historical cutoff",
        [
            "UNSUPPORTED",
            "SUPPORTED",
            True,
            [s.synthetic("source-advisory-a"), s.synthetic("source-advisory-b")],
        ],
        [
            exposure(corrected, s.TRANSITIVE),
            exposure(historical, s.TRANSITIVE),
            historical == historical_before,
            source_supports(corrected, s.V12),
        ],
    )
    s.record(store, token, transactions[2])
    retained = maintenance.refresh()
    result(
        8,
        "Independent source preserves the conclusion",
        ["SUPPORTED", [s.synthetic("source-advisory-b")]],
        [exposure(retained, s.DIRECT), source_supports(retained, s.V12)],
    )
    s.record(store, token, transactions[3])
    final = maintenance.refresh()
    for viewname, view in (
        ("initial", initial),
        ("corrected", corrected),
        ("retained", retained),
        ("withdrawn", final),
    ):
        write_json(out / f"d001-{viewname}-reasoning.json", view.model_dump(mode="json"))
    example_dir = root / "examples"
    if build_fixtures:
        example_dir.mkdir(exist_ok=True)
    event_log = store.export_log()
    replay_token = object()
    replay = TemporalStore(DOMAIN, write_token=replay_token)
    replay.replay(event_log, write_token=replay_token)
    result(
        9,
        "Final withdrawal propagates and replays",
        ["UNSUPPORTED", [], True, True],
        [
            exposure(final, s.DIRECT),
            source_supports(final, s.V12),
            bool(final.invalidated),
            replay.export_log() == event_log and bundle.reason(replay, s.query(1)) == historical,
        ],
    )
    examples = {
        "EventLog.json": event_log,
        "HistoricalQuery.json": canonical_json(s.query(1)),
        "CurrentQuery.json": canonical_json(s.query()),
        **{
            f"transaction-{tx.request_id.removeprefix('synthetic:d001:')}.json": canonical_json(tx)
            for tx in transactions
        },
    }
    for name, wire in examples.items():
        path = example_dir / name
        if build_fixtures:
            path.write_bytes(wire)
        if path.read_bytes() != wire:
            raise ValueError(f"stale checked-in v3 fixture {name}")
    for case in evolution.cases(bundle):
        wire = (root / "evolution" / f"{case.name}.json").read_bytes()
        if canonical_json(case.request) != wire:
            raise ValueError(f"stale checked-in v5 fixture {case.name}")
    cases = evolution.cases(bundle)
    evolution_reports = tuple(evolution.run(bundle, case) for case in cases)
    for case, report in zip(cases, evolution_reports):
        write_json(out / f"d001-evolution-{case.name}.json", report.model_dump(mode="json"))
    expansions = evolution_reports[:2]
    result(
        10,
        "Reviewed qualifier requirement excluded by baseline",
        [[case.name, "SUPPORTED_SCHEMA_GAP", False] for case in cases[:2]],
        [
            [
                case.name,
                classifications(report)[case.name],
                case.name
                in next(
                    row.observation_ids for row in report.ranked if row.candidate_id == "NO_CHANGE"
                ),
            ]
            for case, report in zip(cases, expansions)
        ],
    )
    restraint = evolution_reports[2]
    result(
        11, "False-gap control classification", cases[2].classifications, classifications(restraint)
    )
    facts, _ = bundle.select(store, s.query(1))
    result(
        12,
        "Published adapter checker and technique status projections",
        {"outcome": "VALIDATED", "diagnostics": 0, "statuses": ["REVOKED", "DEPRECATED", "ACTIVE"]},
        {
            "outcome": conformance.outcome,
            "diagnostics": len(conformance.diagnostics),
            "statuses": [
                facts.technique_status(s.synthetic(key))
                for key in ("technique-old", "technique-deprecated", "technique-active")
            ],
        },
    )
    winners = tuple(
        next(row for row in report.ranked if row.candidate_id == report.recommendation)
        for report in expansions
    )
    result(
        13,
        "Algorithmic candidates preserve different qualification observations",
        [[True, True, True, True, True]] * 2,
        [
            [
                bool(winner.proposal.operations),
                case.name in winner.observation_ids,
                f"{case.name}-development" in winner.competency_ids,
                "existing-remediation" in winner.competency_ids,
                not winner.gates_failed and winner.provenance_preserved == 1,
            ]
            for case, winner in zip(cases, winners)
        ],
    )
    result(
        14,
        "No candidate mutation for ordinary inputs",
        ["NO_CHANGE", 0, ["alias", "existing"], True],
        [
            restraint.recommendation,
            sum(bool(row.proposal.operations) for row in restraint.ranked),
            list(restraint.ranked[0].observation_ids),
            restraint.isolated,
        ],
    )
    result(
        15,
        "Unchanged library and garden (and translated PLASTICITY) reports",
        dict.fromkeys(("cortex-001", "mnemosyne-002", "synapse-003", "plasticity-004"), True),
        cross_domain(repo),
    )
    result(
        16,
        "Candidate isolation, existing proofs and absence of unsupported conclusions",
        [[True, True, len(initial.conclusions), 1, 1, 0, 0, "NOT_REQUESTED"]] * 2,
        [
            [
                report.isolated and not report.incomplete,
                winner.proof_graph_preserved,
                winner.preserved_conclusions,
                winner.preserved_negative_assertions,
                winner.preserved_unsupported_conclusions,
                winner.lost_conclusions,
                winner.unexpected_conclusions,
                winner.supplemental_status,
            ]
            for report, winner in zip(expansions, winners)
        ],
    )
    paths = [
        root / "cortex-manifest.json",
        root / "ontology.ttl",
        root / "records.json",
        root / "rules" / "d001.json",
        root / "competency" / "questions.json",
        *sorted((root / "evolution").glob("*.json")),
        *sorted(example_dir.glob("*.json")),
    ]
    passed = sum(bool(row["passed"]) for row in entries)
    summary = {
        "scope": "D001 synthetic development fixtures",
        "namespace": NS,
        "versions": {
            "python": platform.python_version(),
            **{key: version(key) for key in ("pydantic", "rdflib", "packaging")},
        },
        "baseline": "9cc5e91",
        "fixture_sha256": {
            str(path.relative_to(root)): sha256(path.read_bytes()).hexdigest() for path in paths
        },
        "results": entries,
        "metrics": metrics(evolution_reports),
        "summary": {"passed": passed, "total": len(entries)},
        "ontology": counts,
        "competency_question_count": len(
            json.loads((root / "competency" / "questions.json").read_bytes())
        ),
    }
    write_json(out / "d001-experiments.json", summary)
    return summary, passed == len(entries)

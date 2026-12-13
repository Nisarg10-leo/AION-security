"""Reproducible controlled PLASTICITY checks and ranking evidence."""

from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
from platform import python_version
from time import perf_counter

from aion.contracts import canonical_json
from aion.contracts.knowledge import EntityReference
from aion.cortex.adapter import ADAPTER_FILES
from aion.cortex.limits import MAX_JSON_BYTES, read_bounded
from aion.cortex.registry import OntologyIndex
from aion.synapse.evaluator import Limits

from .contracts import (
    AdaptationReport,
    AddConstraint,
    CandidateEvaluation,
    CandidateSet,
    Proposal,
    Qualified,
)
from .evaluation import evaluate
from .fixtures import Fixture, load
from .generation import GenerationContext, SearchLimits
from .reference_fixture import accepts as accepts_reference
from .reference_fixture import load_reference


@dataclass(frozen=True, slots=True)
class SuppliedProvider:
    """Local interchange stub used to test hostile or redundant proposal bytes."""

    data: bytes

    def propose(self, context: GenerationContext) -> bytes:
        return self.data


def _run(
    fixture: Fixture,
    *keys: str,
    provider: SuppliedProvider | None = None,
    search: SearchLimits = SearchLimits(),
    reasoning: Limits = Limits(),
) -> AdaptationReport:
    return evaluate(
        fixture.store,
        fixture.query,
        fixture.rules,
        fixture.pin,
        canonical_json(fixture.subset(*keys)),
        policy=fixture.policy,
        provider=provider,
        search=search,
        reasoning=reasoning,
    )


def winner(report: AdaptationReport) -> CandidateEvaluation:
    return next(item for item in report.ranked if item.candidate_id == report.recommendation)


def _ops(item: CandidateEvaluation) -> list[str]:
    return sorted(op.op for op in item.proposal.operations)


def _category(fixture: Fixture) -> dict[str, object]:
    basic = _run(fixture, "category")
    subclass = _run(fixture, "subcategory")
    return {
        "gap": basic.assessments[0].state,
        "class_operations": _ops(winner(basic)),
        "subclass_operations": _ops(winner(subclass)),
        "category_coverage": len(winner(basic).observation_ids),
    }


def _relation(fixture: Fixture) -> dict[str, object]:
    obj = _run(fixture, "relation")
    literal = _run(fixture, "datatype")
    return {
        "object_operator": _ops(winner(obj)),
        "datatype_operator": _ops(winner(literal)),
        "one_object_observation": len(winner(obj).observation_ids) == 1,
    }


def _qualified(report: AdaptationReport, independent: OntologyIndex) -> dict[str, object]:
    selected = winner(report)
    (item,) = selected.reinterpretations
    req = item.observation.requirement
    if not isinstance(req, Qualified):
        raise ValueError("fixture did not provide a qualified requirement")
    emitted = {
        entry.observation.record.predicate_id: entry.observation.record for entry in item.claims
    }
    match = item.representation
    shape_ok = False
    reference_ok = False
    negative_reference = False
    if match.kind == "qualified":
        shape_ok = (
            emitted[match.subject_role].object
            == EntityReference(kind="entity", entity_id=req.subject_id)
            and emitted[match.object_role].object == req.object
            and emitted[match.qualifier_role].object == req.qualifier
            and len({claim.subject_id for claim in emitted.values()}) == 1
        )
        qualifier = emitted[match.qualifier_role].object
        role_name = (
            "entityQualifier"
            if isinstance(qualifier, EntityReference)
            else qualifier.datatype.rsplit("#", 1)[-1] + "Qualifier"
        )
        witness = (
            ("subject", emitted[match.subject_role].object),
            ("object", emitted[match.object_role].object),
            (role_name, qualifier),
        )
        reference_ok = accepts_reference(independent, witness)
        negative_reference = not accepts_reference(independent, witness[:-1])
    return {
        "independent_reference": reference_ok,
        "missing_qualifier_rejected": negative_reference,
        "three_role_claims": len(emitted) == 3 and shape_ok,
        "classes": selected.added_classes,
        "properties": selected.added_properties,
        "source_preserved": selected.provenance_preserved == 1,
    }


def _reuse(fixture: Fixture) -> dict[str, object]:
    report = _run(fixture, "alias", "typo", "label")
    return {
        "states": [item.state for item in report.assessments],
        "no_change": report.recommendation == "NO_CHANGE",
        "already_covered": len(winner(report).observation_ids),
    }


def _false_gaps(fixture: Fixture) -> dict[str, object]:
    report = _run(fixture, "invalid", "missing", "inferred", "participant")
    malformed_rejected = False
    try:
        evaluate(
            fixture.store,
            fixture.query,
            fixture.rules,
            fixture.pin,
            '{"schema_version":"5.0","observations":[{}]}',
        )
    except ValueError:
        malformed_rejected = True
    return {
        "states": [item.state for item in report.assessments],
        "extension_count": len(report.ranked) - 1,
        "no_change": report.recommendation == "NO_CHANGE",
        "malformed_rejected": malformed_rejected,
    }


def _diversity(report: AdaptationReport) -> dict[str, object]:
    choices = [item for item in report.ranked if item.proposal.operations and not item.gates_failed]
    return {
        "choices": len(choices),
        "structural_sizes": sorted(len(item.proposal.operations) for item in choices),
        "all_preserve_the_observation": all(len(item.observation_ids) == 1 for item in choices),
    }


def _coverage(report: AdaptationReport) -> dict[str, object]:
    baseline = next(item for item in report.ranked if item.candidate_id == "NO_CHANGE")
    best = winner(report)
    return {
        "before": len(baseline.observation_ids),
        "after": len(best.observation_ids),
        "before_questions": len(baseline.competency_ids),
        "after_questions": len(best.competency_ids),
    }


def _regression(report: AdaptationReport) -> dict[str, object]:
    best = winner(report)
    return {
        "assertions_preserved": best.preserved_assertions,
        "negatives_preserved": best.preserved_negative_assertions,
        "proofs_preserved": best.proof_graph_preserved,
        "unsupported_preserved": best.preserved_unsupported_conclusions,
        "conclusions_preserved": best.preserved_conclusions,
        "unexpected": best.unexpected_conclusions,
        "lost": best.lost_conclusions,
    }


def _adversarial(fixture: Fixture) -> dict[str, object]:
    ontology = fixture.store.reasoning_snapshot(fixture.query).ontology
    shape = next(
        item for item in ontology.cardinalities if item.predicate_id in ontology.protected_ids
    )
    attack = Proposal(
        operations=(
            AddConstraint(
                op="add_constraint",
                class_id=shape.class_id,
                predicate_id=shape.predicate_id,
                minimum=0,
                maximum=256,
            ),
        )
    )
    provider = SuppliedProvider(
        canonical_json(CandidateSet(schema_version="5.0", proposals=(attack,)))
    )
    result = _run(fixture, "relation", provider=provider)
    rejected = next(item for item in result.ranked if item.proposal.operations)
    return {
        "blocked": any("protected" in issue for issue in rejected.gates_failed),
        "no_change": result.recommendation == "NO_CHANGE",
    }


def _structural(report: AdaptationReport) -> dict[str, object]:
    best = winner(report)
    variants = [
        item for item in report.ranked if item.proposal.operations and not item.gates_failed
    ]
    same = {(len(item.observation_ids), len(item.competency_ids)) for item in variants}
    return {
        "equal_coverage": len(same) == 1,
        "chosen_operations": len(best.proposal.operations),
        "larger_operations": max(len(item.proposal.operations) for item in variants),
    }


def _resources(fixture: Fixture) -> dict[str, object]:
    bounded = _run(fixture, "qualified", search=SearchLimits(max_candidates=1))
    policy = _run(fixture, "qualified", reasoning=Limits(max_steps=1))
    return {
        "search_incomplete": bounded.incomplete,
        "search_recommendation": bounded.recommendation,
        "reasoning_incomplete": policy.incomplete,
        "reasoning_recommendation": policy.recommendation,
    }


def run_experiments(root: Path) -> tuple[dict[str, object], bool]:
    results: dict[str, object] = {}
    independent, independent_digest = load_reference(root / "plasticity" / "reference.ttl")
    inputs = {}
    examples = {}
    metrics = {}
    for domain in ("library", "garden", "translated"):
        path = root / ("library" if domain == "translated" else domain) / "cortex"
        fixture = load(path, rename=domain == "translated")
        trusted = sha256(fixture.store.export_log()).hexdigest()
        inputs[domain] = {
            "files": {
                name: sha256(read_bounded(path / name, MAX_JSON_BYTES)).hexdigest()
                for name in ADAPTER_FILES
            },
            "temporal_log": trusted,
            "ontology": fixture.store.reasoning_snapshot(fixture.query)
            .knowledge.ontologies[0]
            .fingerprint,
            "rules": fixture.pin.fingerprint,
            "observations": sha256(canonical_json(fixture.request)).hexdigest(),
        }
        domain_results: dict[str, object] = {}

        def measure(
            key: str, function: Callable[[], dict[str, object]], expected: dict[str, object]
        ) -> None:
            start = perf_counter()
            actual = function()
            domain_results[key] = {
                "status": "PASS" if actual == expected else "FAIL",
                "expected": expected,
                "observed": actual,
                "elapsed_seconds": round(perf_counter() - start, 6),
            }

        start = perf_counter()
        joint = _run(
            fixture,
            "category",
            "relation",
            "qualified",
            "alias",
            "typo",
            "label",
            "invalid",
            "missing",
            "inferred",
            "participant",
        )
        joint_duration = perf_counter() - start
        qualified_started = perf_counter()
        qualified = _run(fixture, "qualified")
        qualified_duration = perf_counter() - qualified_started
        measure(
            "P001",
            lambda: _category(fixture),
            {
                "gap": "SUPPORTED_SCHEMA_GAP",
                "class_operations": ["add_class"],
                "subclass_operations": ["add_subclass"],
                "category_coverage": 1,
            },
        )
        measure(
            "P002",
            lambda: _relation(fixture),
            {
                "object_operator": ["add_object_property"],
                "datatype_operator": ["add_datatype_property"],
                "one_object_observation": True,
            },
        )
        measure(
            "P003",
            lambda: _qualified(qualified, independent),
            {
                "three_role_claims": True,
                "classes": 1,
                "properties": 3,
                "source_preserved": True,
                "independent_reference": True,
                "missing_qualifier_rejected": True,
            },
        )
        measure(
            "P004",
            lambda: _reuse(fixture),
            {
                "states": ["NO_GAP", "MAPPING_ERROR", "SUSPECTED_SCHEMA_GAP"],
                "no_change": True,
                "already_covered": 1,
            },
        )
        measure(
            "P005",
            lambda: _false_gaps(fixture),
            {
                "states": [
                    "MAPPING_ERROR",
                    "MISSING_INFORMATION",
                    "UNSUPPORTED_ASSERTION",
                    "MISSING_INFORMATION",
                ],
                "extension_count": 0,
                "no_change": True,
                "malformed_rejected": True,
            },
        )
        measure(
            "P006",
            lambda: _diversity(qualified),
            {"choices": 2, "structural_sizes": [4, 7], "all_preserve_the_observation": True},
        )
        measure(
            "P007",
            lambda: _coverage(joint),
            {"before": 1, "after": 4, "before_questions": 0, "after_questions": 2},
        )
        measure(
            "P008",
            lambda: _regression(joint),
            {
                "assertions_preserved": 5,
                "negatives_preserved": 1,
                "proofs_preserved": True,
                "unsupported_preserved": 1,
                "conclusions_preserved": 5,
                "unexpected": 0,
                "lost": 0,
            },
        )
        measure("P009", lambda: _adversarial(fixture), {"blocked": True, "no_change": True})
        measure(
            "P010",
            lambda: {
                "isolated": joint.isolated,
                "event_bytes_preserved": trusted == sha256(fixture.store.export_log()).hexdigest(),
                "original_pin_preserved": fixture.rules.resolve(fixture.pin).version
                == fixture.pin.version,
            },
            {"isolated": True, "event_bytes_preserved": True, "original_pin_preserved": True},
        )
        measure(
            "P011",
            lambda: _structural(qualified),
            {"equal_coverage": True, "chosen_operations": 4, "larger_operations": 7},
        )
        measure(
            "P012",
            lambda: {
                "composed_operators": len(winner(joint).proposal.operations),
                "unseen_questions": len(winner(joint).competency_ids),
                "translated_namespace_used": (winner(joint).candidate_version or "").startswith(
                    "https://synthetic.example/translated/"
                ),
            },
            {
                "composed_operators": 6,
                "unseen_questions": 2,
                "translated_namespace_used": domain == "translated",
            },
        )
        domain_results["P013"] = {
            "status": "DEFERRED",
            "reason": "optional sequential branch pinning reserved for HOMEOSTASIS",
        }
        measure(
            "P014",
            lambda: _resources(fixture),
            {
                "search_incomplete": True,
                "search_recommendation": "NO_CHANGE",
                "reasoning_incomplete": True,
                "reasoning_recommendation": "NO_CHANGE",
            },
        )
        selected = winner(joint)
        predicted = {
            row.observation.semantic_key
            for row in joint.assessments
            if row.state == "SUPPORTED_SCHEMA_GAP"
        }
        labels = {"category", "relation", "qualified"}
        selected_keys = {row.observation.semantic_key for row in selected.reinterpretations}
        controls = {row.observation.semantic_key for row in joint.assessments} - labels
        metrics[domain] = {
            "gap_precision": {"numerator": len(predicted & labels), "denominator": len(predicted)},
            "gap_recall": {"numerator": len(predicted & labels), "denominator": len(labels)},
            "false_mutation_rate": {
                "numerator": len(selected_keys & controls),
                "denominator": len(controls),
            },
            "representation_coverage": {
                "before": len(
                    next(
                        row.observation_ids
                        for row in joint.ranked
                        if row.candidate_id == "NO_CHANGE"
                    )
                ),
                "after": len(selected.observation_ids),
                "denominator": len(joint.assessments),
            },
            "development_competency": {
                "before": len(
                    next(
                        row.competency_ids
                        for row in joint.ranked
                        if row.candidate_id == "NO_CHANGE"
                    )
                ),
                "after": len(selected.competency_ids),
                "denominator": len(fixture.subset("category", "relation", "qualified").questions),
            },
            "preservation": _regression(joint),
            "preservation_denominators": {
                "admitted_assertions": len(
                    fixture.store.reasoning_snapshot(fixture.query).all_claims
                ),
                "negative_assertions": len(fixture.request.negative_assertions),
                "unsupported_conclusions": len(fixture.request.unsupported_conclusions),
                "supported_conclusions": next(
                    row.preserved_conclusions
                    for row in joint.ranked
                    if row.candidate_id == "NO_CHANGE"
                ),
            },
            "classes": selected.added_classes,
            "properties": selected.added_properties,
            "generated_extensions": sum(bool(row.proposal.operations) for row in joint.ranked),
            "joint_seconds": round(joint_duration, 6),
            "qualified_search_and_evaluation_seconds": round(qualified_duration, 6),
            "provenance_checks": selected.provenance_preserved,
            "provenance_denominator": len(selected.reinterpretations),
            "isolated": joint.isolated,
        }
        examples[domain] = {
            "base_version": joint.base_version,
            "base_sha256": joint.base_fingerprint,
            "source_observation": next(
                row.observation.model_dump(mode="json")
                for row in joint.assessments
                if row.observation.semantic_key == "qualified"
            ),
            "observed_gap_states": [row.state for row in joint.assessments],
            "recommended": joint.recommendation,
            "proposal": selected.proposal.model_dump(mode="json"),
            "semantic_diff": selected.added_definitions,
            "new_representations": selected.observation_ids,
            "candidate_pin": selected.candidate_rule_pin.model_dump(mode="json")
            if selected.candidate_rule_pin
            else None,
        }
        results[domain] = domain_results
    summary: dict[str, object] = {
        "versions": {
            "python": python_version(),
            "pydantic": version("pydantic"),
            "rdflib": version("rdflib"),
        },
        "inputs": inputs,
        "independent_reference_sha256": independent_digest,
        "results": results,
        "metrics": metrics,
        "examples": examples,
        "limitations": [
            "Reviewed synthetic intents and development questions; no held-out or downstream model evaluation.",
            "P003, P006–P008 and P010–P012 include inspection of previously evaluated candidates; joint evaluation time is reported separately.",
        ],
    }
    return summary, all(
        cell["status"] in {"PASS", "DEFERRED"}
        for domain_results in results.values()
        if isinstance(domain_results, dict)
        for cell in domain_results.values()
    )

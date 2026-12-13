"""D001 development scenarios exercised by the released PLASTICITY evaluator."""

from dataclasses import dataclass
from pathlib import Path

from aion.contracts import canonical_json
from aion.cortex.contracts import EvidenceInput
from aion.plasticity.contracts import (
    AdaptationReport,
    AdaptationRequest,
    Binary,
    DevelopmentQuestion,
    NegativeAssertion,
    Observation,
    PredicateMapping,
    Qualified,
    Requirement,
    SemanticMapping,
)
from aion.plasticity.evaluation import evaluate
from aion.plasticity.gaps import AssessmentPolicy, review_key
from aion.synapse.contracts import Fact

from . import sample as s
from .domain import DomainBundle, term


@dataclass(frozen=True, slots=True)
class Case:
    name: str
    request: AdaptationRequest
    policy: AssessmentPolicy
    classifications: dict[str, str]


def cases(bundle: DomainBundle) -> tuple[Case, ...]:
    evidence = {item.record.evidence_id: item for item in bundle.batch.evidence}
    existing = next(
        item.record
        for item in bundle.batch.claims
        if item.record.predicate_id == term("vulnerabilityHasRemediation")
    )

    def observed(
        key: str,
        requirement: Requirement,
        source: EvidenceInput,
        *,
        predicate: str | None = None,
        identifier: str | None = None,
    ) -> Observation:
        return Observation(
            observation_id=identifier or key,
            semantic_key=key,
            requirement=requirement,
            original_term=predicate,
            original_description=source.content,
            source_id=source.record.source_id,
            source_record_id=source.record.source_record_id,
            source_fingerprint=source.record.source_fingerprint,
            source_times=s.source_times(),
            recorded_at=s.COMMIT,
            valid_time=s.VALID,
            evidence_ids=(source.record.evidence_id,),
            extraction_method="synthetic-structured-observation",
        )

    def source(label: str) -> EvidenceInput:
        return evidence[s.synthetic("evidence-" + label)]

    def mapping(key: str, predicate: str) -> SemanticMapping:
        return SemanticMapping(
            semantic_key=key,
            representation=PredicateMapping(kind="binary", predicate_id=term(predicate)),
        )

    remediation = Binary(kind="binary", subject_id=s.VULN, object=s.ref(s.REMEDIATION))
    already = observed("existing", remediation, source("a1"), predicate=existing.predicate_id)
    wrong = existing.model_copy(
        update={
            "claim_id": s.synthetic("invalid-domain-range"),
            "predicate_id": term("repositoryHasDependency"),
            "subject_id": s.DIRECT,
            "object": s.ref(s.V12),
        }
    )
    negative = NegativeAssertion(check_id="typed-dependency-negative", claim=wrong)
    absent = Fact(
        subject_id=s.UNRELATED,
        predicate_id=term("potentialRepositoryExposure"),
        object=s.ref(s.VULN),
    )
    baseline_question = DevelopmentQuestion(
        question_id="existing-remediation",
        observation=already.model_copy(update={"observation_id": "question-existing"}),
    )

    result = []
    for name, version_or_remediation, setting, other_target, other_setting in (
        ("qualified-a", s.V12, s.SETTING_A, s.V18, s.SETTING_A2),
        ("qualified-b", s.REMEDIATION, s.SETTING_B, s.REMEDIATION, s.SETTING_B2),
    ):
        original = observed(
            name,
            Qualified(
                kind="qualified",
                subject_id=s.VULN,
                object=s.ref(version_or_remediation),
                qualifier=s.ref(setting),
            ),
            source(name),
        )
        unseen = observed(
            name,
            Qualified(
                kind="qualified",
                subject_id=s.VULN,
                object=s.ref(other_target),
                qualifier=s.ref(other_setting),
            ),
            source(name + "-question"),
            identifier=name + "-question",
        )
        result.append(
            Case(
                name,
                AdaptationRequest(
                    schema_version="5.0",
                    observations=(original, already),
                    questions=(
                        DevelopmentQuestion(question_id=name + "-development", observation=unseen),
                        baseline_question,
                    ),
                    negative_assertions=(negative,),
                    unsupported_conclusions=(absent,),
                ),
                AssessmentPolicy(reviewed=frozenset({review_key(original), review_key(unseen)})),
                {name: "SUPPORTED_SCHEMA_GAP", "existing": "NO_GAP"},
            )
        )

    alias = observed("alias", remediation, source("a1"), predicate=term("mitigationOption"))
    typo = observed("typo", remediation, source("a1"), predicate=term("vulnerabiltyHasRemediation"))
    missing = observed("missing-evidence", remediation, source("a1")).model_copy(
        update={"evidence_ids": ()}
    )
    unresolved = observed(
        "unresolved-package",
        Binary(kind="binary", subject_id=s.DIRECT, object=s.ref(s.synthetic("unknown-package"))),
        source("inventory"),
        predicate=term("repositoryContainsComponent"),
    )
    malformed = observed(
        "malformed-role",
        Binary(kind="binary", subject_id=s.DIRECT, object=s.ref(s.V12)),
        source("inventory"),
        predicate=term("repositoryHasDependency"),
    )
    ambiguous = observed(
        "ambiguous",
        Binary(kind="binary", subject_id=s.synthetic("revision-a1"), object=s.lit("active")),
        source("a1"),
    )
    unsupported = observed("derived-source", remediation, source("a1")).model_copy(
        update={"epistemic_status": "derived"}
    )
    unreviewed = observed(
        "unreviewed-label", remediation, source("a1"), predicate=term("unreviewedLabel")
    )
    result.append(
        Case(
            "restraint",
            AdaptationRequest(
                schema_version="5.0",
                observations=(
                    alias,
                    typo,
                    missing,
                    unresolved,
                    malformed,
                    ambiguous,
                    unsupported,
                    already,
                    unreviewed,
                ),
                questions=(baseline_question,),
                negative_assertions=(negative,),
                unsupported_conclusions=(absent,),
            ),
            AssessmentPolicy(
                mappings=(
                    mapping("alias", "vulnerabilityHasRemediation"),
                    mapping("typo", "vulnerabilityHasRemediation"),
                    mapping("ambiguous", "advisoryRevisionStatus"),
                    mapping("ambiguous", "identifier"),
                ),
                corrected_terms=frozenset({term("vulnerabiltyHasRemediation")}),
            ),
            {
                "alias": "NO_GAP",
                "typo": "MAPPING_ERROR",
                "missing-evidence": "MISSING_INFORMATION",
                "unresolved-package": "MISSING_INFORMATION",
                "malformed-role": "MAPPING_ERROR",
                "ambiguous": "AMBIGUOUS",
                "derived-source": "UNSUPPORTED_ASSERTION",
                "existing": "NO_GAP",
                "unreviewed-label": "SUSPECTED_SCHEMA_GAP",
            },
        )
    )
    return tuple(result)


def run(bundle: DomainBundle, case: Case) -> AdaptationReport:
    store, _ = s.history(bundle)
    bundle.select(store, s.query(1))
    return evaluate(
        store,
        s.query(1),
        bundle.registry,
        bundle.pin,
        canonical_json(case.request),
        policy=case.policy,
    )


def write_inputs(root: Path, bundle: DomainBundle) -> None:
    directory = root / "evolution"
    directory.mkdir(exist_ok=True)
    for case in cases(bundle):
        (directory / f"{case.name}.json").write_bytes(canonical_json(case.request))

"""Risk-focused D001 regressions around source admission, proof and representation."""

import json
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import pytest

from aion.contracts import canonical_json
from aion.cortex.adapter import check_adapter
from aion.domains.cybersecurity import evolution
from aion.domains.cybersecurity import sample as s
from aion.domains.cybersecurity.domain import (
    Corpus,
    DomainBundle,
    DomainError,
    Facts,
    load_domain,
    term,
)
from aion.domains.cybersecurity.experiments import (
    RANGE_EXPECTED,
    classifications,
    constraints,
    exposure,
    range_probe,
    source_supports,
)
from aion.domains.cybersecurity.identity import (
    alias_membership,
    canonical_purl,
    external_identifier,
    package_purl,
    repository_identity,
    version_purl,
)
from aion.domains.cybersecurity.ranges import Affected, Event, Range, evaluate
from aion.mnemosyne.contracts import ChangeStatus, TemporalTransaction
from aion.plasticity.contracts import Qualified, QualifiedMapping

ROOT = Path(__file__).resolve().parents[2] / "domains" / "cybersecurity"


@pytest.fixture(scope="module")
def bundle() -> DomainBundle:
    return load_domain(ROOT)


def test_adapter_and_shacl_constraints(bundle):
    assert check_adapter(ROOT).outcome == "VALIDATED"
    assert constraints(bundle) == {
        "valid": "VALIDATED",
        "bad-role": True,
        "bad-digest": True,
        "missing-ecosystem": True,
        "invalid-contract": True,
        "forged-computation": "REJECTED",
        "unobserved-technique-association": "REJECTED",
    }
    manifest = bundle.adapter.manifest
    assert set(manifest.required_cardinalities) == set(bundle.index.ontology.cardinalities)
    assert bundle.index.predicates[term("rangeEventOrdinal")].range.endswith("#integer")


def test_package_and_repository_normalization():
    assert canonical_purl("pkg:pypi/Example_Pkg") == "pkg:pypi/example-pkg"
    assert canonical_purl("pkg:npm/%40example/pkg") == package_purl("npm", "@example/pkg")
    assert package_purl("PyPI", "D001.Demo") != s.NPM_PKG
    assert version_purl(s.PKG, "1.2.0") == version_purl(s.PKG, "v1.2")
    assert version_purl(s.PKG, "1!1.0rc1").endswith("@1%211rc1")
    assert (
        repository_identity("https://GitHub.com/AION-Org/Example.git/")
        == "https://github.com/aion-org/example"
    )
    for unsafe in (
        "pkg:pypi/example?repository_url=x",
        "pkg:pypi/other%2Fproject",
        "pkg:npm/%ff/item",
    ):
        with pytest.raises(ValueError):
            canonical_purl(unsafe)
    with pytest.raises(ValueError):
        repository_identity("https://github.com@elsewhere.example/a/b")


def test_aliases_require_independent_review():
    cve = external_identifier("cve", "cve-2020-4321000")
    ghsa = external_identifier("ghsa", "GHSA-2345-CFGH-JMPQ")
    osv = external_identifier("osv", "TEST-D001")
    cwe = external_identifier("cwe", "cwe-42")
    assert alias_membership(cve, ()) == {cve}
    assert alias_membership(cve, (frozenset({cve, ghsa}),)) == {cve, ghsa}
    with pytest.raises(ValueError, match="overlapping"):
        alias_membership(cve, (frozenset({cve, ghsa}), frozenset({ghsa, osv})))
    with pytest.raises(ValueError, match="different entity kinds"):
        alias_membership(cve, (frozenset({cve, cwe}),))
    assert external_identifier("attack", "t4321.123") == "attack:T4321.123"
    assert external_identifier(
        "stix", "attack-pattern--57d985f4-6053-4fb4-83f2-6fdc747e5e29"
    ).startswith("stix:")


@pytest.mark.parametrize("check,expected", RANGE_EXPECTED.items())
def test_osv_boundaries_and_eligibility(check, expected):
    assert range_probe()[check] == expected


def test_range_union_and_open_limit_are_order_independent():
    upper = Event(kind="limit", version="*")
    floor = Event(kind="introduced", version="1.10rc1")
    ceiling = Event(kind="fixed", version="1.11.0")
    range_spec = Range(type="ECOSYSTEM", events=(ceiling, upper, floor))
    available = Affected(package=s.PKG, ranges=(range_spec, Range(type="SEMVER")))
    assert evaluate(available, s.PKG, "1.10").outcome == "MATCH"
    assert evaluate(available, s.PKG, "1.9.99").outcome == "UNSUPPORTED_RANGE"
    assert evaluate(available, s.PKG, "1.11").outcome == "UNSUPPORTED_RANGE"
    assert evaluate(available, s.PKG, "1.10+private").outcome == "UNKNOWN"
    assert (
        evaluate(Affected(package=s.NPM_PKG, versions=("1.2",)), s.NPM_PKG, "1.2").outcome
        == "UNSUPPORTED_RANGE"
    )


def test_malformed_intervals_are_not_hidden_by_explicit_matches():
    range_spec = Range(
        type="ECOSYSTEM",
        events=(
            Event(kind="introduced", version="0"),
            Event(kind="last_affected", version="1"),
            Event(kind="fixed", version="2"),
        ),
    )
    assert (
        evaluate(Affected(package=s.PKG, ranges=(range_spec,), versions=("1",)), s.PKG, "1").outcome
        == "INVALID_RANGE"
    )


def test_package_version_identity_checked_after_cortex(bundle):
    corpus = Corpus.from_batch(bundle.batch)
    row = next(
        row
        for row in corpus.claims
        if row.record.subject_id == s.V12 and row.record.predicate_id == term("versionOfPackage")
    )
    mutated = row.model_copy(
        update={"record": row.record.model_copy(update={"object": s.ref(s.NPM_PACKAGE)})}
    )
    corpus = replace(
        corpus, claims=tuple(mutated if item == row else item for item in corpus.claims)
    )
    with pytest.raises(DomainError, match="version ID"):
        Facts(corpus, bundle.index).validate()


def test_cross_repository_edge_cannot_support_transitive_exposure(bundle):
    corpus = Corpus.from_batch(bundle.batch)
    row = next(
        row
        for row in corpus.claims
        if row.record.predicate_id == term("dependencyHasChildOccurrence")
    )
    mutated = row.model_copy(
        update={
            "record": row.record.model_copy(
                update={"object": s.ref(s.synthetic("direct-occurrence"))},
            )
        }
    )
    corpus = replace(
        corpus, claims=tuple(mutated if item == row else item for item in corpus.claims)
    )
    with pytest.raises(DomainError, match="crosses repository scopes"):
        Facts(corpus, bundle.index).validate()


def test_path_edges_must_come_from_the_same_inventory_snapshot(bundle):
    corpus = Corpus.from_batch(bundle.batch)
    row = next(
        item
        for item in corpus.claims
        if item.record.predicate_id == term("dependencyHasChildOccurrence")
    )
    other = s.evidence(
        "other-lockfile", "inventory", "Synthetic: a separately observed graph snapshot."
    )
    mutated = row.model_copy(
        update={
            "record": row.record.model_copy(
                update={
                    "source_fingerprint": other.record.source_fingerprint,
                    "evidence_ids": (other.record.evidence_id,),
                }
            )
        }
    )
    corpus = replace(
        corpus,
        evidence=(*corpus.evidence, other),
        claims=tuple(mutated if item == row else item for item in corpus.claims),
    )
    with pytest.raises(DomainError, match="crosses inventory snapshots"):
        Facts(corpus, bundle.index).validate()


def test_correction_preserves_bitemporal_scope_and_proofs(bundle):
    store, token = s.history(bundle)
    hold = bundle.reason(store, s.query(1))
    maintenance = bundle.maintain(store, s.query())
    assert exposure(maintenance.refresh(), s.TRANSITIVE) == "SUPPORTED"
    for tx, want in zip(
        s.build_scenario().transactions(bundle.index)[1:],
        ("SUPPORTED", "SUPPORTED", "UNSUPPORTED"),
        strict=True,
    ):
        s.record(store, token, tx)
        view = maintenance.refresh()
        assert exposure(view, s.DIRECT) == want
        assert exposure(view, s.TRANSITIVE) == "UNSUPPORTED"
    assert bundle.reason(store, s.query(1)) == hold
    assert source_supports(hold, s.V12) == [
        s.synthetic("source-advisory-a"),
        s.synthetic("source-advisory-b"),
    ]
    assert not source_supports(view, s.V12)
    assert view.invalidated


def test_conflicting_source_reports_are_preserved_without_winner(bundle):
    store, token = s.history(bundle)
    before = store.query(s.query(1))
    left, right = s.build_scenario().weakness_claims
    assert len(before.disagreements) == 1
    assert {before.disagreements[0].left_id, before.disagreements[0].right_id} == {
        left.record.claim_id,
        right.record.claim_id,
    }
    assert {left.record.source_id, right.record.source_id} == {
        s.synthetic("source-advisory-a"),
        s.synthetic("source-advisory-b"),
    }
    assert {
        row.epistemic_status for row in before.claims if row.claim.observation in (left, right)
    } == {"reported"}
    operation = ChangeStatus(
        type="epistemic_status_changed",
        ontology_version=s.VERSION,
        claim_id=left.record.claim_id,
        status="disputed",
        reason="synthetic review disputes one claim",
    )
    s.record(
        store,
        token,
        TemporalTransaction(
            schema_version="3.0",
            request_id=s.synthetic("dispute"),
            operations=(operation,),
        ),
    )
    facts, _ = bundle.select(store, s.query())
    assert facts.links(s.VULN, "vulnerabilityHasWeakness") == (s.synthetic("weakness-alternate"),)
    assert store.query(s.query(1)) == before


def test_revocation_and_deprecation_have_distinct_effects(bundle):
    facts = Facts(Corpus.from_batch(bundle.batch), bundle.index)
    assert facts.technique_status(s.synthetic("technique-old")) == "REVOKED"
    assert facts.technique_status(s.synthetic("technique-deprecated")) == "DEPRECATED"
    assert facts.links(s.synthetic("technique-old"), "techniqueRevisionReplacedBy") == (
        s.synthetic("technique-active"),
    )
    assert not facts.links(s.synthetic("technique-deprecated"), "techniqueRevisionReplacedBy")


def test_scope_and_rule_approval_fail_closed(bundle, tmp_path):
    store, _ = s.history(bundle)
    with pytest.raises(DomainError, match="definite valid instant"):
        bundle.reason(store, s.query().model_copy(update={"valid_at": None}))
    for filename in ("cortex-manifest.json", "ontology.ttl", "records.json"):
        (tmp_path / filename).write_bytes((ROOT / filename).read_bytes())
    (tmp_path / "rules").mkdir()
    raw = json.loads((ROOT / "rules/d001.json").read_bytes())
    raw["rules"] = raw["rules"][:-1]
    (tmp_path / "rules/d001.json").write_text(json.dumps(raw))
    with pytest.raises(DomainError, match="approved"):
        load_domain(tmp_path)

    ontology = tmp_path / "ontology.ttl"
    raw_ontology = ontology.read_bytes() + b"\nd:UnapprovedClass a owl:Class .\n"
    ontology.write_bytes(raw_ontology)
    manifest_path = tmp_path / "cortex-manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    manifest["provenance"]["ontology_sha256"] = sha256(raw_ontology).hexdigest()
    manifest_path.write_text(json.dumps(manifest))
    assert check_adapter(tmp_path).outcome == "VALIDATED"
    with pytest.raises(DomainError, match="approved D001 fingerprint"):
        load_domain(tmp_path)


@pytest.mark.parametrize("case_index", (0, 1))
def test_plasticity_preserves_each_qualified_role_and_evidence(bundle, case_index):
    case = evolution.cases(bundle)[case_index]
    report = evolution.run(bundle, case)
    assert report.isolated and not report.incomplete and report.recommendation != "NO_CHANGE"
    chosen = report.ranked[0]
    assert chosen.proof_graph_preserved and chosen.preserved_unsupported_conclusions == 1
    assert chosen.unexpected_conclusions == 0 and chosen.supplemental_status == "NOT_REQUESTED"
    (reinterpretation,) = chosen.reinterpretations
    mapping = reinterpretation.representation
    original = case.request.observations[0]
    requirement = original.requirement
    assert isinstance(mapping, QualifiedMapping)
    assert isinstance(requirement, Qualified)
    claims = [row.observation.record for row in reinterpretation.claims]
    assert {claim.predicate_id: claim.object for claim in claims} == {
        mapping.subject_role: s.ref(requirement.subject_id),
        mapping.object_role: requirement.object,
        mapping.qualifier_role: requirement.qualifier,
    }
    assert all(claim.evidence_ids == original.evidence_ids for claim in claims)
    assert canonical_json(case.request) == (ROOT / f"evolution/{case.name}.json").read_bytes()


def test_plasticity_restraint_is_actual_no_change(bundle):
    case = evolution.cases(bundle)[2]
    report = evolution.run(bundle, case)
    assert report.recommendation == "NO_CHANGE"
    assert classifications(report) == case.classifications
    assert all(not row.proposal.operations for row in report.ranked)


def test_competency_questions_reference_compiled_vocabulary(bundle):
    questions = json.loads((ROOT / "competency/questions.json").read_bytes())
    assert len({row["id"] for row in questions}) == len(questions) >= 15
    assert all(
        set(row["concepts"]) <= set(bundle.index.ancestors)
        and set(row["predicates"]) <= set(bundle.index.predicates)
        for row in questions
    )

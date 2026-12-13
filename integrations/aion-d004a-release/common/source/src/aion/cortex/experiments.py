"""Executable engineering experiments on the published synthetic fixtures."""

import json
import platform
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
from time import perf_counter
from typing import Any

from aion.contracts.ontology import ObjectPredicate

from .adapter import ADAPTER_FILES, AdapterBundle, check_adapter, read_adapter
from .contracts import Code, ValidationDecision
from .limits import MAX_JSON_BYTES, read_bounded
from .pipeline import CortexPipeline, GapReview
from .registry import OntologyIndex, OntologyRegistry, compare, index_ontology


@dataclass(frozen=True, slots=True)
class _Fixture:
    bundle: AdapterBundle
    index: OntologyIndex
    token: object
    pipeline: CortexPipeline
    batch: dict[str, Any]

    def claim(self, suffix: str, **changes: Any) -> dict[str, Any]:
        sample = self.batch["claims"][0]
        return dict(
            sample,
            record=dict(
                sample["record"],
                claim_id=f"synthetic:{self.bundle.manifest.domain_id}:{suffix}",
                **changes,
            ),
        )

    def run(self, **records: Any) -> ValidationDecision:
        body = dict(
            schema_version="2.0", ontology_version=self.index.ontology.definition.version, **records
        )
        return self.pipeline.ingest(json.dumps(body), write_token=self.token)


def _prepare(bundle: AdapterBundle) -> _Fixture:
    token = object()
    pipeline = bundle.pipeline(token)
    index = bundle.registry.resolve(
        bundle.manifest.domain_id, bundle.manifest.provenance.ontology_version
    )
    return _Fixture(bundle, index, token, pipeline, json.loads(bundle.records))


def _codes(check: ValidationDecision) -> tuple[Code, ...]:
    return tuple(item.code for item in check.diagnostics)


def _verdict(check: ValidationDecision) -> dict[str, object]:
    return {"outcome": check.outcome, "codes": sorted(set(_codes(check)))}


def _semantic(fixture: _Fixture) -> dict[str, object]:
    first = fixture.pipeline.ingest(fixture.bundle.records, write_token=fixture.token)
    obj = dict(kind="entity", entity_id=fixture.batch["entities"][0]["record"]["entity_id"])
    bad = fixture.run(claims=[fixture.claim("invalid", object=obj)])
    missing = fixture.pipeline.validate(
        json.dumps(dict(fixture.batch, claims=fixture.batch["claims"][:1]))
    )
    return {
        "initial": _verdict(first),
        "invalid_relationship": _verdict(bad),
        "validation_read_only": missing.outcome == "VALIDATED"
        and len(fixture.pipeline.snapshot().claims) == 3,
    }


def _provenance(fixture: _Fixture) -> dict[str, object]:
    before = fixture.pipeline.snapshot()
    replay = fixture.pipeline.ingest(fixture.bundle.records, write_token=fixture.token)
    missing = fixture.run(claims=[fixture.claim("missing", evidence_ids=["synthetic:absent"])])
    seed = fixture.batch["evidence"][0]
    record = seed["record"]
    corrupted = dict(seed, record=dict(record, evidence_id="synthetic:tamper"), content="tampered")
    tampered = fixture.run(evidence=[corrupted])
    content = "Revised source bytes in a separate synthetic snapshot"
    fingerprint = dict(
        record["source_fingerprint"], content_sha256=sha256(content.encode()).hexdigest()
    )
    colliding = dict(
        seed,
        content=content,
        record=dict(
            record, evidence_id="synthetic:revised-conflict", source_fingerprint=fingerprint
        ),
    )
    conflict = fixture.run(evidence=[colliding])
    revision = dict(
        seed,
        content=content,
        record=dict(
            record,
            evidence_id="synthetic:revised",
            source_fingerprint=dict(fingerprint, snapshot_id="fixture:revision-two"),
        ),
    )
    changed = fixture.run(evidence=[revision])
    current = fixture.pipeline.snapshot()
    return {
        "identical_replay": _verdict(replay),
        "missing_evidence": _verdict(missing),
        "wrong_digest": _verdict(tampered),
        "same_snapshot_changed_content": _verdict(conflict),
        "new_snapshot": _verdict(changed),
        "evidence_count": len(current.evidence),
        "prior_claims_preserved": current.claims == before.claims,
        "independent_conflicting_reports": len(
            {
                item.record.source_id
                for item in current.claims
                if item.record.predicate_id == current.claims[0].record.predicate_id
            }
        )
        == 2
        and bool(current.claims[1].record.contradiction_ids),
    }


def _gap(fixture: _Fixture) -> dict[str, object]:
    ns = fixture.index.ontology.namespace
    missing = ns + "proposedPlacement"
    valid = fixture.batch["claims"][0]["record"]
    known = fixture.index.predicates[valid["predicate_id"]]
    batch = json.dumps(
        dict(
            fixture.batch,
            claims=[*fixture.batch["claims"], fixture.claim("unmapped", predicate_id=missing)],
        )
    )
    unknown = fixture.pipeline.validate(batch)
    manifest = fixture.bundle.manifest
    ambiguous = CortexPipeline(
        fixture.bundle.registry,
        manifest.domain_id,
        manifest.provenance.ontology_version,
        write_token=fixture.token,
        mappings={missing: (known.predicate_id, ns + "alternateLocation")},
    ).validate(batch)
    review = GapReview(missing, known.domain, known.range, valid["evidence_ids"][0])
    suspected = CortexPipeline(
        fixture.bundle.registry,
        manifest.domain_id,
        manifest.provenance.ontology_version,
        write_token=fixture.token,
        gap_reviews=(review,),
    ).validate(batch)
    return {
        "unknown": _verdict(unknown),
        "ambiguous": _verdict(ambiguous),
        "suspected": _verdict(suspected),
        "extension_flags": [
            any(item.consider_extension for item in check.diagnostics)
            for check in (unknown, ambiguous, suspected)
        ],
    }


def _isolation(fixture: _Fixture) -> dict[str, object]:
    base = fixture.index.ontology
    ns = base.namespace
    present = fixture.index.predicates[fixture.batch["claims"][0]["record"]["predicate_id"]]
    added = ObjectPredicate(
        kind="object",
        predicate_id=ns + "candidatePlacement",
        domain=present.domain,
        range=present.range,
    )
    candidate = base.model_copy(
        update={
            "definition": base.definition.model_copy(
                update={
                    "version": ns + "cortex-v2",
                    "predicates": (*base.definition.predicates, added),
                }
            )
        }
    )
    before = fixture.pipeline.snapshot()
    old_fingerprint = fixture.pipeline.ontology_fingerprint
    decision = fixture.pipeline.assess_candidate(candidate, write_token=fixture.token)
    denied = fixture.pipeline.assess_candidate(candidate, write_token=object())
    change = compare(fixture.index, index_ontology(candidate))
    return {
        "candidate": _verdict(decision),
        "unauthorized": _verdict(denied),
        "added_predicates": len(change.added),
        "active_fingerprint_preserved": old_fingerprint == fixture.pipeline.ontology_fingerprint,
        "corpus_preserved": before == fixture.pipeline.snapshot(),
        "candidate_fingerprint_differs": old_fingerprint != decision.ontology_fingerprint,
    }


def run_experiments(root: Path) -> tuple[dict[str, object], bool]:
    registry = OntologyRegistry()
    folders = {domain: root / domain / "cortex" for domain in ("library", "garden")}
    folders["malformed"] = root / "malformed"
    fixtures = {
        domain: _prepare(read_adapter(folders[domain], registry))
        for domain in ("library", "garden")
    }
    domains = ("library", "garden")

    def measured(
        identifier: str,
        operation: Callable[[], dict[str, object]],
        expected: dict[str, object],
    ) -> dict[str, object]:
        start = perf_counter()
        observed = operation()
        return {
            "experiment": identifier,
            "expected": expected,
            "observed": observed,
            "elapsed_seconds": round(perf_counter() - start, 6),
            "passed": observed == expected,
        }

    def both(operation: Callable[[_Fixture], dict[str, object]]) -> dict[str, object]:
        return {domain: operation(fixture) for domain, fixture in fixtures.items()}

    def expected_both(expected: dict[str, object]) -> dict[str, object]:
        return dict.fromkeys(domains, expected)

    def verdict(outcome: str, *codes: Code) -> dict[str, object]:
        return {"outcome": outcome, "codes": sorted(codes)}

    ok = verdict("VALIDATED")
    results = [
        measured(
            "C001",
            lambda: both(_semantic),
            expected_both(
                {
                    "initial": ok,
                    "invalid_relationship": verdict("REJECTED", "invalid_domain_range"),
                    "validation_read_only": True,
                }
            ),
        ),
        measured(
            "C002",
            lambda: both(_provenance),
            expected_both(
                {
                    "identical_replay": ok,
                    "missing_evidence": verdict("QUARANTINED", "unresolved_evidence"),
                    "wrong_digest": verdict("REJECTED", "digest_mismatch"),
                    "same_snapshot_changed_content": verdict(
                        "REJECTED", "source_fingerprint_conflict"
                    ),
                    "new_snapshot": ok,
                    "evidence_count": 3,
                    "prior_claims_preserved": True,
                    "independent_conflicting_reports": True,
                }
            ),
        ),
        measured(
            "C003",
            lambda: both(_gap),
            expected_both(
                {
                    "unknown": verdict("QUARANTINED", "unknown_predicate"),
                    "ambiguous": verdict("QUARANTINED", "ambiguous_mapping"),
                    "suspected": verdict(
                        "QUARANTINED", "suspected_representation_gap", "unknown_predicate"
                    ),
                    "extension_flags": [False, False, True],
                }
            ),
        ),
        measured(
            "C004",
            lambda: both(
                lambda f: {
                    "validation": _verdict(f.pipeline.validate(f.bundle.records)),
                    "claims": len(f.pipeline.snapshot().claims),
                    "reported_status_preserved": all(
                        item.record.epistemic_status == "reported"
                        for item in f.pipeline.snapshot().claims
                    ),
                }
            ),
            expected_both({"validation": ok, "claims": 3, "reported_status_preserved": True}),
        ),
        measured(
            "C005",
            lambda: both(_isolation),
            expected_both(
                {
                    "candidate": ok,
                    "unauthorized": verdict("REJECTED", "unauthorized"),
                    "added_predicates": 1,
                    "active_fingerprint_preserved": True,
                    "corpus_preserved": True,
                    "candidate_fingerprint_differs": True,
                }
            ),
        ),
        measured(
            "C006",
            lambda: {name: _verdict(check_adapter(path)) for name, path in folders.items()},
            {
                "library": ok,
                "garden": ok,
                "malformed": verdict(
                    "REJECTED",
                    "digest_mismatch",
                    "unresolved_evidence",
                    "invalid_domain_range",
                    "unsupported_evidence",
                ),
            },
        ),
    ]
    report: dict[str, object] = {
        "configuration": "CORTEX synthetic library and garden, in-memory independent scopes",
        "versions": {
            "python": platform.python_version(),
            "pydantic": version("pydantic"),
            "rdflib": version("rdflib"),
        },
        "fixture_sha256": {
            domain: {
                name: sha256(read_bounded(path / name, MAX_JSON_BYTES)).hexdigest()
                for name in ADAPTER_FILES
            }
            for domain, path in folders.items()
        },
        "ontology_sha256": {
            domain: fixture.index.fingerprint for domain, fixture in fixtures.items()
        },
        "results": results,
        "limitations": [
            "No downstream reasoning trial",
            "Authenticity and entailment unverified",
            "Local elapsed times only",
        ],
    }
    return report, all(item["passed"] for item in results)

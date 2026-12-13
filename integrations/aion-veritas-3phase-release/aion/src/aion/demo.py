"""Run GENESIS against the bundled, explicitly synthetic fixture domains."""

import argparse
import json
from pathlib import Path

from .contracts import (
    ClaimRecord,
    DomainAdapterManifest,
    EntityRecord,
    EvidenceRecord,
    OntologyMutation,
    canonical_json,
)
from .contracts.base import Contract
from .governance import (
    CandidateValidator,
    MemoryMutationAudit,
    ProposalGrant,
    StaticMutationAuthorizer,
    proposal_digest,
)
from .pipeline import KnowledgePipeline
from .semantic.turtle import load_turtle
from .store import MemoryKnowledgeStore
from .validation.knowledge import SemanticValidator


class Scenario(Contract):
    evidence: tuple[EvidenceRecord, ...]
    entities: tuple[EntityRecord, ...]
    claims: tuple[ClaimRecord, ...]
    invalid_claim: ClaimRecord
    gap_claim: ClaimRecord
    proposal: OntologyMutation


def run_domain(root: Path) -> dict[str, object]:
    manifest = DomainAdapterManifest.from_json((root / "manifest.json").read_bytes())
    if not manifest.synthetic:
        raise ValueError("the GENESIS demo accepts synthetic fixtures only")
    active = load_turtle((root / "ontology.ttl").read_bytes(), manifest)
    scenario = Scenario.from_json((root / "scenario.json").read_bytes())
    store = MemoryKnowledgeStore()
    pipeline = KnowledgePipeline(active, store, store)
    for record in scenario.evidence:
        check = pipeline.submit_evidence(record)
        if check.outcome != "valid":
            raise RuntimeError(check.model_dump_json())
    for entity in scenario.entities:
        check = pipeline.submit_entity(entity)
        if check.outcome != "valid":
            raise RuntimeError(check.model_dump_json())
    for claim in scenario.claims:
        check = pipeline.submit_claim(claim)
        if check.outcome != "valid":
            raise RuntimeError(check.model_dump_json())

    invalid = pipeline.submit_claim(scenario.invalid_claim)
    gap = pipeline.submit_claim(scenario.gap_claim)
    initial_ontology = canonical_json(active)
    initial_claims = store.snapshot().list_claims()

    principal = "local.fixture.reviewer"
    authorizer = StaticMutationAuthorizer(
        frozenset({ProposalGrant(principal, proposal_digest(scenario.proposal))})
    )
    audit = MemoryMutationAudit()
    governance = CandidateValidator(active, store, authorizer, audit)
    denied = governance.validate(scenario.proposal, principal_id="local.fixture.reader")
    checked = governance.validate(scenario.proposal, principal_id=principal)
    if checked.candidate is None:
        raise RuntimeError(checked.validation.model_dump_json())
    trial = scenario.gap_claim.model_copy(update={"ontology_version": checked.candidate.version})
    trial_check = SemanticValidator(checked.candidate).claim(trial, store.snapshot())
    gap_after = pipeline.submit_claim(scenario.gap_claim)
    after = store.snapshot()
    unchanged = canonical_json(active) == initial_ontology and initial_claims == after.list_claims()
    audit_codes = [[item.code for item in entry.decision.diagnostics] for entry in audit.entries()]

    if (
        invalid.outcome != "invalid"
        or gap.outcome != "representation_gap"
        or gap != gap_after
        or denied.validation.outcome != "invalid"
        or trial_check.outcome != "valid"
        or not unchanged
    ):
        raise RuntimeError("synthetic scenario yielded an unexpected validation result")
    return {
        "domain": root.name,
        "synthetic": manifest.synthetic,
        "stored_claims": len(after.list_claims()),
        "stored_evidence_refs": [claim.evidence_ids for claim in after.list_claims()],
        "invalid_assertion": [item.code for item in invalid.diagnostics],
        "representation_gap": [item.code for item in gap.diagnostics],
        "active_after_candidate": gap_after.outcome,
        "candidate_validation": checked.validation.outcome,
        "candidate_trial": trial_check.outcome,
        "active_unchanged": unchanged,
        "audit_outcomes": [entry.decision.outcome for entry in audit.entries()],
        "audit_codes": audit_codes,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", type=Path, default=Path("domains/fixtures"))
    args = parser.parse_args()
    for domain in ("library", "garden"):
        print(json.dumps(run_domain(args.fixtures / domain), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

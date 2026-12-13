"""Reject bad references and abstain on unverified defensive proposals."""

from datetime import UTC, datetime, timedelta
from typing import Literal

from pydantic import Field, ValidationError
from rdflib import RDF
from rdflib import Literal as RDFLiteral

from ontology import A, conforms, inventory_graph, resource
from phase1.ingest_repo import Model

MAX_AGE = timedelta(days=90)


class Proposal(Model):
    advisory_id: str = Field(min_length=1, max_length=40)
    service_id: str = Field(min_length=1, max_length=64)
    excerpt: str = Field(min_length=1, max_length=250)
    action: Literal["VERIFY_INVENTORY", "REVIEW_PATCH"]
    source_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    proposedBy: Literal["gemini", "offline"]


def review(raw: dict, report: dict, now: datetime | None = None) -> dict:
    try:
        row = Proposal.model_validate(raw)
    except ValidationError:
        return {
            "status": "STRUCTURE_REJECTED",
            "admissionStatus": "QUARANTINED",
            "ontologyVerified": False,
        }

    def result(status, structural=True):
        return {
            "status": status,
            "admissionStatus": "QUARANTINED",
            "ontologyVerified": structural,
            "authority": "DEFENSIVE_EVIDENCE_REVIEW",
            "proposal": row.model_dump(),
        }

    g = inventory_graph(report)
    proposal = resource("quarantine", "candidate")
    g.add((proposal, RDF.type, A.ReviewProposal))
    for prop, val in (
        (A.reviewsAdvisory, resource("advisory", row.advisory_id)),
        (A.reviewsService, resource("service", row.service_id)),
        (A.action, RDFLiteral(row.action)),
        (A.excerpt, RDFLiteral(row.excerpt)),
        (A.sha256, RDFLiteral(row.source_sha256)),
    ):
        g.add((proposal, prop, val))
    if not conforms(g):
        return result("STRUCTURE_REJECTED", False)
    topology = report["topology"]
    service = next(s for s in topology["services"] if s["id"] == row.service_id)
    if [topology["ingress"], row.service_id] not in topology["can_reach"]:
        return result("NO_NETWORK_PATH")
    if any(
        c["id"] == service["review_control"] and c["status"] == "ACTIVE"
        for c in topology["controls"]
    ):
        return result("BLOCKED_BY_ACTIVE_CONTROL")
    captured = datetime.fromisoformat(report["recorded_at"])
    elapsed = (now or datetime.now(UTC)) - captured
    evidence = report["advisories"][row.advisory_id]
    if (
        row.source_sha256 != report["snapshot_sha256"]
        or not timedelta(0) <= elapsed <= MAX_AGE
        or row.excerpt != evidence["title"]
        or not any(
            m["advisory"] == row.advisory_id and m["package"] in service["packages"]
            for m in report["matches"]
        )
    ):
        return result("INSUFFICIENT_EVIDENCE")
    return result("REVIEW_REQUIRED")

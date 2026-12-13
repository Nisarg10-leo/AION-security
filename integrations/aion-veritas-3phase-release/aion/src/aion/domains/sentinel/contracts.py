"""Additive wire types for untrusted proposals and bounded evidence review."""

from hashlib import sha256
from typing import Annotated, Literal

from pydantic import Field

from aion.contracts import canonical_json
from aion.contracts.base import SHA256, Model, RecordId, Text, Timestamp, WireModel
from aion.contracts.knowledge import SourceFingerprint

Status = Literal[
    "STRUCTURALLY_INVALID",
    "UNKNOWN_ENTITY",
    "INCOMPATIBLE_SCOPE",
    "STALE_EVIDENCE",
    "INSUFFICIENT_EVIDENCE",
    "SEMANTIC_REVIEW_REQUIRED",
    "ADMITTED_UNDER_POLICY",
]

MAX_CANDIDATE_BYTES = 8192


class Passage(Model):
    evidence_id: RecordId
    source_id: RecordId
    source_record_id: RecordId
    source_fingerprint: SourceFingerprint
    start_byte: Annotated[int, Field(ge=0, le=65536)]
    end_byte: Annotated[int, Field(gt=0, le=65536)]
    excerpt: Annotated[Text, Field(max_length=512)]


class Assertion(Model):
    predicate: Literal["confirm_shared_assurance_review"]
    condition_id: RecordId
    deployment_id: RecordId
    asset_id: RecordId
    configuration: Annotated[Text, Field(max_length=120)]


class Interpretation(Model):
    assertion: Assertion
    passage: Passage


class Proposal(Interpretation):
    extraction_model: RecordId
    extraction_provenance: Annotated[Text, Field(max_length=256)]

    @property
    def interpretation_sha256(self) -> str:
        return sha256(
            canonical_json(Interpretation(assertion=self.assertion, passage=self.passage))
        ).hexdigest()


class Candidate(WireModel):
    schema_version: Literal["sentinel.1"]
    candidate_id: RecordId
    admission_state: Literal["UNTRUSTED"]
    proposal: Proposal

    @staticmethod
    def identity(proposal: Proposal) -> str:
        return "sentinel:candidate:" + sha256(canonical_json(proposal)).hexdigest()

    @classmethod
    def from_proposal(cls, proposal: Proposal) -> "Candidate":
        return cls(
            schema_version="sentinel.1",
            candidate_id=cls.identity(proposal),
            admission_state="UNTRUSTED",
            proposal=proposal,
        )

    @classmethod
    def parse(cls, wire: bytes) -> "Candidate":
        if len(wire) > MAX_CANDIDATE_BYTES:
            raise ValueError("candidate exceeds the wire limit")
        result = cls.from_json(wire)
        passage = result.proposal.passage
        if result.candidate_id != cls.identity(
            result.proposal
        ) or passage.end_byte - passage.start_byte != len(passage.excerpt.encode("utf-8")):
            raise ValueError("candidate identity or passage bounds are invalid")
        return result


class Receipt(Model):
    review_id: RecordId
    reviewer_id: RecordId
    interpretation_sha256: SHA256
    witness_id: RecordId
    disposition_claim_id: RecordId
    commit_sequence: int
    evidence_expires_at: Timestamp


class Admission(WireModel):
    schema_version: Literal["sentinel.1"] = "sentinel.1"
    wire_sha256: SHA256
    candidate: Candidate | None = None
    status: Status
    reason: Text
    input_sequence: int
    input_valid_at: Timestamp
    ledger_snapshot_fingerprint: SHA256 | None = None
    receipt: Receipt | None = None

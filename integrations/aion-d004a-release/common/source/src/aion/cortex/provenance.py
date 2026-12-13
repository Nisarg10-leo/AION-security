"""Source snapshot consistency and evidence verification."""

from hashlib import sha256

from aion.contracts import ClaimRecord, EvidenceRecord

from .contracts import EvidenceInput, EvidenceVerification, Verification
from .decisions import Trace

SourceKey = tuple[str, str, str]


def source_key(record: ClaimRecord | EvidenceRecord) -> SourceKey:
    fingerprint = record.source_fingerprint
    revision = (
        f"snapshot:{fingerprint.snapshot_id}"
        if fingerprint.snapshot_id is not None
        else f"sha256:{fingerprint.content_sha256}"
    )
    return (record.source_id, record.source_record_id, revision)


def content_digest(entry: EvidenceInput) -> str | None:
    return sha256(entry.content.encode("utf-8")).hexdigest() if entry.content is not None else None


def verify(entry: EvidenceInput) -> EvidenceVerification:
    expected = entry.record.source_fingerprint.content_sha256
    integrity: Verification = "unverified"
    if expected is not None and entry.content is not None:
        actual = content_digest(entry)
        integrity = "verified" if actual == expected else "failed"
    return EvidenceVerification(
        evidence_id=entry.record.evidence_id,
        reference="verified",
        integrity=integrity,
    )


def verify_claim(
    claim: ClaimRecord,
    evidence: dict[str, EvidenceInput],
    trace: Trace,
) -> frozenset[str]:
    matching: set[str] = set()
    for idx, evidence_id in enumerate(claim.evidence_ids):
        entry = evidence.get(evidence_id)
        if entry is None:
            trace.evidence.setdefault(
                evidence_id,
                EvidenceVerification(
                    evidence_id=evidence_id,
                    reference="failed",
                    integrity="not_applicable",
                ),
            )
            trace.problem(
                "unresolved_evidence",
                f"evidence {evidence_id} is absent",
                "supply the referenced evidence",
                target="claim",
                record_id=claim.claim_id,
                evidence_ids=claim.evidence_ids,
                path=("evidence_ids", idx),
                quarantine=True,
            )
            continue
        check = verify(entry)
        trace.observe_evidence(check)
        if check.integrity == "failed":
            trace.problem(
                "digest_mismatch",
                f"evidence {evidence_id} differs from its claimed digest",
                "correct the evidence bytes or digest",
                target="claim",
                record_id=claim.claim_id,
                evidence_ids=claim.evidence_ids,
                path=("evidence_ids", idx),
            )
        if source_key(entry.record) != source_key(claim):
            continue
        expected = claim.source_fingerprint.content_sha256
        observed = entry.record.source_fingerprint.content_sha256
        if expected is not None and observed is not None and expected != observed:
            trace.problem(
                "source_fingerprint_conflict",
                "claim and evidence disagree on the source record digest",
                "supply the correct source revision",
                target="claim",
                record_id=claim.claim_id,
                evidence_ids=claim.evidence_ids,
                path=("evidence_ids", idx),
            )
        elif entry.kind == "observed" and check.integrity != "failed":
            matching.add(evidence_id)
    if not matching and all(item in evidence for item in claim.evidence_ids):
        trace.problem(
            "unsupported_evidence",
            "no observed evidence identifies this source record and snapshot",
            "supply observed evidence for the stated source revision",
            target="claim",
            record_id=claim.claim_id,
            evidence_ids=claim.evidence_ids,
            quarantine=True,
        )
    return frozenset(matching)

"""Structured diagnostics and rule traces for the same evaluation pass."""

from .contracts import (
    ClaimEvidenceDependencies,
    Code,
    CortexDiagnostic,
    EvidenceVerification,
    Outcome,
    Rule,
    RuleResult,
    Target,
    ValidationDecision,
)
from .limits import MAX_DIAGNOSTICS

_RULES: tuple[Rule, ...] = (
    "contract",
    "identity",
    "version",
    "references",
    "semantics",
    "constraints",
    "evidence",
)


class Trace:
    def __init__(
        self,
        domain_id: str | None = None,
        version: str | None = None,
        fingerprint: str | None = None,
    ):
        self.domain_id = domain_id
        self.version = version
        self.fingerprint = fingerprint
        self.diagnostics: list[CortexDiagnostic] = []
        self.position = 0
        self.has_errors = False
        self.latest_code: Code | None = None
        self.claim_evidence: dict[str, tuple[str, ...]] = {}
        self.rules: list[RuleResult] = []
        self.evidence: dict[str, EvidenceVerification] = {}

    def observe_evidence(self, check: EvidenceVerification) -> None:
        prior = self.evidence.get(check.evidence_id)
        if prior is None or prior.integrity != "failed":
            self.evidence[check.evidence_id] = check

    def problem(
        self,
        code: Code,
        message: str,
        handling: str,
        *,
        target: Target = "batch",
        record_id: str | None = None,
        evidence_ids: tuple[str, ...] = (),
        concept_id: str | None = None,
        path: tuple[str | int, ...] = (),
        quarantine: bool = False,
        consider_extension: bool = False,
    ) -> None:
        self.position += 1
        self.latest_code = code
        self.has_errors |= not quarantine
        if len(self.diagnostics) == MAX_DIAGNOSTICS:
            return
        self.diagnostics.append(
            CortexDiagnostic(
                code=code,
                message=message,
                handling=handling,
                target=target,
                record_id=record_id,
                ontology_version=self.version,
                evidence_ids=evidence_ids,
                concept_id=concept_id,
                path=path,
                severity="warning" if quarantine else "error",
                consider_extension=consider_extension,
            )
        )

    def step(
        self,
        rule: Rule,
        target: Target,
        record_id: str | None,
        start: int,
        *,
        omitted: str | None = None,
    ) -> None:
        failed = self.position != start
        self.rules.append(
            RuleResult(
                rule=rule,
                target=target,
                record_id=record_id,
                status="not_evaluated" if omitted else "failed" if failed else "passed",
                reason=omitted or (self.latest_code if failed else None),
            )
        )

    def decision(self) -> ValidationDecision:
        outcome: Outcome = "VALIDATED"
        if self.diagnostics:
            outcome = "REJECTED" if self.has_errors else "QUARANTINED"
        executed = {entry.rule for entry in self.rules}
        rules = tuple(self.rules) + tuple(
            RuleResult(
                rule=rule,
                target="batch",
                status="not_evaluated",
                reason="no applicable records or a prerequisite failed",
            )
            for rule in _RULES
            if rule not in executed
        )
        return ValidationDecision(
            schema_version="2.0",
            outcome=outcome,
            domain_id=self.domain_id,
            ontology_version=self.version,
            ontology_fingerprint=self.fingerprint,
            rules=rules,
            diagnostics=tuple(self.diagnostics),
            evidence=tuple(self.evidence[key] for key in sorted(self.evidence)),
            claim_evidence=tuple(
                ClaimEvidenceDependencies(claim_id=key, evidence_ids=self.claim_evidence[key])
                for key in sorted(self.claim_evidence)
            ),
            diagnostics_truncated=self.position > len(self.diagnostics),
        )

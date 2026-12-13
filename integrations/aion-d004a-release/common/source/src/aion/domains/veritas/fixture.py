"""Frozen synthetic payment institution and explicit temporal interventions."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256

from aion.contracts import canonical_json
from aion.contracts.knowledge import ClaimObject, KnownValidity
from aion.cortex.contracts import ClaimInput, EvidenceInput, IngestionBatch
from aion.cortex.registry import OntologyIndex
from aion.domains.cybersecurity import sample as d
from aion.domains.cybersecurity.domain import DOMAIN, term
from aion.mnemosyne.contracts import (
    Commit,
    Operation,
    RecordClaim,
    RecordEvidence,
    RegisterEntity,
    RegisterOntology,
    RetractClaim,
    SourceTimes,
    TemporalClaim,
    TemporalTransaction,
)
from aion.mnemosyne.store import TemporalStore

from .vocabulary import POLICY, VERSION, base_batch, program

AT = datetime(2026, 2, 15, 12, tzinfo=UTC)
START = AT - timedelta(days=5)
COMMITTED = AT + timedelta(days=5)
REVIEW = AT + timedelta(days=14)


def key(local: str) -> str:
    return "synthetic:veritas:" + local


def naming(prefix: str, short: str) -> str:
    return key(f"{prefix}-{short}")


def evidence(label: str, content: str) -> EvidenceInput:
    return d.evidence(
        "veritas-" + label, "veritas-" + label, "Synthetic payment institution. " + content
    )


def times(at: datetime) -> SourceTimes:
    return SourceTimes(published_at=at, modified_at=at, retrieved_at=at + timedelta(hours=1))


@dataclass(slots=True)
class Clock:
    n: int = 0

    def __call__(self) -> datetime:
        self.n += 1
        return COMMITTED + timedelta(seconds=self.n)


def store() -> tuple[TemporalStore, object]:
    token = object()
    return TemporalStore(DOMAIN, write_token=token, clock=Clock()), token


def commit(ledger: TemporalStore, token: object, transaction: TemporalTransaction) -> Commit:
    return ledger.commit(
        canonical_json(transaction), actor_id=key("review-authority"), write_token=token
    )


def tx(name: str, *operations: Operation) -> TemporalTransaction:
    return TemporalTransaction(schema_version="3.0", request_id=key(name), operations=operations)


@dataclass(slots=True)
class Records:
    source: EvidenceInput
    when: datetime
    rows: d.Seed

    @classmethod
    def attributed(cls, tag: str, description: str, at: datetime = START) -> "Records":
        return cls(evidence(tag, description), at, d.Seed())

    def add(self, kind: str, entity: str, **values: ClaimObject) -> None:
        self.rows.entity(self.source, kind, entity)
        for predicate, value in values.items():
            self.rows.claim(self.source, entity, predicate, value)

    def claim(self, entity: str, predicate: str, value: ClaimObject) -> ClaimInput:
        return self.rows.claim(self.source, entity, predicate, value)

    def operations(self) -> tuple[Operation, ...]:
        return (
            RecordEvidence(
                type="evidence_recorded",
                ontology_version=VERSION,
                evidence=self.source,
                source_times=times(self.when),
                reason="Record attributed fixture bytes",
            ),
            *(
                RegisterEntity(
                    type="entity_registered",
                    ontology_version=VERSION,
                    entity=row,
                    reason="Register typed fixture entity",
                )
                for row in self.rows.entities
            ),
            *(
                RecordClaim(
                    type="claim_recorded",
                    ontology_version=VERSION,
                    claim=TemporalClaim(
                        observation=row.model_copy(
                            update={
                                "record": row.record.model_copy(
                                    update={
                                        "ontology_version": VERSION,
                                        "valid_time": KnownValidity(
                                            kind="known", start=self.when, end=None
                                        ),
                                    }
                                )
                            }
                        ),
                        source_times=times(self.when),
                    ),
                    reason="Record attributed fixture claim",
                )
                for row in self.rows.claims
            ),
        )


def attestation(
    tag: str,
    short: str,
    assumption: str,
    verdict: str,
    *,
    method: str = "scoped-functional-test",
    at: datetime = START,
    family: str | None = None,
    control: str | None = None,
) -> Records:
    assertion = Records.attributed(
        tag,
        f"Report {tag} for {short} control {control or assumption} states {verdict}, method {method}.",
        at,
    )
    assertion.add(
        "ControlEffectivenessEvidence",
        key("attestation-" + tag),
        attestationAddressesAssumption=d.ref(naming("assumption", assumption)),
        attestationForExposure=d.ref(naming("assessment", short)),
        attestationRelease=d.ref(d.V18 if short == "processor" else d.V12),
        attestationControl=d.ref(naming("control", control or assumption)),
        attestationConfiguration=d.lit("normal-payment-mode"),
        attestationVerdict=d.lit(verdict),
        attestationMethod=d.lit(method),
        attestationSourceFamily=d.lit(family or tag),
    )
    return assertion


def opinion(tag: str, verdict: str, configuration: str, family: str) -> Records:
    record = Records.attributed(
        "statement-" + tag,
        f"Supplier statement {tag} for checkout 1.2, {configuration}. Verdict {verdict}.",
        AT - timedelta(hours=2),
    )
    record.add(
        "ApplicabilityStatement",
        key("statement-" + tag),
        statementForAssessment=d.ref(naming("assessment", "checkout")),
        statementRelease=d.ref(d.V12),
        statementConfiguration=d.lit(configuration),
        statementVerdict=d.lit(verdict),
        statementSourceFamily=d.lit(family),
    )
    return record


def revisions(
    index: OntologyIndex, batch: IngestionBatch | None = None
) -> dict[str, TemporalTransaction]:
    base = base_batch() if batch is None else batch
    initial = tx(
        "software-inventory",
        RegisterOntology(
            type="ontology_registered", ontology=index.ontology, reason="Pin VERITAS ontology"
        ),
        *(
            RecordEvidence(
                type="evidence_recorded",
                ontology_version=VERSION,
                evidence=row,
                source_times=d.source_times(),
                reason="Capture D001 source",
            )
            for row in base.evidence
        ),
        *(
            RegisterEntity(
                type="entity_registered",
                ontology_version=VERSION,
                entity=row,
                reason="Capture D001 entity",
            )
            for row in base.entities
        ),
        *(
            RecordClaim(
                type="claim_recorded",
                ontology_version=VERSION,
                claim=TemporalClaim(observation=row, source_times=d.source_times()),
                reason="Capture D001 claim",
            )
            for row in base.claims
        ),
    )
    inventory = Records.attributed(
        "inventory",
        "Northstar Synthetic Bank has public checkout, internal processing and payments workloads. "
        "Checkout and payments support the synthetic critical payment data asset. The processor asset "
        "relationship is awaiting independent validation. All identities and values are demonstration data.",
    )
    asset = key("critical-payment-data")
    rule_digest = sha256(canonical_json(program(index))).hexdigest()
    inventory.add("BusinessAsset", asset, assetCriticality=d.lit("critical"))
    inventory.add(
        "EvidenceRequirement",
        key("current-scoped-test"),
        requirementMinSourceFamilies=d.lit(1),
        requirementMaxAgeDays=d.lit(10),
    )
    for short, repo, version, assumptions in (
        ("checkout", d.DIRECT, d.V12, ("checkout-boundary", "checkout-monitor")),
        ("processor", d.TRANSITIVE, d.V18, ("processor-boundary",)),
        ("payments", d.DIRECT, d.V12, ("payments-monitor",)),
    ):
        service, deployment, assessment, decision = (
            naming(role, short) for role in ("service", "deployment", "assessment", "decision")
        )
        inventory.add("Service", service)
        if short != "processor":
            inventory.claim(service, "serviceSupportsAsset", d.ref(asset))
        inventory.add(
            "Deployment",
            deployment,
            deploymentHostsService=d.ref(service),
            deploymentUsesRepository=d.ref(repo),
        )
        inventory.add(
            "ExposureAssessment",
            assessment,
            assessmentDeployment=d.ref(deployment),
            assessmentVulnerability=d.ref(d.VULN),
            assessmentRelease=d.ref(version),
            assessmentAsset=d.ref(asset),
            assessmentConfiguration=d.lit("normal-payment-mode"),
            assessmentPrerequisite=d.lit("known"),
        )
        inventory.add(
            "RiskAcceptanceDecision",
            decision,
            decisionForAssessment=d.ref(assessment),
            decisionOwner=d.lit("synthetic:bank:payment-risk-owner"),
            decisionRevision=d.lit(1),
            decisionMadeAt=d.lit(START.isoformat()),
            decisionReviewBy=d.lit(REVIEW.isoformat()),
            decisionPolicy=d.lit(POLICY),
            decisionOntologyPin=d.lit(index.fingerprint),
            decisionRulePin=d.lit(rule_digest),
            decisionResidualRisk=d.lit(
                "Synthetic owner accepts residual risk pending scheduled review."
            ),
        )
        for name in assumptions:
            control, required = naming("control", name), naming("assumption", name)
            inventory.add("SecurityControl", control)
            inventory.add(
                "DecisionAssumption",
                required,
                assumptionControl=d.ref(control),
                assumptionEvidenceRequirement=d.ref(key("current-scoped-test")),
            )
            inventory.claim(decision, "decisionRequiresAssumption", d.ref(required))

    standby = naming("control", "checkout-standby")
    inventory.add("SecurityControl", standby)
    inventory.claim(
        naming("assumption", "checkout-boundary"), "assumptionAlternativeControl", d.ref(standby)
    )
    gate = attestation("checkout-pass", "checkout", "checkout-boundary", "effective")
    monitor = attestation("checkout-monitor", "checkout", "checkout-monitor", "effective")
    processor = attestation("processor-fail", "processor", "processor-boundary", "ineffective")
    payments_a = attestation("payments-a", "payments", "payments-monitor", "effective")
    payments_b = attestation("payments-b", "payments", "payments-monitor", "effective")
    attested = (gate, monitor, processor, payments_a, payments_b)
    option_rows = Records.attributed(
        "defensive-option-tests",
        "Synthetic test estimates verified outcomes for remediation or restoration of the precisely "
        "listed control. Estimates are scoped to the modeled finding, asset and configuration.",
    )
    for tag, scopes, effect, restored in (
        ("full-remediation", ("checkout", "processor"), "remove-modeled-finding", None),
        ("restore-checkout", ("checkout",), "restore-control", "checkout-boundary"),
        ("restore-processor", ("processor",), "restore-control", "processor-boundary"),
        ("cheap-unverified", ("checkout",), "unverified", None),
    ):
        action = key("option-" + tag)
        option_rows.add(
            "RemediationOption",
            action,
            optionEffect=d.lit(effect),
            optionConfiguration=d.lit("normal-payment-mode"),
        )
        for scope in scopes:
            option_rows.claim(action, "optionAddresses", d.ref(naming("assessment", scope)))
        if restored is not None:
            option_rows.claim(
                action,
                "optionOriginalRelease",
                d.ref(d.V18 if tag == "restore-processor" else d.V12),
            )
            option_rows.claim(
                action, "optionRestoresAssumption", d.ref(naming("assumption", restored))
            )
        if effect == "remove-modeled-finding":
            option_rows.claim(action, "optionReplacementRelease", d.ref(d.V20))

    def withdraw(original: Records) -> RetractClaim:
        claim = next(
            row.record
            for row in original.rows.claims
            if row.record.predicate_id == term("attestationVerdict")
        )
        return RetractClaim(
            type="claim_retracted",
            ontology_version=VERSION,
            claim_id=claim.claim_id,
            reason="Recorded source attestation is no longer eligible",
        )

    impaired = attestation(
        "checkout-fail",
        "checkout",
        "checkout-boundary",
        "ineffective",
        at=AT - timedelta(hours=2),
    )
    relationship = Records.attributed(
        "processor-impact",
        "Verified lineage now identifies processor as supporting payment data.",
        AT - timedelta(hours=1),
    )
    relationship.claim(naming("service", "processor"), "serviceSupportsAsset", d.ref(asset))
    unrelated = Records.attributed("unrelated", "Synthetic unrelated service inventory adjustment.")
    unrelated.add("Service", key("unrelated-reporting-service"))
    return {
        "initial": initial,
        "institution": tx(
            "institution",
            *inventory.operations(),
            *option_rows.operations(),
            *(op for item in attested for op in item.operations()),
        ),
        "control-change": tx("control-change", withdraw(gate), *impaired.operations()),
        "asset-change": tx("asset-change", *relationship.operations()),
        "unrelated": tx("unrelated", *unrelated.operations()),
        "independent": tx("independent", withdraw(payments_a)),
        "apparent-conflict": tx(
            "apparent-conflict",
            *opinion("normal", "affected", "normal-payment-mode", "a").operations(),
            *opinion("alternate", "not-affected", "offline-maintenance", "b").operations(),
        ),
        "conflict": tx(
            "material-conflict",
            *opinion("same-scope", "not-affected", "normal-payment-mode", "c").operations(),
        ),
        "unsupported-control": tx(
            "unsupported-control",
            *attestation(
                "unsupported-checkout",
                "checkout",
                "checkout-boundary",
                "effective",
                method="configuration-status-only",
            ).operations(),
        ),
        "missing-control": tx("missing-control", withdraw(payments_b)),
    }


def initialized(index: OntologyIndex) -> tuple[TemporalStore, object]:
    ledger, authority = store()
    events = revisions(index)
    commit(ledger, authority, events["initial"])
    commit(ledger, authority, events["institution"])
    return ledger, authority

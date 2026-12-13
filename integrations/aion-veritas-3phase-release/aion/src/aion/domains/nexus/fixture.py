"""Synthetic, non-operational protective-assurance events and approved what-if inputs."""

from dataclasses import dataclass
from datetime import timedelta

from aion.contracts import canonical_json
from aion.cortex.registry import OntologyIndex
from aion.domains.cybersecurity import sample as d
from aion.domains.cybersecurity.domain import term
from aion.domains.veritas import fixture as v
from aion.domains.veritas.demo import CHECKOUT, EXPOSURE_A
from aion.domains.veritas.vocabulary import POLICY as VERITAS_POLICY
from aion.mnemosyne.contracts import (
    Commit,
    Operation,
    RecordClaim,
    RegisterOntology,
    RetractClaim,
    TemporalTransaction,
)
from aion.mnemosyne.store import TemporalStore

from .engine import NexusLedger, NexusSession
from .vocabulary import VERSION

MAIN = v.key("nexus-combined-main")
NEW = v.key("nexus-combined-unapproved")
ASSESSMENT_B = v.naming("assessment", "nexus-b")
UNAPPROVED_A = v.naming("assessment", "nexus-unapproved-a")
UNAPPROVED_B = v.naming("assessment", "nexus-unapproved-b")
DECISION_B = v.naming("decision", "nexus-b")
VULN_B = v.key("nexus-finding-b")
PRIMARY = v.naming("control", "checkout-boundary")
STANDBY = v.naming("control", "checkout-standby")
ASSET = v.key("critical-payment-data")
DEPLOYMENT = v.naming("deployment", "checkout")
CONTROL_REQUIREMENT = v.naming("assumption", "checkout-boundary")
CONDITION = v.key("nexus-assurance-scope")
NEW_CONDITION = v.key("nexus-planned-assurance-scope")
CONFIG = "normal-payment-mode"

OMIT = v.key("nexus-simulate-removing-shared-review")
INTRODUCE = v.key("nexus-simulate-review-trigger")
RESTORE_CHECKOUT = v.key("nexus-opt-checkout")
RESTORE_SECOND = v.key("nexus-opt-secondary")
RESTORE_BOTH = v.key("nexus-opt-full-program")


@dataclass(frozen=True, slots=True)
class CatalogEntry:
    combined_id: str
    transaction: TemporalTransaction


@dataclass(frozen=True, slots=True)
class Fixture:
    steps: dict[str, TemporalTransaction]
    changes: dict[str, CatalogEntry]
    options: dict[str, TemporalTransaction]


def rewrite(operation: Operation, index: OntologyIndex, pin: str) -> Operation:
    if isinstance(operation, RegisterOntology):
        return operation.model_copy(update={"ontology": index.ontology})
    updated = operation.model_copy(update={"ontology_version": VERSION})
    if not isinstance(updated, RecordClaim):
        return updated
    observation = updated.claim.observation
    original = observation.record
    patches: dict[str, object] = {"ontology_version": VERSION}
    if original.predicate_id == term("decisionRulePin"):
        patches["object"] = d.lit(pin)
    changed = observation.model_copy(update={"record": original.model_copy(update=patches)})
    return updated.model_copy(
        update={"claim": updated.claim.model_copy(update={"observation": changed})}
    )


def withdraw(claim_id: str) -> RetractClaim:
    return RetractClaim(
        type="claim_retracted",
        ontology_version=VERSION,
        claim_id=claim_id,
        reason="Synthetic review withdrew the selected assertion.",
    )


def before_or_after(tag: str, condition: str, disposition: str) -> tuple[v.Records, str]:
    observation = v.Records.attributed(
        "nexus-" + tag,
        f"Synthetic scoped assurance record {tag} explicitly reports {disposition}.",
        at=v.AT - timedelta(hours=1),
    )
    entity = v.key("nexus-witness-" + tag)
    observation.add(
        "CombinedExposureEvidence",
        entity,
        witnessForCondition=d.ref(condition),
        witnessFamily=d.lit(tag),
    )
    verdict = observation.claim(entity, "witnessDisposition", d.lit(disposition))
    return observation, verdict.record.claim_id


def capture(index: OntologyIndex) -> Fixture:
    session = NexusSession(NexusLedger(index, token=object()), index)
    pin = session.pin.fingerprint
    base = v.revisions(index)

    def step(label: str, *ops: Operation) -> TemporalTransaction:
        return v.tx("nexus-" + label, *(rewrite(op, index, pin) for op in ops))

    inventory = v.Records.attributed(
        "nexus-members", "Synthetic second admitted assessment in the common payment review scope."
    )
    inventory.add(
        "ExposureAssessment",
        ASSESSMENT_B,
        assessmentDeployment=d.ref(DEPLOYMENT),
        assessmentVulnerability=d.ref(VULN_B),
        assessmentRelease=d.ref(d.V12),
        assessmentAsset=d.ref(ASSET),
        assessmentConfiguration=d.lit(CONFIG),
        assessmentPrerequisite=d.lit("known"),
    )
    inventory.add(
        "RiskAcceptanceDecision",
        DECISION_B,
        decisionForAssessment=d.ref(ASSESSMENT_B),
        decisionRequiresAssumption=d.ref(CONTROL_REQUIREMENT),
        decisionOwner=d.lit("synthetic:nexus-owner"),
        decisionMadeAt=d.lit(v.START.isoformat()),
        decisionReviewBy=d.lit(v.REVIEW.isoformat()),
        decisionPolicy=d.lit(VERITAS_POLICY),
        decisionRevision=d.lit(1),
        decisionResidualRisk=d.lit("Synthetic acceptance within the payment review scope."),
        decisionOntologyPin=d.lit(index.fingerprint),
        decisionRulePin=d.lit(pin),
    )
    for assessment, vulnerability in ((UNAPPROVED_A, d.VULN), (UNAPPROVED_B, VULN_B)):
        inventory.add(
            "ExposureAssessment",
            assessment,
            assessmentDeployment=d.ref(DEPLOYMENT),
            assessmentVulnerability=d.ref(vulnerability),
            assessmentRelease=d.ref(d.V12),
            assessmentAsset=d.ref(ASSET),
            assessmentConfiguration=d.lit(CONFIG),
            assessmentPrerequisite=d.lit("known"),
        )
    pairs = {MAIN: (EXPOSURE_A, ASSESSMENT_B), NEW: (UNAPPROVED_A, UNAPPROVED_B)}
    for subject, (left, right) in pairs.items():
        inventory.add(
            "CombinedExposureAssessment",
            subject,
            combinedFirst=d.ref(left),
            combinedSecond=d.ref(right),
            combinedDeployment=d.ref(DEPLOYMENT),
            combinedAsset=d.ref(ASSET),
            combinedConfiguration=d.lit(CONFIG),
        )
    for control in (PRIMARY, STANDBY):
        inventory.claim(MAIN, "combinedProtectiveControl", d.ref(control))
    for decision in (CHECKOUT, DECISION_B):
        inventory.claim(MAIN, "combinedAffectsDecision", d.ref(decision))

    advisor = v.Records.attributed(
        "nexus-advisory-b", "Independent synthetic source reports PyPI affected range [1.0, 1.4)."
    )
    advisory = v.key("nexus-advisory-b")
    advisor.add("Vulnerability", VULN_B)
    advisor.add("SecurityAdvisory", advisory, advisoryDescribesVulnerability=d.ref(VULN_B))
    advisor.rows.advisory_range(advisor.source, "nexus-b", advisory, "1.4")
    primary_b = v.attestation("nexus-b-primary", "nexus-b", "checkout-boundary", "effective")

    conditions = v.Records.attributed(
        "nexus-assurance-roles",
        "Synthetic assurance review links both exact findings to a shared policy condition.",
    )
    for name, condition in ((MAIN, CONDITION), (NEW, NEW_CONDITION)):
        conditions.add(
            "ExposureCondition",
            condition,
            conditionDeployment=d.ref(DEPLOYMENT),
            conditionAsset=d.ref(ASSET),
            conditionConfiguration=d.lit(CONFIG),
            conditionKind=d.lit("shared-assurance-review"),
        )
        conditions.add(
            "JointExposureRequirement",
            name + "-requirement",
            jointForAssessment=d.ref(name),
            jointFirst=d.ref(pairs[name][0]),
            jointSecond=d.ref(pairs[name][1]),
            jointCondition=d.ref(condition),
        )
    first, first_claim = before_or_after("review-a", CONDITION, "confirmed")
    extra, extra_claim = before_or_after("review-b", CONDITION, "confirmed")
    restored, _ = before_or_after("review-restored", CONDITION, "confirmed")
    opposed, opposed_claim = before_or_after("review-opposed", CONDITION, "refuted")
    trigger, _ = before_or_after("planned-change-review", NEW_CONDITION, "confirmed")
    standby_a = v.attestation(
        "nexus-standby-a", "checkout", "checkout-boundary", "effective", control="checkout-standby"
    )
    standby_b = v.attestation(
        "nexus-standby-b", "nexus-b", "checkout-boundary", "effective", control="checkout-standby"
    )

    def claim_id(records: v.Records) -> str:
        return next(
            row.record.claim_id
            for row in records.rows.claims
            if row.record.predicate_id == term("attestationVerdict")
        )

    original_a = v.attestation("checkout-pass", "checkout", "checkout-boundary", "effective")
    remove = (withdraw(claim_id(original_a)), withdraw(claim_id(primary_b)))
    steps = {
        "initial": step("initial", *base["initial"].operations),
        "institution": step("institution", *base["institution"].operations),
        "independent-findings": step(
            "members", *inventory.operations(), *advisor.operations(), *primary_b.operations()
        ),
        "supported-condition": step("grounded", *conditions.operations(), *first.operations()),
        "alternate-condition": step("alternate", *extra.operations()),
        "first-withdrawal": step("first-withdrawal", withdraw(first_claim)),
        "last-withdrawal": step("last-withdrawal", withdraw(extra_claim)),
        "restore": step("restore", *restored.operations()),
        "contradiction": step("contradiction", *opposed.operations()),
        "resolve-contradiction": step("resolve-contradiction", withdraw(opposed_claim)),
        "standby": step("standby", *standby_a.operations(), *standby_b.operations()),
        "standby-withdrawn": step(
            "standby-withdrawn", withdraw(claim_id(standby_a)), withdraw(claim_id(standby_b))
        ),
        "shared-control-withdrawn": step("real-control-withdrawn", *remove),
    }
    # Distinct sources per option avoid duplicate claim IDs when options are combined.
    plan_a = v.attestation(
        "nexus-option-a", "checkout", "checkout-boundary", "effective", control="checkout-standby"
    )
    plan_b = v.attestation(
        "nexus-option-b", "nexus-b", "checkout-boundary", "effective", control="checkout-standby"
    )
    full_a = v.attestation(
        "nexus-option-full-a",
        "checkout",
        "checkout-boundary",
        "effective",
        control="checkout-standby",
    )
    full_b = v.attestation(
        "nexus-option-full-b",
        "nexus-b",
        "checkout-boundary",
        "effective",
        control="checkout-standby",
    )
    return Fixture(
        steps,
        {
            OMIT: CatalogEntry(MAIN, step("hypothesis-omit", *remove)),
            INTRODUCE: CatalogEntry(NEW, step("hypothesis-introduce", *trigger.operations())),
        },
        {
            RESTORE_CHECKOUT: step("option-checkout", *plan_a.operations()),
            RESTORE_SECOND: step("option-secondary", *plan_b.operations()),
            RESTORE_BOTH: step("option-full", *full_a.operations(), *full_b.operations()),
        },
    )


def commit(store: TemporalStore, token: object, transaction: TemporalTransaction) -> Commit:
    return store.commit(
        canonical_json(transaction), actor_id=v.key("nexus-synthetic-review"), write_token=token
    )


def fresh(index: OntologyIndex, commits: int = 0) -> tuple[NexusLedger, object]:
    token = object()
    return NexusLedger(index, token=token, clock=v.Clock(n=2 * commits)), token

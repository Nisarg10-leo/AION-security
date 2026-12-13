"""Deterministic synthetic D001 inputs and reproducible fixtures."""

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

from aion.contracts import (
    ClaimRecord,
    DomainAdapterManifest,
    EntityRecord,
    EvidenceRecord,
    canonical_json,
)
from aion.contracts.knowledge import (
    ClaimObject,
    EntityReference,
    KnownValidity,
    SourceFingerprint,
    TransactionTime,
    TypedLiteral,
)
from aion.cortex.contracts import (
    AdapterManifest,
    ClaimInput,
    EntityInput,
    EvidenceInput,
    IngestionBatch,
)
from aion.cortex.ontology import load_ontology
from aion.cortex.registry import OntologyIndex, index_ontology
from aion.mnemosyne.contracts import (
    Operation,
    RecordClaim,
    RecordDisagreement,
    RecordEvidence,
    RegisterEntity,
    RegisterOntology,
    RetractClaim,
    SourceTimes,
    TemporalClaim,
    TemporalQuery,
    TemporalTransaction,
)
from aion.mnemosyne.store import TemporalStore

from .domain import COMPUTATION, DOMAIN, NS, VERSION, DomainBundle, term
from .identity import package_purl, record_id, version_purl
from .ranges import Affected, Event, Range, evaluate
from .rules import rules

START = datetime(2026, 1, 1, tzinfo=UTC)
AT = datetime(2026, 1, 15, tzinfo=UTC)
COMMIT = datetime(2026, 2, 10, tzinfo=UTC)
VALID = KnownValidity(kind="known", start=START, end=None)
PKG = package_purl("PyPI", "D001_Demo")
NPM_PKG = package_purl("npm", "d001-demo")
PACKAGE = record_id("package", PKG)
NPM_PACKAGE = record_id("package", NPM_PKG)
V12 = record_id("version", version_purl(PKG, "1.2"))
V18 = record_id("version", version_purl(PKG, "1.8"))
V20 = record_id("version", version_purl(PKG, "2.0"))


def synthetic(name: str) -> str:
    return f"synthetic:d001:{name}"


VULN = synthetic("vulnerability")
DIRECT = synthetic("repo-direct")
TRANSITIVE = synthetic("repo-transitive")
UNRELATED = synthetic("repo-unrelated")
REMEDIATION = synthetic("remediation")
SETTING_A = synthetic("setting-a")
SETTING_A2 = synthetic("setting-a2")
SETTING_B = synthetic("setting-b")
SETTING_B2 = synthetic("setting-b2")


def ref(entity: str) -> EntityReference:
    return EntityReference(kind="entity", entity_id=entity)


def lit(value: str | int | bool) -> TypedLiteral:
    if isinstance(value, bool):
        return TypedLiteral(
            kind="literal",
            datatype="http://www.w3.org/2001/XMLSchema#boolean",
            value=str(value).lower(),
        )
    if isinstance(value, int):
        return TypedLiteral(
            kind="literal", datatype="http://www.w3.org/2001/XMLSchema#integer", value=str(value)
        )
    return TypedLiteral(
        kind="literal", datatype="http://www.w3.org/2001/XMLSchema#string", value=value
    )


def query(sequence: int | None = None) -> TemporalQuery:
    return TemporalQuery(
        schema_version="3.0", ontology_version=VERSION, valid_at=AT, through_sequence=sequence
    )


def evidence(label: str, record_label: str, detail: str) -> EvidenceInput:
    content = f"D001 SYNTHETIC | {label} | {detail}"
    return EvidenceInput(
        record=EvidenceRecord(
            schema_version="1.0",
            evidence_id=synthetic("evidence-" + label),
            source_id=synthetic("source-" + record_label),
            source_record_id=synthetic("record-" + record_label),
            source_fingerprint=SourceFingerprint(
                snapshot_id=synthetic("snapshot-" + label),
                content_sha256=sha256(content.encode()).hexdigest(),
            ),
            locator=synthetic("fixture/" + label),
            excerpt=content,
        ),
        content=content,
        metadata={"synthetic": True},
    )


@dataclass(slots=True)
class Seed:
    entities: list[EntityInput] = field(default_factory=list)
    claims: list[ClaimInput] = field(default_factory=list)
    evidence: list[EvidenceInput] = field(default_factory=list)

    def source(self, label: str, record_label: str, detail: str) -> EvidenceInput:
        item = evidence(label, record_label, detail)
        self.evidence.append(item)
        return item

    def claim(
        self, source: EvidenceInput, subject: str, predicate: str, obj: ClaimObject
    ) -> ClaimInput:
        origin = source.record
        key = record_id("claim", origin.evidence_id, subject, predicate, obj.model_dump_json())
        item = ClaimInput(
            record=ClaimRecord(
                schema_version="1.0",
                claim_id=key,
                subject_id=subject,
                predicate_id=term(predicate),
                object=obj,
                source_id=origin.source_id,
                source_record_id=origin.source_record_id,
                source_fingerprint=origin.source_fingerprint,
                evidence_ids=(origin.evidence_id,),
                extraction_method="synthetic-structured-observation",
                epistemic_status="reported",
                valid_time=VALID,
                transaction_time=TransactionTime(recorded_at=COMMIT),
                ontology_version=VERSION,
            )
        )
        self.claims.append(item)
        return item

    def entity(
        self,
        source: EvidenceInput,
        kind: str,
        key: str,
        identifier: str | None = None,
    ) -> str:
        self.entities.append(
            EntityInput(
                record=EntityRecord(
                    schema_version="1.0",
                    entity_id=key,
                    type_id=term(kind),
                )
            )
        )
        self.claim(source, key, "identifier", lit(key if identifier is None else identifier))
        return key

    def batch(self) -> IngestionBatch:
        return IngestionBatch(
            schema_version="2.0",
            ontology_version=VERSION,
            entities=tuple(self.entities),
            claims=tuple(self.claims),
            evidence=tuple(self.evidence),
        )

    def advisory_range(
        self,
        source: EvidenceInput,
        label: str,
        advisory: str,
        fixed: str,
        *,
        previous: str | None = None,
    ) -> ClaimInput:
        revision = self.entity(source, "AdvisoryRevision", synthetic(f"revision-{label}"))
        self.claim(source, revision, "revisionOfAdvisory", ref(advisory))
        self.claim(source, revision, "advisoryRevisionStatus", lit("active"))
        if previous is not None:
            self.claim(source, revision, "revisionSupersedesRevision", ref(previous))
        affected = self.entity(source, "AffectedRange", synthetic(f"range-{label}"))
        link = self.claim(source, revision, "advisoryDefinesAffectedRange", ref(affected))
        self.claim(source, affected, "rangeRecordedInRevision", ref(revision))
        self.claim(source, affected, "affectedRangeTargetsPackage", ref(PACKAGE))
        self.claim(source, affected, "rangeType", lit("ECOSYSTEM"))
        events = (Event(kind="introduced", version="1.0"), Event(kind="fixed", version=fixed))
        for ordinal, event in enumerate(events):
            event_id = self.entity(source, "RangeEvent", synthetic(f"event-{label}-{ordinal}"))
            self.claim(source, affected, "affectedRangeHasEvent", ref(event_id))
            self.claim(source, event_id, "rangeEventKind", lit(event.kind))
            self.claim(source, event_id, "rangeEventVersion", lit(event.version))
            self.claim(source, event_id, "rangeEventOrdinal", lit(ordinal))
        entry = Affected(package=PKG, ranges=(Range(type="ECOSYSTEM", events=events),))
        for value, key in (("1.2", V12), ("1.8", V18), ("2.0", V20)):
            result = evaluate(entry, PKG, value)
            if result.outcome == "MATCH":
                premise = self.claim(source, affected, "rangeMatchesVersion", ref(key))
                self.claims[-1] = premise.model_copy(
                    update={
                        "record": premise.record.model_copy(
                            update={"extraction_method": COMPUTATION}
                        ),
                        "metadata": {"applicability": result.model_dump(mode="json")},
                    }
                )
        return link


@dataclass(frozen=True, slots=True)
class Scenario:
    seed: Seed
    alternate: Seed
    first: ClaimInput
    independent: ClaimInput
    correction: ClaimInput
    weakness_claims: tuple[ClaimInput, ClaimInput]

    def transactions(self, index: OntologyIndex) -> tuple[TemporalTransaction, ...]:
        def imports(
            seed: Seed, times: SourceTimes, previous: str | None = None
        ) -> tuple[Operation, ...]:
            return (
                *(
                    RecordEvidence(
                        type="evidence_recorded" if previous is None else "evidence_revised",
                        ontology_version=VERSION,
                        evidence=source,
                        source_times=times,
                        previous_id=previous,
                        reason="Capture synthetic source revision",
                    )
                    for source in seed.evidence
                ),
                *(
                    RegisterEntity(
                        type="entity_registered",
                        ontology_version=VERSION,
                        entity=entry,
                        reason="Register synthetic domain entity",
                    )
                    for entry in seed.entities
                ),
                *(
                    RecordClaim(
                        type="claim_recorded",
                        ontology_version=VERSION,
                        claim=TemporalClaim(observation=entry, source_times=times),
                        reason="Record synthetic source assertion",
                    )
                    for entry in seed.claims
                ),
            )

        def remove(item: ClaimInput, reason: str) -> RetractClaim:
            return RetractClaim(
                type="claim_retracted",
                ontology_version=VERSION,
                claim_id=item.record.claim_id,
                reason=reason,
            )

        def transaction(name: str, *ops: Operation) -> TemporalTransaction:
            return TemporalTransaction(
                schema_version="3.0", request_id=synthetic(name), operations=ops
            )

        first_times = source_times(False)
        updated_times = source_times(True)
        return (
            transaction(
                "initial",
                RegisterOntology(
                    type="ontology_registered",
                    ontology=index.ontology,
                    reason="Register D001 ontology",
                ),
                *imports(self.seed, first_times),
                RecordDisagreement(
                    type="disagreement_recorded",
                    ontology_version=VERSION,
                    left_id=self.weakness_claims[0].record.claim_id,
                    right_id=self.weakness_claims[1].record.claim_id,
                    policy_id=synthetic("single-primary-weakness-policy"),
                    reason="Preserve conflicting synthetic reports of the designated primary weakness",
                ),
            ),
            transaction(
                "correction",
                *imports(self.alternate, updated_times, synthetic("evidence-a1")),
                remove(self.first, "A2 corrected A1's applicability interval"),
            ),
            transaction(
                "withdraw-a", remove(self.correction, "Source A withdrew its eligible range")
            ),
            transaction(
                "withdraw-b", remove(self.independent, "Source B withdrew its eligible range")
            ),
        )


def source_times(revised: bool = False) -> SourceTimes:
    day = 12 if revised else 2
    return SourceTimes(
        published_at=datetime(2026, 1, day, tzinfo=UTC),
        modified_at=datetime(2026, 1, day + 1, tzinfo=UTC),
        retrieved_at=datetime(2026, 1, day + 2, tzinfo=UTC),
    )


def build_scenario() -> Scenario:
    seed = Seed()
    inventory = seed.source(
        "inventory",
        "inventory",
        "PyPI and npm inventory for d001-demo. The direct repo declares direct-occurrence "
        "resolved to PyPI 1.2. The transitive repo declares parent-occurrence, which depends on "
        "middle-occurrence, which depends on child-occurrence resolved to PyPI 1.8. "
        "The unrelated repo has no dependency path.",
    )
    seed.entity(inventory, "Vulnerability", VULN)
    for key, repo_name in (
        (DIRECT, "direct"),
        (TRANSITIVE, "transitive"),
        (UNRELATED, "unrelated"),
    ):
        seed.entity(
            inventory, "SoftwareRepository", key, f"https://github.com/synthetic-d001/{repo_name}"
        )
    for key, purl, ecosystem, name in (
        (PACKAGE, PKG, "PyPI", "D001_Demo"),
        (NPM_PACKAGE, NPM_PKG, "npm", "d001-demo"),
    ):
        seed.entity(inventory, "Package", key, purl)
        seed.claim(inventory, key, "packageEcosystem", lit(ecosystem))
        seed.claim(inventory, key, "packageName", lit(name))
    for value, key in (("1.2", V12), ("1.8", V18), ("2.0", V20)):
        seed.entity(inventory, "PackageVersion", key, version_purl(PKG, value))
        seed.claim(inventory, key, "versionOfPackage", ref(PACKAGE))
        seed.claim(inventory, key, "versionText", lit(value))
    direct = seed.entity(inventory, "DependencyOccurrence", synthetic("direct-occurrence"))
    root = seed.entity(inventory, "DependencyOccurrence", synthetic("parent-occurrence"))
    middle = seed.entity(inventory, "DependencyOccurrence", synthetic("middle-occurrence"))
    child = seed.entity(inventory, "DependencyOccurrence", synthetic("child-occurrence"))
    seed.claim(inventory, DIRECT, "repositoryHasDependency", ref(direct))
    seed.claim(inventory, TRANSITIVE, "repositoryHasDependency", ref(root))
    seed.claim(inventory, root, "dependencyHasChildOccurrence", ref(middle))
    seed.claim(inventory, middle, "dependencyHasChildOccurrence", ref(child))
    for occurrence, repo in (
        (direct, DIRECT),
        (root, TRANSITIVE),
        (middle, TRANSITIVE),
        (child, TRANSITIVE),
    ):
        seed.claim(inventory, occurrence, "dependencyInRepository", ref(repo))
    seed.claim(inventory, direct, "dependencyResolvesToVersion", ref(V12))
    seed.claim(inventory, child, "dependencyResolvesToVersion", ref(V18))
    seed.claim(inventory, DIRECT, "repositoryContainsComponent", ref(PACKAGE))

    a1 = seed.source(
        "a1",
        "advisory-a",
        "Source A reports synthetic PyPI [1.0, 2.0), designates primary weakness A "
        "and lists the synthetic update as an available remediation.",
    )
    b1 = seed.source(
        "b1",
        "advisory-b",
        "Independent source B reports synthetic PyPI [1.0, 1.5) and primary weakness B.",
    )
    a = seed.entity(a1, "SecurityAdvisory", synthetic("advisory-a"))
    b = seed.entity(b1, "SecurityAdvisory", synthetic("advisory-b"))
    seed.claim(a1, a, "advisoryDescribesVulnerability", ref(VULN))
    seed.claim(b1, b, "advisoryDescribesVulnerability", ref(VULN))
    first = seed.advisory_range(a1, "a1", a, "2.0")
    independent = seed.advisory_range(b1, "b1", b, "1.5")
    weakness = seed.entity(a1, "Weakness", synthetic("weakness"))
    weak_a = seed.claim(a1, VULN, "vulnerabilityHasWeakness", ref(weakness))
    weakness_b = seed.entity(b1, "Weakness", synthetic("weakness-alternate"))
    weak_b = seed.claim(b1, VULN, "vulnerabilityHasWeakness", ref(weakness_b))
    rem = seed.entity(a1, "Remediation", REMEDIATION)
    seed.claim(a1, VULN, "vulnerabilityHasRemediation", ref(rem))

    intel = seed.source(
        "intel",
        "intel",
        "Synthetic catalog explicitly associates the synthetic vulnerability and technique. "
        "Technique-old is revoked and explicitly replaced by technique-active. "
        "Technique-deprecated is deprecated with no declared replacement.",
    )
    technique = seed.entity(intel, "AttackTechnique", synthetic("technique"))
    replacement = seed.entity(intel, "AttackTechnique", synthetic("technique-replacement"))
    for name, target, revoked, deprecated in (
        ("technique-old", technique, True, False),
        ("technique-active", replacement, False, False),
        ("technique-deprecated", technique, False, True),
    ):
        revision = seed.entity(intel, "TechniqueRevision", synthetic(name))
        seed.claim(intel, revision, "revisionOfTechnique", ref(target))
        seed.claim(intel, revision, "techniqueRevoked", lit(revoked))
        seed.claim(intel, revision, "techniqueDeprecated", lit(deprecated))
    seed.claim(
        intel,
        synthetic("technique-old"),
        "techniqueRevisionReplacedBy",
        ref(synthetic("technique-active")),
    )
    association = seed.entity(intel, "ExplicitTechniqueAssociation", synthetic("association"))
    seed.claim(intel, association, "techniqueAssociationReferencesVulnerability", ref(VULN))
    seed.claim(intel, association, "techniqueAssociationReferencesTechnique", ref(technique))
    seed.claim(
        intel, association, "techniqueAssociationContext", lit("Synthetic catalog association")
    )

    conditions = seed.source(
        "conditions",
        "conditions",
        "Configuration inventory records alternate synthetic settings; the setting nodes alone encode no applicability.",
    )
    for key, value in (
        (SETTING_A, "decoder=optional-a"),
        (SETTING_A2, "decoder=optional-b"),
        (SETTING_B, "deployment=isolated-a"),
        (SETTING_B2, "deployment=isolated-b"),
    ):
        seed.entity(conditions, "ConfigurationSetting", key)
        seed.claim(conditions, key, "settingValue", lit(value))
    for label, detail in (
        ("qualified-a", "The 1.2 applicability report is conditional on decoder=optional-a."),
        (
            "qualified-a-question",
            "Separately, the 1.8 report is conditional on decoder=optional-b.",
        ),
        ("qualified-b", "The remediation recommendation is conditional on deployment=isolated-a."),
        (
            "qualified-b-question",
            "A separate deployment report qualifies it with deployment=isolated-b.",
        ),
    ):
        seed.source(label, label, detail)

    alternate = Seed()
    a2 = alternate.source(
        "a2", "advisory-a", "Source A corrects its earlier interval to [1.0, 1.3)."
    )
    correction = alternate.advisory_range(a2, "a2", a, "1.3", previous=synthetic("revision-a1"))
    return Scenario(seed, alternate, first, independent, correction, (weak_a, weak_b))


@dataclass(slots=True)
class Clock:
    tick: int = 0

    def __call__(self) -> datetime:
        self.tick += 1
        return COMMIT + timedelta(seconds=self.tick)


def record(store: TemporalStore, token: object, transaction: TemporalTransaction) -> None:
    store.commit(canonical_json(transaction), actor_id=synthetic("reviewer"), write_token=token)


def history(bundle: DomainBundle) -> tuple[TemporalStore, object]:
    token = object()
    store = TemporalStore(DOMAIN, write_token=token, clock=Clock())
    scenario = build_scenario()
    if scenario.seed.batch() != bundle.batch:
        raise ValueError("the D001 demonstration requires the matching synthetic adapter batch")
    record(store, token, scenario.transactions(bundle.index)[0])
    return store, token


def write_inputs(root: Path) -> OntologyIndex:
    raw = (root / "schema.ttl").read_bytes() + b"\n" + (root / "shapes.ttl").read_bytes()
    manifest = AdapterManifest(
        schema_version="2.0",
        domain_id=DOMAIN,
        namespace=NS,
        provenance=DomainAdapterManifest(
            schema_version="1.0",
            adapter_id="cybersecurity-d001",
            adapter_version="1",
            ontology_id=term("ontology"),
            ontology_version=VERSION,
            format="turtle",
            ontology_sha256=sha256(raw).hexdigest(),
            synthetic=True,
        ),
        protected_ids=tuple(
            map(
                term,
                (
                    "identifier",
                    "versionOfPackage",
                    "advisoryDefinesAffectedRange",
                    "affectedRangeTargetsPackage",
                    "rangeMatchesVersion",
                ),
            )
        ),
    )
    ontology = load_ontology(raw, manifest)
    manifest = manifest.model_copy(update={"required_cardinalities": ontology.cardinalities})
    index = index_ontology(ontology)
    (root / "ontology.ttl").write_bytes(raw)
    (root / "cortex-manifest.json").write_bytes(canonical_json(manifest))
    (root / "records.json").write_bytes(canonical_json(build_scenario().seed.batch()))
    (root / "rules").mkdir(exist_ok=True)
    (root / "rules" / "d001.json").write_bytes(canonical_json(rules(index)))
    return index

"""Domain integrity and guarded reasoning over existing AION snapshot interfaces."""

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from aion.contracts import ClaimRecord, canonical_json
from aion.contracts.knowledge import ClaimObject, EntityReference, TypedLiteral
from aion.cortex.adapter import AdapterBundle, read_adapter
from aion.cortex.contracts import ClaimInput, EntityInput, EvidenceInput, IngestionBatch
from aion.cortex.limits import read_bounded
from aion.cortex.provenance import source_key, verify
from aion.cortex.registry import OntologyIndex
from aion.mnemosyne.contracts import KnowledgeSnapshot, TemporalQuery
from aion.mnemosyne.store import TemporalStore
from aion.synapse.contracts import ReasoningView, RulePin, RuleSet
from aion.synapse.evaluator import prepare_snapshot, reference
from aion.synapse.maintenance import Maintenance
from aion.synapse.registry import RuleRegistry

from .identity import canonical_purl, package_purl, record_id, version_purl
from .ranges import Affected, Applicability, Event, EventKind, Range, evaluate
from .rules import rules

NS = "https://aion.example/cybersecurity/"
VERSION = NS + "v1"
FINGERPRINT = "7bcea125fd4876c4c41451571fc782dd98b685810a18cb89295233e3da83e0db"
DOMAIN = "cybersecurity"
COMPUTATION = "d001-osv-pypi-v1"
OUTPUT_PREDICATES = frozenset(
    {
        "vulnerabilityAffectsVersion",
        "potentialRepositoryExposure",
        "repositoryHasTransitiveDependency",
    }
)
ADVISORY_STATES = frozenset({"active", "withdrawn", "rejected", "superseded", "unverified"})
_EVENT_KINDS: dict[str, EventKind] = {
    "introduced": "introduced",
    "fixed": "fixed",
    "last_affected": "last_affected",
    "limit": "limit",
}


def term(name: str) -> str:
    return NS + name


class DomainError(ValueError):
    """A source or result failed the domain integrity policy."""


@dataclass(frozen=True, slots=True)
class Corpus:
    entities: tuple[EntityInput, ...]
    evidence: tuple[EvidenceInput, ...]
    claims: tuple[ClaimInput, ...]

    @classmethod
    def from_batch(cls, records: IngestionBatch) -> "Corpus":
        return cls(records.entities, records.evidence, records.claims)

    @classmethod
    def from_snapshot(cls, knowledge: KnowledgeSnapshot) -> "Corpus":
        return cls(
            tuple(row.entity for row in knowledge.entities),
            tuple(row.evidence for row in knowledge.evidence),
            tuple(
                row.claim.observation
                for row in knowledge.claims
                if row.epistemic_status in {"reported", "accepted"}
            ),
        )


class Facts:
    def __init__(self, corpus: Corpus, index: OntologyIndex) -> None:
        self.index = index
        self.entities = {
            item.record.entity_id: index.types_of((item.record.type_id, *item.additional_types))
            for item in corpus.entities
        }
        self.evidence = {item.record.evidence_id: item for item in corpus.evidence}
        self.values: dict[tuple[str, str], list[ClaimInput]] = defaultdict(list)
        for item in corpus.claims:
            claim = item.record
            self.values[(claim.subject_id, claim.predicate_id)].append(item)

    def select(self, class_name: str) -> tuple[str, ...]:
        return tuple(
            sorted(key for key, types in self.entities.items() if term(class_name) in types)
        )

    def claims(self, subject: str, predicate: str) -> tuple[ClaimInput, ...]:
        return tuple(self.values.get((subject, term(predicate)), ()))

    def one(self, subject: str, predicate: str) -> ClaimObject:
        values = {row.record.object for row in self.claims(subject, predicate)}
        if len(values) != 1:
            raise DomainError(f"{subject} requires exactly one visible {predicate} value")
        return values.pop()

    def text(self, subject: str, predicate: str) -> str:
        value = self.one(subject, predicate)
        if not isinstance(value, TypedLiteral):
            raise DomainError(f"{predicate} requires a literal")
        return value.value

    def target(self, subject: str, predicate: str) -> str:
        value = self.one(subject, predicate)
        if not isinstance(value, EntityReference):
            raise DomainError(f"{predicate} requires an entity")
        return value.entity_id

    def links(self, subject: str, predicate: str) -> tuple[str, ...]:
        result = []
        for row in self.claims(subject, predicate):
            obj = row.record.object
            if not isinstance(obj, EntityReference):
                raise DomainError(f"{predicate} requires an entity")
            result.append(obj.entity_id)
        return tuple(sorted(set(result)))

    def _range_sources(self, identifier: str) -> tuple[ClaimRecord, ...]:
        fields = (
            "rangeRecordedInRevision",
            "affectedRangeTargetsPackage",
            "rangeType",
            "affectedRangeHasEvent",
            "affectedRangeListedVersion",
        )
        rows = [item.record for key in fields for item in self.claims(identifier, key)]
        for key in self.links(identifier, "affectedRangeHasEvent"):
            for field in ("rangeEventKind", "rangeEventVersion", "rangeEventOrdinal"):
                rows.extend(item.record for item in self.claims(key, field))
        return tuple(rows)

    def range(self, identifier: str) -> Affected:
        package = self.text(self.target(identifier, "affectedRangeTargetsPackage"), "identifier")
        kind = self.text(identifier, "rangeType")
        nodes = self.links(identifier, "affectedRangeHasEvent")
        items = []
        for node in nodes:
            label = self.text(node, "rangeEventKind")
            if label not in _EVENT_KINDS:
                raise DomainError("unrecognized affected range event kind")
            items.append(
                (
                    int(self.text(node, "rangeEventOrdinal")),
                    Event(
                        kind=_EVENT_KINDS[label],
                        version=self.text(node, "rangeEventVersion"),
                    ),
                )
            )
        items.sort(key=lambda item: item[0])
        if [index for index, _ in items] != list(range(len(items))):
            raise DomainError("range event ordinals must be unique and contiguous from zero")
        explicit = tuple(
            sorted(
                {
                    value.record.object.value
                    for value in self.claims(identifier, "affectedRangeListedVersion")
                    if isinstance(value.record.object, TypedLiteral)
                }
            )
        )
        if kind == "EXPLICIT":
            if nodes or not explicit:
                raise DomainError("EXPLICIT format needs only an affected version list")
            return Affected(package=package, versions=explicit)
        if not nodes:
            raise DomainError("the affected range has no events")
        return Affected(
            package=package,
            ranges=(Range(type=kind, events=tuple(ev for _, ev in items)),),
            versions=explicit,
        )

    def applicability(self, range_id: str, version_id: str) -> Applicability:
        package = self.text(self.target(version_id, "versionOfPackage"), "identifier")
        return evaluate(self.range(range_id), package, self.text(version_id, "versionText"))

    def technique_status(self, revision_id: str) -> str:
        revoked = self.text(revision_id, "techniqueRevoked") == "true"
        deprecated = self.text(revision_id, "techniqueDeprecated") == "true"
        if revoked and deprecated:
            return "REVOKED_AND_DEPRECATED"
        return "REVOKED" if revoked else "DEPRECATED" if deprecated else "ACTIVE"

    def _validate_identity(self) -> None:
        if any(
            self.text(entity_id, "identifier") == "" for entity_id in self.select("IdentifiedThing")
        ):
            raise DomainError("domain identifiers must be nonempty")
        for package in self.select("Package"):
            identifier = self.text(package, "identifier")
            ecosystem = self.text(package, "packageEcosystem")
            if ecosystem not in {"PyPI", "npm"}:
                raise DomainError("ecosystem label is outside the D001 identity profile")
            expected = package_purl(ecosystem, self.text(package, "packageName"))
            if (
                canonical_purl(identifier) != identifier
                or expected != identifier
                or package != record_id("package", expected)
            ):
                raise DomainError("package ID, ecosystem, name and canonical PURL disagree")
        for version in self.select("PackageVersion"):
            package = self.text(self.target(version, "versionOfPackage"), "identifier")
            expected = version_purl(package, self.text(version, "versionText"))
            if (
                version != record_id("version", expected)
                or self.text(version, "identifier") != expected
            ):
                raise DomainError("package version ID is inconsistent with its package and version")

    def _same_source(self, rows: tuple[ClaimRecord, ...]) -> tuple[str, str, str]:
        origins = {source_key(row) for row in rows}
        if len(origins) != 1:
            raise DomainError(
                "revision-scoped range facts must have one attested source record and revision"
            )
        return origins.pop()

    def _validate_dependency_paths(self) -> None:
        def snapshot(row: ClaimInput) -> tuple[str, str]:
            source, _, revision = source_key(row.record)
            return source, revision

        dependencies = self.select("DependencyOccurrence")
        repositories = {dep: self.target(dep, "dependencyInRepository") for dep in dependencies}
        graph_snapshots = {}
        for dep in dependencies:
            scopes = {snapshot(row) for row in self.claims(dep, "dependencyInRepository")}
            if len(scopes) != 1:
                raise DomainError(
                    "a dependency occurrence requires one observed inventory snapshot"
                )
            graph_snapshots[dep] = scopes.pop()
        for repo in self.select("SoftwareRepository"):
            for row in self.claims(repo, "repositoryHasDependency"):
                target = row.record.object
                if (
                    not isinstance(target, EntityReference)
                    or repositories[target.entity_id] != repo
                ):
                    raise DomainError(
                        "top-level dependency occurrence belongs to another repository"
                    )
                if snapshot(row) != graph_snapshots[target.entity_id]:
                    raise DomainError(
                        "dependency root must cite the occurrence's inventory snapshot"
                    )
        for dep in dependencies:
            scope = graph_snapshots[dep]
            if any(
                snapshot(row) != scope for row in self.claims(dep, "dependencyResolvesToVersion")
            ):
                raise DomainError(
                    "dependency resolution must cite the occurrence's inventory snapshot"
                )
            for row in self.claims(dep, "dependencyHasChildOccurrence"):
                target = row.record.object
                if not isinstance(target, EntityReference):
                    raise DomainError("dependency child must reference an occurrence")
                child = target.entity_id
                if child == dep or repositories[child] != repositories[dep]:
                    raise DomainError(
                        "dependency path crosses repository scopes or has a self-edge"
                    )
                if snapshot(row) != scope or graph_snapshots[child] != scope:
                    raise DomainError("dependency path crosses inventory snapshots")

    def validate(self) -> None:
        self._validate_identity()
        for (_, iri), rows in self.values.items():
            if iri.removeprefix(NS) in OUTPUT_PREDICATES:
                raise DomainError("reasoner output terms cannot be ingested as source claims")
            if any(not row.record.evidence_ids for row in rows):
                raise DomainError("domain claims require evidence")
        self._validate_dependency_paths()
        parents: dict[str, str] = {}
        for revision in self.select("AdvisoryRevision"):
            advisory = self.target(revision, "revisionOfAdvisory")
            status = self.text(revision, "advisoryRevisionStatus")
            if status not in ADVISORY_STATES:
                raise DomainError("unsupported advisory revision status")
            previous = self.links(revision, "revisionSupersedesRevision")
            if previous:
                if len(previous) != 1 or self.target(previous[0], "revisionOfAdvisory") != advisory:
                    raise DomainError("advisory supersession crosses source advisory identity")
                parents[revision] = previous[0]
            for range_id in self.links(revision, "advisoryDefinesAffectedRange"):
                if (
                    status != "active"
                    or self.target(range_id, "rangeRecordedInRevision") != revision
                ):
                    raise DomainError("ineligible advisory revision or mismatched range ownership")
                linked = tuple(
                    row.record
                    for row in self.claims(revision, "advisoryDefinesAffectedRange")
                    if isinstance(row.record.object, EntityReference)
                    and row.record.object.entity_id == range_id
                )
                revision_facts = tuple(
                    row.record
                    for predicate in ("revisionOfAdvisory", "advisoryRevisionStatus")
                    for row in self.claims(revision, predicate)
                )
                self._same_source((*self._range_sources(range_id), *linked, *revision_facts))
        for prior in parents.values():
            if self.links(prior, "advisoryDefinesAffectedRange"):
                raise DomainError("superseded revision retains an eligible range link")
        for revision in parents:
            seen = set()
            cursor = revision
            while cursor in parents:
                if cursor in seen:
                    raise DomainError("advisory revision lineage contains a cycle")
                seen.add(cursor)
                cursor = parents[cursor]
        event_owners: dict[str, str] = {}
        for range_id in self.select("AffectedRange"):
            entry = self.range(range_id)
            for event in self.links(range_id, "affectedRangeHasEvent"):
                if event_owners.setdefault(event, range_id) != range_id:
                    raise DomainError("range events must belong to a single affected range")
            if evaluate(entry, entry.package, "0").outcome == "INVALID_RANGE":
                raise DomainError("invalid supported affected range")
            base_claims = self._range_sources(range_id)
            source = self._same_source(base_claims)
            evidence = {ref for item in base_claims for ref in item.evidence_ids}
            for match in self.claims(range_id, "rangeMatchesVersion"):
                fact = match.record
                if not isinstance(fact.object, EntityReference):
                    raise DomainError("range match object must resolve to a package version")
                result = self.applicability(range_id, fact.object.entity_id)
                if (
                    result.outcome != "MATCH"
                    or match.metadata.get("applicability") != result.model_dump(mode="json")
                    or fact.extraction_method != COMPUTATION
                    or source_key(fact) != source
                    or evidence != set(fact.evidence_ids)
                    or any(
                        ref not in self.evidence
                        or self.evidence[ref].kind != "observed"
                        or source_key(self.evidence[ref].record) != source
                        or verify(self.evidence[ref]).integrity != "verified"
                        for ref in evidence
                    )
                ):
                    raise DomainError(
                        "range-match premise failed deterministic and provenance validation"
                    )
        if set(event_owners) != set(self.select("RangeEvent")):
            raise DomainError("unbound range event")
        for revision in self.select("TechniqueRevision"):
            replacements = self.links(revision, "techniqueRevisionReplacedBy")
            if replacements and (
                len(replacements) != 1
                or revision in replacements
                or self.text(revision, "techniqueRevoked") != "true"
            ):
                raise DomainError(
                    "only an explicit revocation can name a separate replacement revision"
                )
        for association in self.select("ExplicitTechniqueAssociation"):
            self.target(association, "techniqueAssociationReferencesVulnerability")
            self.target(association, "techniqueAssociationReferencesTechnique")
            association_rows = tuple(
                claim
                for predicate in (
                    "techniqueAssociationReferencesVulnerability",
                    "techniqueAssociationReferencesTechnique",
                    "techniqueAssociationContext",
                )
                for claim in self.claims(association, predicate)
            )
            self._same_source(tuple(row.record for row in association_rows))
            if any(
                ref not in self.evidence or self.evidence[ref].kind != "observed"
                for row in association_rows
                for ref in row.record.evidence_ids
            ):
                raise DomainError("technique association requires observed source evidence")


@dataclass(frozen=True, slots=True)
class DomainBundle:
    adapter: AdapterBundle
    index: OntologyIndex
    batch: IngestionBatch
    registry: RuleRegistry
    pin: RulePin

    def select(self, store: TemporalStore, query: TemporalQuery) -> tuple[Facts, TemporalQuery]:
        if (
            query.ontology_version != VERSION
            or query.valid_at is None
            or query.unknown_mode != "exclude"
        ):
            raise DomainError(
                "domain reasoning requires the D001 ontology and a definite valid instant"
            )
        scope = store.reasoning_snapshot(query)
        if (
            scope.knowledge.domain_id != DOMAIN
            or scope.knowledge.ontologies[0].fingerprint != self.index.fingerprint
        ):
            raise DomainError("snapshot differs from the approved D001 domain and ontology")
        facts = Facts(Corpus.from_snapshot(scope.knowledge), self.index)
        facts.validate()
        return facts, scope.knowledge.query.model_copy(
            update={"through_sequence": scope.knowledge.through_sequence}
        )

    def reason(self, store: TemporalStore, query: TemporalQuery) -> ReasoningView:
        _, frozen = self.select(store, query)
        return reference(
            prepare_snapshot(store.reasoning_snapshot(frozen), self.registry, self.pin)
        )

    def maintain(self, store: TemporalStore, query: TemporalQuery) -> "GuardedMaintenance":
        return GuardedMaintenance(self, store, query)


class GuardedMaintenance:
    """Re-use SYNAPSE maintenance, exposing only domain-validated contexts."""

    def __init__(self, bundle: DomainBundle, store: TemporalStore, query: TemporalQuery) -> None:
        self._bundle, self._store, self._query = bundle, store, query
        self._maintenance = Maintenance(store, query, bundle.registry, bundle.pin)

    def refresh(self) -> ReasoningView:
        _, pinned = self._bundle.select(self._store, self._query)
        view = self._maintenance.refresh()
        if view.context.through_sequence != pinned.through_sequence:
            raise DomainError("domain history changed during analysis; retry on a stable snapshot")
        return view


def load_domain(root: Path) -> DomainBundle:
    bundle = read_adapter(root)
    if (
        bundle.manifest.domain_id != DOMAIN
        or bundle.manifest.provenance.ontology_version != VERSION
    ):
        raise DomainError("unexpected D001 adapter identity")
    index = bundle.registry.resolve(DOMAIN, VERSION)
    if index.fingerprint != FINGERPRINT:
        raise DomainError("ontology artifact differs from the approved D001 fingerprint")
    token = object()
    decision = bundle.pipeline(token).validate(bundle.records)
    if decision.outcome != "VALIDATED":
        raise DomainError("CORTEX rejected domain adapter records")
    batch = IngestionBatch.from_json(bundle.records)
    Facts(Corpus.from_batch(batch), index).validate()
    registry = RuleRegistry(approval_token=token)
    program = RuleSet.from_json(read_bounded(root / "rules" / "d001.json", RuleSet.max_wire_bytes))
    if program != rules(index):
        raise DomainError("rule artifact differs from the approved D001 program")
    pin = registry.register(
        canonical_json(program),
        index.ontology,
        approval_token=token,
    )
    return DomainBundle(bundle, index, batch, registry, pin)

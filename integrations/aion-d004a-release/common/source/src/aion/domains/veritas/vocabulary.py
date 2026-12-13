"""Additive VERITAS vocabulary and SYNAPSE program over the D001 adapter."""

from hashlib import sha256
from pathlib import Path

from aion.contracts import DomainAdapterManifest, canonical_json
from aion.cortex.adapter import read_adapter
from aion.cortex.contracts import AdapterManifest, IngestionBatch
from aion.cortex.ontology import load_ontology
from aion.cortex.registry import OntologyIndex, index_ontology
from aion.domains.cybersecurity import sample
from aion.domains.cybersecurity.domain import DOMAIN, NS, term
from aion.domains.cybersecurity.rules import rules as d001_rules
from aion.synapse.contracts import Atom, Rule, RuleSet, Variable, VariableType

VERSION = term("veritas-v1")
FINGERPRINT = "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e"
POLICY = "veritas:scoped-decision:1"
OUTPUTS = (
    "deploymentHasResolvedVersion",
    "assessmentHasAffectedRelease",
    "assessmentHasVerifiedAsset",
)

# Each entry declares (predicate, range, [min,max]). Unbounded sides are None.
# String and integer are the only additional literal types.
VOCABULARY: dict[str, tuple[tuple[str, str, int | None, int | None], ...]] = {
    "Service": (("serviceSupportsAsset", "BusinessAsset", None, None),),
    "Deployment": (
        ("deploymentHostsService", "Service", 1, 1),
        ("deploymentUsesRepository", "SoftwareRepository", 1, 1),
        ("deploymentHasResolvedVersion", "PackageVersion", None, None),
    ),
    "BusinessAsset": (("assetCriticality", "string", 1, 1),),
    "SecurityControl": (),
    "ControlEffectivenessEvidence": (
        ("attestationAddressesAssumption", "DecisionAssumption", 1, 1),
        ("attestationForExposure", "ExposureAssessment", 1, 1),
        ("attestationRelease", "PackageVersion", 1, 1),
        ("attestationControl", "SecurityControl", 1, 1),
        ("attestationConfiguration", "string", 1, 1),
        ("attestationVerdict", "string", None, 1),
        ("attestationMethod", "string", 1, 1),
        ("attestationSourceFamily", "string", 1, 1),
    ),
    "ExposureAssessment": (
        ("assessmentDeployment", "Deployment", 1, 1),
        ("assessmentVulnerability", "Vulnerability", 1, 1),
        ("assessmentRelease", "PackageVersion", 1, 1),
        ("assessmentAsset", "BusinessAsset", 1, 1),
        ("assessmentConfiguration", "string", 1, 1),
        ("assessmentPrerequisite", "string", 1, 1),
        ("assessmentHasAffectedRelease", "PackageVersion", None, None),
        ("assessmentHasVerifiedAsset", "BusinessAsset", None, None),
    ),
    "RiskAcceptanceDecision": (
        ("decisionForAssessment", "ExposureAssessment", 1, 1),
        ("decisionRequiresAssumption", "DecisionAssumption", 1, None),
        ("decisionOwner", "string", 1, 1),
        ("decisionMadeAt", "string", 1, 1),
        ("decisionReviewBy", "string", 1, 1),
        ("decisionPolicy", "string", 1, 1),
        ("decisionRevision", "integer", 1, 1),
        ("decisionResidualRisk", "string", 1, 1),
        ("decisionOntologyPin", "string", 1, 1),
        ("decisionRulePin", "string", 1, 1),
    ),
    "DecisionAssumption": (
        ("assumptionControl", "SecurityControl", 1, 1),
        ("assumptionAlternativeControl", "SecurityControl", None, None),
        ("assumptionEvidenceRequirement", "EvidenceRequirement", 1, 1),
    ),
    "EvidenceRequirement": (
        ("requirementMinSourceFamilies", "integer", 1, 1),
        ("requirementMaxAgeDays", "integer", 1, 1),
    ),
    "ApplicabilityStatement": (
        ("statementForAssessment", "ExposureAssessment", 1, 1),
        ("statementRelease", "PackageVersion", 1, 1),
        ("statementConfiguration", "string", 1, 1),
        ("statementVerdict", "string", 1, 1),
        ("statementSourceFamily", "string", 1, 1),
    ),
    "RemediationOption": (
        ("optionAddresses", "ExposureAssessment", 1, None),
        ("optionEffect", "string", 1, 1),
        ("optionConfiguration", "string", 1, 1),
        ("optionOriginalRelease", "PackageVersion", None, 1),
        ("optionRestoresAssumption", "DecisionAssumption", None, 1),
        ("optionReplacementRelease", "PackageVersion", None, 1),
    ),
    # Constraints and scenarios are supplied as verified request payloads. These two
    # classes let graph owners reference those versioned records when projecting them.
    "BusinessConstraint": (),
    "CounterfactualScenario": (),
}


def source_turtle(base: Path) -> bytes:
    original = (
        (base / "ontology.ttl")
        .read_text(encoding="utf-8")
        .replace("owl:versionIRI d:v1", "owl:versionIRI d:veritas-v1")
    )
    lines = ["", "# Additive VERITAS decision assurance declarations."]
    for class_name, predicates in VOCABULARY.items():
        lines.append(f"d:{class_name} a owl:Class ; rdfs:subClassOf d:IdentifiedThing .")
        for key, range_name, _, _ in predicates:
            literal = range_name in {"string", "integer"}
            kind = "DatatypeProperty" if literal else "ObjectProperty"
            range_iri = f"xsd:{range_name}" if literal else f"d:{range_name}"
            lines.append(
                f"d:{key} a owl:{kind} ; rdfs:domain d:{class_name} ; rdfs:range {range_iri} ."
            )
        paths = []
        for key, _, minimum, maximum in predicates:
            if minimum is None and maximum is None:
                continue
            parts = [f"sh:path d:{key}"]
            if minimum is not None:
                parts.append(f"sh:minCount {minimum}")
            if maximum is not None:
                parts.append(f"sh:maxCount {maximum}")
            paths.append("  sh:property [ " + " ; ".join(parts) + " ]")
        if paths:
            header = f"d:{class_name}VeritasShape a sh:NodeShape ; sh:targetClass d:{class_name}"
            lines.append(" ;\n".join((header, *paths)) + " .")
    return (original.rstrip() + "\n" + "\n".join(lines) + "\n").encode()


def program(index: OntologyIndex) -> RuleSet:
    def rule(
        name: str,
        declaration: dict[str, str],
        head: tuple[str, str, str],
        *premises: tuple[str, str, str],
    ) -> Rule:
        def atom(parts: tuple[str, str, str]) -> Atom:
            predicate, subject, obj = parts
            return Atom(
                predicate_id=term(predicate),
                subject=Variable(kind="variable", name=subject),
                object=Variable(kind="variable", name=obj),
            )

        return Rule(
            rule_id=name,
            version="1",
            provenance="VERITAS approved defensive impact policy",
            variables=tuple(VariableType(name=k, type_id=term(v)) for k, v in declaration.items()),
            body=tuple(map(atom, premises)),
            head=atom(head),
        )

    dep = {
        "deployment": "Deployment",
        "repo": "SoftwareRepository",
        "occurrence": "DependencyOccurrence",
        "version": "PackageVersion",
    }
    path = (
        rule(
            f"V01-{family}",
            dep,
            ("deploymentHasResolvedVersion", "deployment", "version"),
            ("deploymentUsesRepository", "deployment", "repo"),
            (pred, "repo", "occurrence"),
            ("dependencyResolvesToVersion", "occurrence", "version"),
        )
        for family, pred in (
            ("direct", "repositoryHasDependency"),
            ("transitive", "repositoryHasTransitiveDependency"),
        )
    )
    affected = rule(
        "V02",
        {
            "assessment": "ExposureAssessment",
            "deployment": "Deployment",
            "vuln": "Vulnerability",
            "version": "PackageVersion",
        },
        ("assessmentHasAffectedRelease", "assessment", "version"),
        ("assessmentDeployment", "assessment", "deployment"),
        ("assessmentVulnerability", "assessment", "vuln"),
        ("assessmentRelease", "assessment", "version"),
        ("deploymentHasResolvedVersion", "deployment", "version"),
        ("vulnerabilityAffectsVersion", "vuln", "version"),
    )
    asset = rule(
        "V03",
        {
            "assessment": "ExposureAssessment",
            "deployment": "Deployment",
            "service": "Service",
            "asset": "BusinessAsset",
        },
        ("assessmentHasVerifiedAsset", "assessment", "asset"),
        ("assessmentDeployment", "assessment", "deployment"),
        ("assessmentAsset", "assessment", "asset"),
        ("deploymentHostsService", "deployment", "service"),
        ("serviceSupportsAsset", "service", "asset"),
    )
    return RuleSet(
        schema_version="4.0",
        domain_id=DOMAIN,
        ontology_version=VERSION,
        ontology_fingerprint=index.fingerprint,
        rule_set_id="cybersecurity:veritas",
        version="1",
        rules=(*d001_rules(index).rules, *path, affected, asset),
    )


def base_batch() -> IngestionBatch:
    base = sample.build_scenario().seed.batch()
    return base.model_copy(
        update={
            "ontology_version": VERSION,
            "claims": tuple(
                item.model_copy(
                    update={
                        "record": item.record.model_copy(update={"ontology_version": VERSION}),
                    }
                )
                for item in base.claims
            ),
        }
    )


def generate(base: Path, root: Path) -> None:
    raw = source_turtle(base)
    manifest = AdapterManifest(
        schema_version="2.0",
        domain_id=DOMAIN,
        namespace=NS,
        provenance=DomainAdapterManifest(
            schema_version="1.0",
            adapter_id="cybersecurity-veritas",
            adapter_version="1",
            ontology_id=term("ontology"),
            ontology_version=VERSION,
            format="turtle",
            synthetic=True,
            ontology_sha256=sha256(raw).hexdigest(),
        ),
    )
    ontology = load_ontology(raw, manifest)
    manifest = manifest.model_copy(
        update={
            "required_cardinalities": ontology.cardinalities,
            "protected_ids": tuple(sorted(index_ontology(ontology).predicates)),
        }
    )
    index = index_ontology(load_ontology(raw, manifest))
    root.mkdir(parents=True, exist_ok=True)
    (root / "ontology.ttl").write_bytes(raw)
    (root / "cortex-manifest.json").write_bytes(canonical_json(manifest))
    (root / "records.json").write_bytes(canonical_json(base_batch()))
    (root / "rules.json").write_bytes(canonical_json(program(index)))


def checked_index(root: Path) -> OntologyIndex:
    bundle = read_adapter(root)
    index = bundle.registry.resolve(DOMAIN, VERSION)
    if index.fingerprint != FINGERPRINT:
        raise ValueError("VERITAS ontology differs from the reviewed version")
    if bundle.pipeline(object()).validate(bundle.records).outcome != "VALIDATED":
        raise ValueError("VERITAS adapter batch failed CORTEX validation")
    if RuleSet.from_json((root / "rules.json").read_bytes()) != program(index):
        raise ValueError("VERITAS rules differ from the reviewed rule program")
    return index

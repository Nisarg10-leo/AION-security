"""Reviewed declarative rules authorized for D001 reasoning."""

from aion.cortex.registry import OntologyIndex
from aion.synapse.contracts import Atom, Rule, RuleSet, Variable, VariableType


def rules(index: OntologyIndex) -> RuleSet:
    def build(
        key: str,
        variables: dict[str, str],
        head: tuple[str, str, str],
        *body: tuple[str, str, str],
    ) -> Rule:
        def atom(parts: tuple[str, str, str]) -> Atom:
            predicate, subject, obj = parts
            return Atom(
                predicate_id=index.ontology.namespace + predicate,
                subject=Variable(kind="variable", name=subject),
                object=Variable(kind="variable", name=obj),
            )

        return Rule(
            rule_id=key,
            version="1",
            provenance="D001 reviewed defensive inference policy",
            variables=tuple(
                VariableType(name=name, type_id=index.ontology.namespace + kind)
                for name, kind in variables.items()
            ),
            head=atom(head),
            body=tuple(map(atom, body)),
        )

    path_vars = {
        "repo": "SoftwareRepository",
        "dep": "DependencyOccurrence",
        "child": "DependencyOccurrence",
    }
    exposure_vars = {
        "repo": "SoftwareRepository",
        "dep": "DependencyOccurrence",
        "version": "PackageVersion",
        "vuln": "Vulnerability",
    }
    return RuleSet(
        schema_version="4.0",
        domain_id="cybersecurity",
        ontology_version=index.ontology.definition.version,
        ontology_fingerprint=index.fingerprint,
        rule_set_id="cybersecurity:d001",
        version="1",
        rules=(
            build(
                "R01",
                {
                    "rev": "AdvisoryRevision",
                    "advisory": "SecurityAdvisory",
                    "range": "AffectedRange",
                    "p": "Package",
                    "version": "PackageVersion",
                    "vuln": "Vulnerability",
                },
                ("vulnerabilityAffectsVersion", "vuln", "version"),
                ("revisionOfAdvisory", "rev", "advisory"),
                ("advisoryDescribesVulnerability", "advisory", "vuln"),
                ("advisoryDefinesAffectedRange", "rev", "range"),
                ("affectedRangeTargetsPackage", "range", "p"),
                ("versionOfPackage", "version", "p"),
                ("rangeMatchesVersion", "range", "version"),
            ),
            build(
                "R02",
                exposure_vars,
                ("potentialRepositoryExposure", "repo", "vuln"),
                ("repositoryHasDependency", "repo", "dep"),
                ("dependencyResolvesToVersion", "dep", "version"),
                ("vulnerabilityAffectsVersion", "vuln", "version"),
            ),
            build(
                "R03-seed",
                path_vars,
                ("repositoryHasTransitiveDependency", "repo", "child"),
                ("repositoryHasDependency", "repo", "dep"),
                ("dependencyHasChildOccurrence", "dep", "child"),
            ),
            build(
                "R03-step",
                path_vars,
                ("repositoryHasTransitiveDependency", "repo", "child"),
                ("repositoryHasTransitiveDependency", "repo", "dep"),
                ("dependencyHasChildOccurrence", "dep", "child"),
            ),
            build(
                "R03-exposure",
                exposure_vars,
                ("potentialRepositoryExposure", "repo", "vuln"),
                ("repositoryHasTransitiveDependency", "repo", "dep"),
                ("dependencyResolvesToVersion", "dep", "version"),
                ("vulnerabilityAffectsVersion", "vuln", "version"),
            ),
        ),
    )

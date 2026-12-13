# D001 predicate dictionary

Local names expand under `https://aion.example/cybersecurity/`. Datatypes use the XML Schema namespace. Cardinality is per typed subject and counts distinct visible objects. `*` means the profile declares no maximum. The global v2/v3 bounds still apply. CORTEX compiles class and datatype signatures plus declared SHACL cardinalities. The D001 domain gate applies the additional rules in the [domain policy](../policies/DOMAIN_POLICY.md).

| Code | Evidence and temporal interpretation |
| --- | --- |
| I | Observed identity or attribution evidence. Record original spelling and source revision. Identity key must be stable across valid scopes. |
| D | Observed repository/dependency/configuration inventory evidence and its actual observed validity. A dependency link is scoped to its source graph and repo. |
| A | Attributed advisory-record evidence. Keep revisions immutable and visible at the chosen knowledge cutoff. Eligibility follows the active revision link. Range facts use the owning revision's origin. |
| M | Deterministic positive result. Attach the owning range source evidence and exact evaluator output. The domain gate recomputes it for the selected temporal scope. |
| S | Observed explicit source assertion. Preserve its claimed scope and source identity. An explicit technique association needs three co-attributed fields. |
| T | Source version/snapshot evidence. Preserve separate revocation and deprecation fields and explicit replacement provenance. |
| P | Rebuildable provenance projection whose policy, validity and scope come from the authoritative referenced facts/log/proof. |
| R | Rule-derived at pinned ontology/rule version, valid instant and knowledge cutoff. Evidence is reachable through justified premises. Domain source admission forbids these three predicates. |

| Predicate | Domain | Range | Count | Meaning | Alignment | Policy |
| --- | --- | --- | --- | --- | --- | --- |
| `advisoryDefinesAffectedRange` | `AdvisoryRevision` | `AffectedRange` | 0–* | Eligible applicability scope of an active revision | OSV affected and D001 eligibility | A |
| `advisoryDescribesVulnerability` | `SecurityAdvisory` | `Vulnerability` | 1–1 | Publisher-scoped source advisory refers to a vulnerability | OSV, CVE, GHSA | I |
| `advisoryRevisionStatus` | `AdvisoryRevision` | `string` | 1–1 | Status of the source revision represented in the local view | OSV withdrawn, CVE/GHSA status | A |
| `affectedRangeHasEvent` | `AffectedRange` | `RangeEvent` | 0–*, profile requires events unless EXPLICIT | One source range event in this affected entry | OSV affected.ranges.events | A |
| `affectedRangeListedVersion` | `AffectedRange` | `string` | 0–* | An explicit included source version token | OSV affected.versions | A |
| `affectedRangeTargetsPackage` | `AffectedRange` | `Package` | 1–1 | Exact package qualified by one affected entry | OSV affected.package | A |
| `claimSupportedByEvidence` | `Claim` | `Evidence` | 1–* | References to the evidence IDs in the authoritative claim | PROV-O derivation concept, AION v1 | P |
| `dependencyHasChildOccurrence` | `DependencyOccurrence` | `DependencyOccurrence` | 0–* | Explicit next occurrence in the same repository dependency graph | Local | D |
| `dependencyInRepository` | `DependencyOccurrence` | `SoftwareRepository` | 1–1 | Owning repository of an occurrence | Local | D |
| `dependencyResolvesToVersion` | `DependencyOccurrence` | `PackageVersion` | 0–1 | Exact installed or resolved package release for this occurrence | Local | D |
| `derivationSupportsClaim` | `DerivationReference` | `Claim` | 0–* | Projection of a grounded rule justification | AION v4 | P |
| `evidenceDerivedFromSourceRecord` | `Evidence` | `SourceRecord` | 1–1 | Observed bytes or excerpt originate in a versioned source record | PROV-O derivation concept, AION v1/v3 | P |
| `identifier` | `IdentifiedThing` | `string` | 1–1 | Canonical domain value for the subject | PURL or authority ID where applicable | I |
| `packageEcosystem` | `Package` | `string` | 1–1 | Canonical registry family, PyPI or npm | OSV and PURL | I |
| `packageName` | `Package` | `string` | 1–1 | Source-reported project name, including npm scope when applicable | OSV and PURL | I |
| `potentialRepositoryExposure` | `SoftwareRepository` | `Vulnerability` | 0–* | A resolved occurrence supports potential repository exposure | AION v4 R02/R03 | R |
| `rangeEventKind` | `RangeEvent` | `string` | 1–1 | One of introduced, fixed, last_affected, limit | OSV events | A |
| `rangeEventOrdinal` | `RangeEvent` | `integer` | 1–1 | Zero-based source position used in audit and replay | Local ordered projection | A |
| `rangeEventVersion` | `RangeEvent` | `string` | 1–1 | Original version or boundary token for this event | OSV events | A |
| `rangeMatchesVersion` | `AffectedRange` | `PackageVersion` | 0–* | Verified computational positive match of this one range against this one known release | OSV evaluation and PyPA version ordering | M |
| `rangeRecordedInRevision` | `AffectedRange` | `AdvisoryRevision` | 1–1 | Stable owning revision of archived range and event facts | OSV affected | A |
| `rangeType` | `AffectedRange` | `string` | 1–1 | Source interval scheme, or local EXPLICIT for a list-only entry | OSV affected.ranges.type | A |
| `repositoryContainsComponent` | `SoftwareRepository` | `SoftwareComponent` | 0–* | Component directly recorded in a repository inventory | Local | D |
| `repositoryHasDependency` | `SoftwareRepository` | `DependencyOccurrence` | 0–* | Explicit top-level inventory or lockfile occurrence | Local | D |
| `repositoryHasTransitiveDependency` | `SoftwareRepository` | `DependencyOccurrence` | 0–* | Explicit multi-edge occurrence path from repository through inventory | AION v4 R03 | R |
| `revisionOfAdvisory` | `AdvisoryRevision` | `SecurityAdvisory` | 1–1 | Immutable source revision belongs to one advisory | OSV lifecycle, PROV-O derived | A |
| `revisionOfTechnique` | `TechniqueRevision` | `AttackTechnique` | 1–1 | Stable technique represented by a source revision | STIX object identity/versioning | T |
| `revisionSupersedesRevision` | `AdvisoryRevision` | `AdvisoryRevision` | 0–1 | Explicit same-advisory revision lineage | PROV-O revision locally mapped | A |
| `settingValue` | `ConfigurationSetting` | `string` | 1–1 | Observed setting token in configuration inventory | Local | D |
| `snapshotOfSource` | `SourceSnapshot` | `Source` | 1–1 | Captured snapshot is attributable to one publisher or source | PROV-O Entity, AION v1/v3 | P |
| `sourceRecordBelongsToSnapshot` | `SourceRecord` | `SourceSnapshot` | 1–1 | Attributed record belongs to the named captured source revision | PROV-O Entity, AION v1/v3 | P |
| `techniqueAssociationContext` | `ExplicitTechniqueAssociation` | `string` | 1–1 | Source context delimiting the reported association | Local | S |
| `techniqueAssociationReferencesTechnique` | `ExplicitTechniqueAssociation` | `AttackTechnique` | 1–1 | ATT&CK technique object of an observed association | STIX relation concept, local roles | S |
| `techniqueAssociationReferencesVulnerability` | `ExplicitTechniqueAssociation` | `Vulnerability` | 1–1 | Vulnerability subject of an observed association | STIX relation concept, local roles | S |
| `techniqueDeprecated` | `TechniqueRevision` | `boolean` | 1–1 | Explicit ATT&CK deprecation flag | ATT&CK deprecation | T |
| `techniqueRevisionReplacedBy` | `TechniqueRevision` | `TechniqueRevision` | 0–1 | Explicit replacement revision cited by the source on revocation | ATT&CK replacement | T |
| `techniqueRevoked` | `TechniqueRevision` | `boolean` | 1–1 | Explicit source revocation flag | STIX revoked | T |
| `versionOfPackage` | `PackageVersion` | `Package` | 1–1 | Canonical owning package of the version | PURL package/release | I |
| `versionText` | `PackageVersion` | `string` | 1–1 | Observed release spelling used to reconstruct the release key | PyPA or opaque npm identity | I |
| `vulnerabilityAffectsVersion` | `Vulnerability` | `PackageVersion` | 0–* | Positive affected-release conclusion under the pinned applicability policy | AION v4 R01 | R |
| `vulnerabilityHasRemediation` | `Vulnerability` | `Remediation` | 0–* | Source reports a possible remediation for the vulnerability | Local | S |
| `vulnerabilityHasWeakness` | `Vulnerability` | `Weakness` | 0–* | Explicit report of a vulnerability-to-weakness classification | CWE root cause mapping | S |

# D001 identity, applicability and source policy

## Identity and attribution

`identifier` holds the canonical domain value. Submitted `entity_id` is the stable machine key. Preserve exact source strings and local locators in v1 evidence. Compute `record_id(kind, *parts)` over the compact UTF-8 JSON array of canonical parts using SHA-256. Working examples use the `synthetic:d001:` prefix for invented domain records. Synthetic release tokens and package names are only fixture inputs.

| Concept | Scope and normalization |
| --- | --- |
| CVE | `cve:CVE-YYYY-NNNN…`, upper-case external token, scoped to the CVE Program. Reserved or rejected metadata provides no applicability authority. |
| GHSA | `ghsa:GHSA-xxxx-xxxx-xxxx`. Keep the GHSA source record separate from CVE and other advisories. The helper accepts the bounded GitHub alphabet with case normalization. |
| OSV | `osv:<database source ID>`. Keep the provider prefix and original case. Use an explicit equivalence review for `aliases`. Store `related` and `upstream` as source cross-references, with no equivalence semantics. |
| Vulnerability alias set | Use `alias_membership` only with a reviewed catalogue of exact normalized vulnerability identifiers. Overlapping groups are rejected. Keep a separately maintained canonical vulnerable-thing ID with evidence for the review. Keep one record and support path per source and revision. Similar labels, copied text and model suggestions provide no merge authority. |
| CWE | `cwe:CWE-N` with a positive numeric ID. Pin the CWE release that supplied the concept. Generic source classification remains source-scoped. |
| ATT&CK | `attack:TNNNN` or `attack:TNNNN.NNN`. Persist catalogue domain and release with the source record. Preserve an explicit cross-reference to the STIX object when supplied. No cross-catalogue merge on label similarity. |
| STIX | `stix:<type>--<uuid>` with normalized case and UUIDv4/v5. The bounded syntax helper does not infer the expected object kind from a label. Versioned object keys use canonical STIX ID and source `modified` timestamp. Compare full object type to the source-declared type before mapping. |
| Public packages | Use `package_purl` and `canonical_purl`. PyPI uses PEP 503 names and has no namespace. Scoped npm has percent-encoded `@scope`. Both use `record_id("package", purl)`. Registry, qualifiers and subpaths outside this profile require review. |
| Public package release | Use `version_purl` and `record_id("version", release_purl)`. PyPI normalizes PEP 440 equivalents. npm versions are opaque bounded tokens and have no comparison semantics in D001. Always preserve `versionText`. |
| Repository and dependency occurrence | Prefer an immutable provider repo ID with a separate canonical URL. `repository_identity` supports only plain HTTPS GitHub owner/repo paths and normalizes host/path, terminal slash and `.git`. Generalized provider and rename handling is upstream. Occurrences are lockfile/inventory entries keyed by repo, snapshot and stable source occurrence key. Identical releases can occur multiple times. |
| Advisory and its revisions | Key the advisory by publisher/source and stable advisory ID. Key the immutable revision by advisory and source revision locator or fingerprint. A correction creates a new revision. In the released profile each advisory resolves to exactly one vulnerability. Split a source document mentioning multiple independently identified issues at normalization time while preserving the original document-to-item mapping. |
| Source and evidence | Keep `source_id`, `source_record_id`, and source revision distinct. The source revision is `snapshot:<snapshot_id>` when available or `sha256:<digest>` otherwise. Evidence IDs distinguish artifacts from the attributed record. CORTEX checks reference/digest agreement. A matching digest verifies local bytes. Authenticity and factual support remain separate judgments. |

The executable gate enforces package/release key consistency, explicit evidence and range provenance, and declared source scopes. External authority syntax and reviewed alias helpers are used before record creation. Catalogue membership, publisher identity, arrangement of aliases among real feeds and source cross-reference review require acquisition.

## Supported applicability

Use `evaluate(Affected(...), package_purl, version_text)`, from `aion.domains.cybersecurity.ranges`. One `Affected` value holds a canonical package identity, up to 32 ranges and up to 256 explicitly listed versions. The record adapter models each independently attributed range as an `AffectedRange` entity. Events preserve their ordinals and are sorted by PEP 440 precedence for evaluation. Supported interval input needs at least one introduction, at most one closing boundary per open interval, and one closing kind per range. Ambiguous, overlapping or nonalternating transitions within one range are invalid. Separate intervals or range records can be combined as alternatives.

| Field or result | Meaning |
| --- | --- |
| `introduced` | Inclusive lower boundary. Exact source token `0` is an abstract beginning before every concrete version, including prereleases of release 0. |
| `fixed` | Exclusive closing boundary. The fixed version itself is outside that interval. |
| `last_affected` | Inclusive closing boundary. A range cannot use both fixed and last-affected boundaries. |
| `limit` | Global upper applicability filter on an interval sequence, exclusive. With multiple limits, qualify when before any limit. A star or omission allows any upper bound. The limit token carries no remediation assertion. |
| `versions` | Explicit version list, unioned with supported intervals. Versions are compared as PEP 440 public releases. |
| `MATCH` | Supported interval or explicit entry includes the target version. Records the matching interval indexes and whether an explicit list matched. |
| `NO_MATCH` | The requested package differs from this entry or the version is outside supplied applicable bounds/lists. Scope is a single entry. |
| `UNKNOWN` | Package identity, concrete version or applicability data is missing or malformed as a query. Some invalid inputs are rejected earlier by the typed contract. |
| `INVALID_RANGE` | The supported source fields violate range structure or public-version syntax. A valid positive list entry does not hide an invalid supported range. |
| `UNSUPPORTED_RANGE` | Another ecosystem, GIT, SEMVER or other range type needs a separate evaluator. When an independent supported interval or list matches, `MATCH` carries the unsupported range types too. |

The admitted normalized premise `rangeMatchesVersion` is a reported computational assertion. Use extraction method `d001-osv-pypi-v1`, `ClaimInput.metadata.applicability` equal to the evaluator JSON, and exactly the observed evidence used by the owned range and its events. The D001 gate recomputes the result and verifies range evidence at the selected cutoff. Any positive R01 derivation also needs the eligible revision link, the advisory/vulnerability relation and exact release-to-package identity in the same view. The evaluation code never executes embedded source text. For records outside the supported profile, preserve the original evidence and surface the unsupported result.

## Time, corrections and reasoning eligibility

Use v3 `SourceTimes` for source publication, modification and retrieval as separate timestamps. `Commit.committed_at` is AION knowledge time. Supply a v1 validity interval or explicit unknown and, when needed, its v3 validity counterpart. D001 vertical-slice reasoning selects a definite instant and excludes unknown and merely possible applicability. Source timestamps never fill missing world validity. In the fixture all modeled facts have the declared synthetic world-valid interval beginning 2026-01-01 and a later independent source retrieval and commit sequence.

| Situation | Policy and observable effect |
| --- | --- |
| Correction that changes range | Capture revised source evidence and a new immutable revision/range. Link it to the prior revision. In the same v3 transaction withdraw the prior eligibility link or use a suitable v3 correction with explicit scope, and expose the replacement. Archive the original inputs. An earlier cutoff reproduces the prior eligible facts. |
| Advisory withdrawal or CVE rejection | Capture the source status record, then retract that source's affected-range eligibility. Keep the advisory, references and independent positive support. Only active, unsuperseded eligible revisions feed R01. No global negation is derived from withdrawal. |
| Superseded or unverified source | The statuses `superseded`, `unverified`, `withdrawn` and `rejected` are ineligible. The domain gate checks revision ownership, same-advisory acyclic lineage and active eligibility. A later observation alone does not alter old knowledge or close its valid-time interval. |
| Severity-only update | Preserve new attributed source bytes. If a new revision replaces the authoritative document, normalize the same scope and recompute eligibility under that revision. Equal applicability preserves the conclusion, with provenance reflecting the new source. Severity values are outside the D001 rule inputs. |
| Stale or missing snapshot | Keep its historical record and age at retrieval. Under an upstream freshness policy, flag stale status explicitly or withhold current eligibility. Replay does not silently expire evidence based on the local clock. A source-specific freshness threshold is a downstream policy. |
| Conflicting reports | Keep both reports. Record v3 `RecordDisagreement` only for different values from distinct source IDs under an explicit policy. A reviewer can mark a claim `disputed`. D001 excludes disputed claims from positive rules. Source scope differences alone give no explicit contradiction, and simultaneous technical reports need not describe factually independent observations. |
| ATT&CK revoked or deprecated revision | Preserve both booleans and the original source revision. Revocation can carry an explicit `techniqueRevisionReplacedBy` link. Deprecation alone implies neither revocation nor replacement. Either flag can inform downstream technique-display policy. Archival associations remain attributed. No technique assertion contributes to dependency-exposure inference. |

One occurrence graph uses a single repository and an observed source snapshot. The domain gate rejects paths assembled across either boundary. An occurrence can have both direct and transitive justifications under the positive recursive rules.

The v3 event log is authoritative for chronology. CORTEX validation checks structural and evidence integrity. The domain gate checks cross-record eligibility. SYNAPSE proof status reflects the pinned policy and selected evidence-backed premises. Production snapshot freshness or corpus completeness needs separate integration evidence.

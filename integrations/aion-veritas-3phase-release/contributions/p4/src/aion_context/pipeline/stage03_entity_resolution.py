"""Stage 3: Canonical entity resolution against the trusted typed registry."""

from __future__ import annotations

from ..models import ExtractedSlots, ResolutionIssue, ResolvedEntities
from ..normalization import (
    canonical_purl,
    external_identifier,
    parse_versioned_purl,
    repository_identity,
    version_purl,
)
from ..registry import TrustedRegistry


def _resolve_single(
    ref: str,
    resolver_fn,
    field: str,
    out: ResolvedEntities,
) -> str | None:
    match = resolver_fn(ref)
    if len(match.matches) == 1:
        resolved = match.matches[0]
        out.resolution_trace.append(f"{field}: {ref!r} -> {resolved} ({match.match_kind})")
        return resolved
    if len(match.matches) > 1:
        out.ambiguous_matches.append(
            ResolutionIssue(
                code="AMBIGUOUS_ENTITY",
                field=field,
                message=f"Reference {ref!r} matches multiple canonical {field} identities.",
                candidates=list(match.matches),
            )
        )
        return None
    out.unknown_identifiers.append(
        ResolutionIssue(
            code="UNKNOWN_ENTITY",
            field=field,
            message=f"Reference {ref!r} could not be resolved in trusted {field} registry.",
        )
    )
    return None


def resolve_entities(
    slots: ExtractedSlots,
    registry: TrustedRegistry,
    intent_id: str | None = None,
) -> ResolvedEntities:
    """Stage 3: Resolve all extracted references to canonical identifiers without guessing."""
    out = ResolvedEntities()

    # 1. Normalize D001 external identifiers and repo URLs if present
    for raw_ext in slots.raw_external_ids:
        upper = raw_ext.upper()
        if upper.startswith("CVE-"):
            auth, val = "cve", raw_ext
        elif upper.startswith("GHSA-"):
            auth, val = "ghsa", raw_ext
        elif upper.startswith("CWE-"):
            auth, val = "cwe", raw_ext
        elif upper.startswith("T") and "." in raw_ext or (upper.startswith("T") and raw_ext[1:].isdigit()):
            auth, val = "attack", raw_ext
        elif upper.startswith("OSV-"):
            auth, val = "osv", raw_ext
        elif raw_ext.lower().startswith("stix:"):
            auth, val = "stix", raw_ext.split(":", 1)[1]
        else:
            auth, val = "unknown", raw_ext
        try:
            out.normalized_external_ids.append(external_identifier(auth, val))
        except ValueError as exc:
            out.normalization_errors.append(
                ResolutionIssue(
                    code="INVALID_EXTERNAL_ID",
                    field="external_id",
                    message=f"Invalid external identifier {raw_ext!r}: {exc}",
                )
            )

    for url in slots.raw_repo_urls:
        try:
            out.normalized_repo_urls.append(repository_identity(url))
        except ValueError as exc:
            out.normalization_errors.append(
                ResolutionIssue(
                    code="UNSUPPORTED_OR_INVALID_REPO_URL",
                    field="repository_url",
                    message=f"Repository URL {url!r} failed D001 policy: {exc}",
                )
            )

    # 2. Resolve packages & releases (enforcing D001 PURL & ecosystem disambiguation)
    if slots.package_refs:
        ref = slots.package_refs[0]
        if ref.startswith("pkg:"):
            try:
                out.package_purl = canonical_purl(ref)
                pkg_match = registry.resolve_package(out.package_purl)
                if len(pkg_match.matches) == 1:
                    out.package_id = pkg_match.matches[0]
                    out.resolution_trace.append(f"package: {ref!r} -> {out.package_id}")
                else:
                    out.unknown_identifiers.append(
                        ResolutionIssue(
                            code="UNKNOWN_PACKAGE",
                            field="package",
                            message=f"Canonical package PURL {out.package_purl!r} is not in registry.",
                        )
                    )
            except ValueError as exc:
                out.normalization_errors.append(
                    ResolutionIssue(
                        code="INVALID_OR_UNSUPPORTED_PURL",
                        field="package",
                        message=f"Package PURL {ref!r} rejected: {exc}",
                    )
                )
        elif ref in registry.packages:
            out.package_id = ref
            out.package_purl = registry.packages[ref]["purl"]
        else:
            # Bare package name: use explicit ecosystem hint only if unambiguous
            if len(slots.ecosystem_hints) == 1:
                try:
                    cand_purl = f"pkg:{slots.ecosystem_hints[0]}/{ref}"
                    out.package_purl = canonical_purl(cand_purl)
                    pkg_match = registry.resolve_package(out.package_purl)
                    if len(pkg_match.matches) == 1:
                        out.package_id = pkg_match.matches[0]
                        out.resolution_trace.append(
                            f"package: {ref!r} + {slots.ecosystem_hints[0]} -> {out.package_id}"
                        )
                except ValueError as exc:
                    out.normalization_errors.append(
                        ResolutionIssue(
                            code="INVALID_PACKAGE_NAME",
                            field="package",
                            message=str(exc),
                        )
                    )
            elif len(slots.ecosystem_hints) > 1:
                out.ambiguous_matches.append(
                    ResolutionIssue(
                        code="AMBIGUOUS_ECOSYSTEM",
                        field="package",
                        message=f"Multiple ecosystems {slots.ecosystem_hints} mentioned for {ref!r}.",
                        candidates=slots.ecosystem_hints,
                    )
                )
            else:
                pkg_match = registry.resolve_package(ref)
                if len(pkg_match.matches) == 1:
                    out.package_id = pkg_match.matches[0]
                    out.package_purl = registry.packages[out.package_id]["purl"]
                elif len(pkg_match.matches) > 1:
                    purls = [registry.packages[m]["purl"] for m in pkg_match.matches]
                    out.ambiguous_matches.append(
                        ResolutionIssue(
                            code="AMBIGUOUS_PACKAGE_ECOSYSTEM",
                            field="package",
                            message=(
                                f"Package name {ref!r} exists across multiple ecosystems "
                                f"({', '.join(purls)}); specify ecosystem or canonical PURL."
                            ),
                            candidates=purls,
                        )
                    )

    if slots.release_refs:
        resolved_releases: list[str] = []
        resolved_purls: list[str] = []
        for r_ref in slots.release_refs:
            if r_ref.startswith("pkg:"):
                try:
                    canon_pkg, canon_ver = parse_versioned_purl(r_ref)
                    out.package_purl = out.package_purl or canon_pkg
                    resolved_purls.append(canon_ver)
                    rel_match = registry.resolve_release(canon_ver)
                    if len(rel_match.matches) == 1:
                        resolved_releases.append(rel_match.matches[0])
                        out.resolution_trace.append(
                            f"release: {r_ref!r} -> {rel_match.matches[0]} ({canon_ver})"
                        )
                    else:
                        out.unknown_identifiers.append(
                            ResolutionIssue(
                                code="UNKNOWN_RELEASE",
                                field="release",
                                message=f"Canonical release PURL {canon_ver!r} is not in registry.",
                            )
                        )
                except ValueError as exc:
                    out.normalization_errors.append(
                        ResolutionIssue(
                            code="INVALID_OR_UNSUPPORTED_PURL",
                            field="release",
                            message=f"Release PURL {r_ref!r} rejected: {exc}",
                        )
                    )
            else:
                single = _resolve_single(r_ref, registry.resolve_release, "release", out)
                if single:
                    resolved_releases.append(single)
                    resolved_purls.append(registry.package_versions[single]["purl"])

        unique_purls = list(dict.fromkeys(resolved_purls))
        unique_releases = list(dict.fromkeys(resolved_releases))
        if len(unique_purls) == 1:
            out.release_purl = unique_purls[0]
        if len(unique_releases) == 1 and len(unique_purls) <= 1:
            out.release_id = unique_releases[0]
        elif len(unique_purls) > 1:
            out.ambiguous_matches.append(
                ResolutionIssue(
                    code="AMBIGUOUS_RELEASE",
                    field="release",
                    message=f"Multiple distinct release PURLs supplied: {', '.join(unique_purls)}.",
                    candidates=unique_purls,
                )
            )
    elif out.package_purl and slots.version_refs:
        canon_versions: list[str] = []
        resolved_ids: list[str] = []
        for ver in slots.version_refs:
            try:
                canon_ver = version_purl(out.package_purl, ver)
                canon_versions.append(canon_ver)
                rel_match = registry.resolve_release(canon_ver)
                if len(rel_match.matches) == 1:
                    resolved_ids.append(rel_match.matches[0])
                    out.resolution_trace.append(
                        f"release: {out.package_purl}@{ver} -> {rel_match.matches[0]}"
                    )
            except ValueError as exc:
                out.normalization_errors.append(
                    ResolutionIssue(
                        code="INVALID_VERSION",
                        field="release",
                        message=str(exc),
                    )
                )
        unique_vers = list(dict.fromkeys(canon_versions))
        if len(unique_vers) == 1:
            out.release_purl = unique_vers[0]
            if len(set(resolved_ids)) == 1:
                out.release_id = resolved_ids[0]
        elif len(unique_vers) > 1:
            out.ambiguous_matches.append(
                ResolutionIssue(
                    code="AMBIGUOUS_RELEASE",
                    field="release",
                    message=f"Multiple distinct versions supplied: {', '.join(unique_vers)}.",
                    candidates=unique_vers,
                )
            )

    # 3. Resolve direct assessment, deployment, finding, asset, configuration
    if len(slots.assessment_refs) == 1:
        out.assessment_id = _resolve_single(
            slots.assessment_refs[0], registry.resolve_assessment, "assessment_id", out
        )
    elif len(slots.assessment_refs) > 1 and intent_id != "evaluate_defensive_options":
        cand_assessments: list[str] = []
        for a_ref in slots.assessment_refs:
            m = registry.resolve_assessment(a_ref)
            if m.matches:
                cand_assessments.extend(m.matches)
            else:
                _resolve_single(a_ref, registry.resolve_assessment, "assessment_id", out)
        unique_cands = list(dict.fromkeys(cand_assessments))
        if len(unique_cands) > 1:
            out.ambiguous_matches.append(
                ResolutionIssue(
                    code="AMBIGUOUS_ASSESSMENT",
                    field="assessment_id",
                    message="Multiple assessment references supplied; select one assessment_id.",
                    candidates=unique_cands,
                )
            )
        elif len(unique_cands) == 1:
            out.assessment_id = unique_cands[0]

    if len(slots.deployment_refs) == 1:
        out.deployment_id = _resolve_single(
            slots.deployment_refs[0], registry.resolve_deployment, "deployment", out
        )
    if len(slots.finding_refs) == 1:
        out.finding_id = _resolve_single(
            slots.finding_refs[0], registry.resolve_vulnerability, "finding", out
        )
    if len(slots.asset_refs) == 1:
        out.asset_id = _resolve_single(
            slots.asset_refs[0], registry.resolve_asset, "asset", out
        )
    if len(slots.configurations) == 1:
        cfg = slots.configurations[0]
        if cfg in registry.configurations:
            out.configuration = cfg
            out.resolution_trace.append(f"configuration: {cfg}")
        else:
            out.unknown_identifiers.append(
                ResolutionIssue(
                    code="UNKNOWN_CONFIGURATION",
                    field="configuration",
                    message=f"Configuration {cfg!r} is not in trusted registry.",
                )
            )

    # Attempt 5-tuple assessment resolution if assessment_id wasn't directly resolved
    if out.assessment_id is None and intent_id == "assess_exposure":
        tuple_matches = registry.resolve_assessment_from_tuple(
            deployment_id=out.deployment_id,
            finding_id=out.finding_id,
            release_id=out.release_id,
            asset_id=out.asset_id,
            configuration=out.configuration,
        )
        if len(tuple_matches) == 1:
            out.assessment_id = tuple_matches[0]
            out.resolution_trace.append(f"assessment_id (5-tuple): -> {out.assessment_id}")
        elif len(tuple_matches) > 1:
            out.ambiguous_matches.append(
                ResolutionIssue(
                    code="AMBIGUOUS_ASSESSMENT_TUPLE",
                    field="assessment_id",
                    message="Multiple assessments match the supplied 5-tuple.",
                    candidates=list(tuple_matches),
                )
            )

    # 4. Resolve decision_id
    if len(slots.decision_refs) == 1:
        out.decision_id = _resolve_single(
            slots.decision_refs[0], registry.resolve_decision, "decision_id", out
        )

    # 5. Resolve catalog change_id
    if len(slots.change_refs) == 1:
        out.change_id = _resolve_single(
            slots.change_refs[0], registry.resolve_catalog_change, "change_id", out
        )

    # 6. Resolve guardrail_id and revision_fingerprint
    if len(slots.guardrail_ids) == 1:
        gid = slots.guardrail_ids[0]
        if registry.has_guardrail_id(gid):
            out.guardrail_id = gid
            out.resolution_trace.append(f"guardrail_id: -> {gid}")
        else:
            out.unknown_identifiers.append(
                ResolutionIssue(
                    code="UNKNOWN_GUARDRAIL_ID",
                    field="guardrail_id",
                    message=f"Guardrail ID {gid!r} was not found in PREVENT lifecycle index.",
                )
            )
    if len(slots.revision_digests) == 1:
        rev = slots.revision_digests[0]
        if registry.has_revision_fingerprint(rev):
            out.revision_fingerprint = rev
            out.resolution_trace.append(f"revision_fingerprint: -> {rev}")
        else:
            out.unknown_identifiers.append(
                ResolutionIssue(
                    code="UNKNOWN_GUARDRAIL_REVISION",
                    field="revision_fingerprint",
                    message=f"Guardrail revision digest {rev!r} was not found in PREVENT lifecycle index.",
                )
            )

    # 7. Resolve mitigation options and required assessment IDs
    if intent_id == "evaluate_defensive_options":
        for a_ref in slots.required_assessment_refs:
            resolved_a = _resolve_single(
                a_ref, registry.resolve_assessment, "required_assessment_ids", out
            )
            if resolved_a:
                out.assessment_ids_for_options.append(resolved_a)

        for action in slots.actions:
            resolved_opt = _resolve_single(
                action.raw_name, registry.resolve_option, "option_id", out
            )
            if resolved_opt:
                out.option_actions.append(
                    {
                        "option_id": resolved_opt,
                        "estimated_cost_units": action.estimated_cost_units,
                        "estimated_downtime_minutes": action.estimated_downtime_minutes,
                        "cost_unit_explicit": action.cost_unit_explicit,
                        "downtime_unit_explicit": action.downtime_unit_explicit,
                    }
                )

        for left, right in slots.compatible_pairs_raw:
            l_match = registry.resolve_option(left)
            r_match = registry.resolve_option(right)
            if len(l_match.matches) == 1 and len(r_match.matches) == 1:
                out.compatible_pairs.append((l_match.matches[0], r_match.matches[0]))

    return out

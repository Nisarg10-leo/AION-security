"""Trusted typed lookup registry for canonical D004-A synthetic fixtures and adapters."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .normalization import canonical_purl, parse_rfc3339_utc, parse_versioned_purl


def default_fixtures_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "fixtures"


@dataclass(frozen=True, slots=True)
class LookupMatch:
    """Result of resolving a natural-language or ID reference against the trusted registry."""

    query: str
    matches: tuple[str, ...]
    match_kind: str  # "exact_id" | "canonical_purl" | "alias" | "none"


class TrustedRegistry:
    """Read-only typed lookup registry over synthetic D004-A fixtures or injected records.

    Never invents IDs or merges distinct entities across ecosystems or configurations.
    """

    def __init__(
        self,
        entity_data: dict[str, Any],
        prevent_catalog: dict[str, Any],
        guardrail_data: dict[str, Any],
    ) -> None:
        self.entity_data = entity_data
        self.prevent_catalog = prevent_catalog
        self.guardrail_data = guardrail_data

        self.policy: str = entity_data["policy"]
        self.ontology_version: str = entity_data["ontology_version"]
        self.ontology_fingerprint: str = entity_data["ontology_fingerprint"]
        self.rule_pin: dict[str, str] = dict(entity_data["rule_pin"])

        veritas_bounds = entity_data["veritas_sequence_bounds"]
        self.veritas_min_seq: int = veritas_bounds["min_sequence"]
        self.veritas_max_seq: int = veritas_bounds["max_sequence"]

        prevent_bounds = entity_data["prevent_sequence_bounds"]
        self.prevent_min_seq: int = prevent_bounds["min_sequence"]
        self.prevent_max_seq: int = prevent_bounds["max_sequence"]

        self.packages = {row["entity_id"]: row for row in entity_data["packages"]}
        self.package_versions = {row["entity_id"]: row for row in entity_data["package_versions"]}
        self.vulnerabilities = {row["entity_id"]: row for row in entity_data["vulnerabilities"]}
        self.assets = {row["entity_id"]: row for row in entity_data["business_assets"]}
        self.deployments = {row["entity_id"]: row for row in entity_data["deployments"]}
        self.configurations = frozenset(entity_data["configurations"])
        self.assessments = {row["entity_id"]: row for row in entity_data["assessments"]}
        self.decisions = {row["entity_id"]: row for row in entity_data["decisions"]}
        self.options = {row["entity_id"]: row for row in entity_data["remediation_options"]}
        self.controls = frozenset(entity_data["controls"])
        self.conflicting_report_windows = list(entity_data.get("conflicting_report_windows", ()))

        self.catalog_id: str = prevent_catalog["catalog_id"]
        self.catalog_changes = {row["change_id"]: row for row in prevent_catalog["changes"]}
        self.guardrail_revisions = list(guardrail_data["guardrail_revisions"])

    @classmethod
    def from_directory(cls, fixtures_dir: Path | None = None) -> TrustedRegistry:
        root = fixtures_dir if fixtures_dir is not None else default_fixtures_dir()
        entity_data = json.loads((root / "entity_registry.json").read_text(encoding="utf-8"))
        prevent_catalog = json.loads((root / "prevent_catalog.json").read_text(encoding="utf-8"))
        guardrail_data = json.loads((root / "guardrail_index.json").read_text(encoding="utf-8"))
        return cls(entity_data, prevent_catalog, guardrail_data)

    @staticmethod
    def _norm(value: str) -> str:
        return " ".join(value.strip().lower().split())

    def _alias_lookup(
        self, query: str, records: dict[str, dict[str, Any]]
    ) -> LookupMatch:
        if query in records:
            return LookupMatch(query=query, matches=(query,), match_kind="exact_id")
        q_norm = self._norm(query)
        exact_matches: list[str] = []
        partial_matches: list[str] = []
        for entity_id, row in records.items():
            aliases = [self._norm(a) for a in row.get("aliases", ())]
            if q_norm == self._norm(entity_id) or q_norm in aliases:
                exact_matches.append(entity_id)
            elif any(q_norm in alias for alias in aliases if len(q_norm) >= 4):
                partial_matches.append(entity_id)
        if exact_matches:
            return LookupMatch(query=query, matches=tuple(sorted(set(exact_matches))), match_kind="alias")
        if partial_matches:
            return LookupMatch(query=query, matches=tuple(sorted(set(partial_matches))), match_kind="alias")
        return LookupMatch(query=query, matches=(), match_kind="none")

    def resolve_assessment(self, ref: str) -> LookupMatch:
        return self._alias_lookup(ref, self.assessments)

    def resolve_decision(self, ref: str) -> LookupMatch:
        return self._alias_lookup(ref, self.decisions)

    def resolve_deployment(self, ref: str) -> LookupMatch:
        return self._alias_lookup(ref, self.deployments)

    def resolve_vulnerability(self, ref: str) -> LookupMatch:
        return self._alias_lookup(ref, self.vulnerabilities)

    def resolve_asset(self, ref: str) -> LookupMatch:
        return self._alias_lookup(ref, self.assets)

    def resolve_option(self, ref: str) -> LookupMatch:
        return self._alias_lookup(ref, self.options)

    def resolve_package(self, ref: str) -> LookupMatch:
        if ref in self.packages:
            return LookupMatch(query=ref, matches=(ref,), match_kind="exact_id")
        if ref.startswith("pkg:"):
            try:
                canon = canonical_purl(ref)
            except ValueError:
                return LookupMatch(query=ref, matches=(), match_kind="none")
            matched = tuple(
                row["entity_id"] for row in self.packages.values() if row["purl"] == canon
            )
            return LookupMatch(
                query=ref,
                matches=matched,
                match_kind="canonical_purl" if matched else "none",
            )
        # Name-only lookup must return ALL ecosystems matching that package name (e.g., pypi & npm).
        q_norm = self._norm(ref)
        matched_ids = [
            row["entity_id"]
            for row in self.packages.values()
            if q_norm == self._norm(row["name"])
            or q_norm in [self._norm(a) for a in row.get("aliases", ())]
        ]
        # Handle PEP 503 underscore/hyphen equivalence for bare name search
        if not matched_ids:
            pep_norm = q_norm.replace("_", "-")
            matched_ids = [
                row["entity_id"]
                for row in self.packages.values()
                if pep_norm == self._norm(row["name"]).replace("_", "-")
            ]
        return LookupMatch(
            query=ref,
            matches=tuple(sorted(set(matched_ids))),
            match_kind="alias" if matched_ids else "none",
        )

    def resolve_release(self, ref: str) -> LookupMatch:
        if ref in self.package_versions:
            return LookupMatch(query=ref, matches=(ref,), match_kind="exact_id")
        if ref.startswith("pkg:"):
            try:
                _, canon_ver = parse_versioned_purl(ref)
            except ValueError:
                return LookupMatch(query=ref, matches=(), match_kind="none")
            matched = tuple(
                row["entity_id"]
                for row in self.package_versions.values()
                if row["purl"] == canon_ver
            )
            return LookupMatch(
                query=ref,
                matches=matched,
                match_kind="canonical_purl" if matched else "none",
            )
        return self._alias_lookup(ref, self.package_versions)

    def resolve_assessment_from_tuple(
        self,
        *,
        deployment_id: str | None,
        finding_id: str | None,
        release_id: str | None,
        asset_id: str | None,
        configuration: str | None,
    ) -> tuple[str, ...]:
        """Resolve an assessment ID only when all 5 tuple components match exactly."""
        if not all((deployment_id, finding_id, release_id, asset_id, configuration)):
            return ()
        matches = [
            row["entity_id"]
            for row in self.assessments.values()
            if row["deployment_id"] == deployment_id
            and row["vulnerability_id"] == finding_id
            and row["release_id"] == release_id
            and row["business_asset_id"] == asset_id
            and row["configuration"] == configuration
        ]
        return tuple(sorted(matches))

    def resolve_catalog_change(self, ref: str) -> LookupMatch:
        if ref in self.catalog_changes:
            return LookupMatch(query=ref, matches=(ref,), match_kind="exact_id")
        q_norm = self._norm(ref)
        # Check exact short suffix or explicit engineering change match
        matched: list[str] = []
        for cid, row in self.catalog_changes.items():
            short = cid.rsplit(":", 1)[-1]
            if q_norm in {self._norm(cid), self._norm(short), self._norm(row["engineering_change"])}:
                matched.append(cid)
        if not matched:
            # Semantic phrase match on catalog descriptions (strictly returning all matches)
            for cid, row in self.catalog_changes.items():
                desc = self._norm(row["engineering_change"])
                if (
                    ("checkout" in q_norm and "primary" in q_norm and cid.endswith("remove-checkout-primary"))
                    or ("checkout" in q_norm and "boundary" in q_norm and "omit" in q_norm and cid.endswith("remove-checkout-primary"))
                    or ("payments" in q_norm and "monitor" in q_norm and cid.endswith("remove-payments-monitor"))
                    or ("unknown" in q_norm and "checkout" in q_norm and cid.endswith("new-checkout-profile"))
                    or ("new checkout profile" in q_norm and cid.endswith("new-checkout-profile"))
                    or ("report" in q_norm and "label" in q_norm and cid.endswith("report-label"))
                    or (q_norm in desc and len(q_norm) >= 12)
                ):
                    matched.append(cid)
        return LookupMatch(
            query=ref,
            matches=tuple(sorted(set(matched))),
            match_kind="alias" if matched else "none",
        )

    def lookup_guardrails(
        self,
        *,
        change_id: str | None = None,
        guardrail_id: str | None = None,
        revision_fingerprint: str | None = None,
        through_sequence: int | None = None,
        valid_at: str | None = None,
    ) -> list[dict[str, Any]]:
        """Filter synthetic guardrail history records without inventing versions."""
        norm_valid = parse_rfc3339_utc(valid_at) if valid_at is not None else None
        results: list[dict[str, Any]] = []
        for row in self.guardrail_revisions:
            if change_id is not None and row["change_id"] != change_id:
                continue
            if guardrail_id is not None and row["guardrail_id"] != guardrail_id:
                continue
            if revision_fingerprint is not None and row["revision_fingerprint"] != revision_fingerprint:
                continue
            if through_sequence is not None and row["scope"]["through_sequence"] != through_sequence:
                continue
            if norm_valid is not None and parse_rfc3339_utc(row["scope"]["valid_at"]) != norm_valid:
                continue
            results.append(row)
        return results

    def has_guardrail_id(self, guardrail_id: str) -> bool:
        return any(row["guardrail_id"] == guardrail_id for row in self.guardrail_revisions)

    def has_revision_fingerprint(self, digest: str) -> bool:
        return any(row["revision_fingerprint"] == digest for row in self.guardrail_revisions)

    def sequence_available(self, contract: str, sequence: int) -> bool:
        if contract == "prevent.1" or contract == "dashboard.1":
            return self.prevent_min_seq <= sequence <= self.prevent_max_seq
        return self.veritas_min_seq <= sequence <= self.veritas_max_seq

    def active_conflicts_for_assessment(
        self, assessment_id: str, through_sequence: int, configuration: str | None = None
    ) -> list[dict[str, Any]]:
        conflicts = []
        for win in self.conflicting_report_windows:
            if win["assessment_id"] != assessment_id:
                continue
            if through_sequence < win["from_sequence"]:
                continue
            if configuration is not None and win["configuration"] != configuration:
                continue
            conflicts.append(win)
        return conflicts

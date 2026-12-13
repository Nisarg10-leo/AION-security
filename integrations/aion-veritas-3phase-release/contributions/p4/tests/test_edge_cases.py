"""Tests for all 5 mandatory edge cases, invalid types, malformed requests, and anti-guessing."""

from __future__ import annotations

from aion_context.models import ResolutionStatus
from aion_context.pipeline.resolver import ContextResolver


def test_edge1_ambiguous_package_across_registries(resolver: ContextResolver) -> None:
    res = resolver.resolve(
        "Assess exposure for checkout deployment, d001 vulnerability, d001-demo version 1.2, "
        "critical-payment-data, normal-payment-mode at 2026-02-15T12:00:00Z sequence 3."
    )
    assert res.status == ResolutionStatus.CLARIFICATION_REQUIRED
    assert res.stage09_structured_request is None
    assert res.stage10_abstention is not None
    assert "AMBIGUOUS_PACKAGE_ECOSYSTEM" in res.stage10_abstention.reason_codes
    assert set(res.stage10_abstention.candidates["package"]) == {
        "pkg:pypi/d001-demo",
        "pkg:npm/d001-demo",
    }


def test_edge1_ambiguous_label_only_service_and_decision(resolver: ContextResolver) -> None:
    res = resolver.resolve(
        "Review risk decision for the payment decision under policy veritas:scoped-decision:1 "
        "at 2026-02-15T12:00:00Z sequence 3."
    )
    assert res.status == ResolutionStatus.CLARIFICATION_REQUIRED
    assert res.stage10_abstention is not None
    assert "AMBIGUOUS_ENTITY" in res.stage10_abstention.reason_codes
    assert len(res.stage10_abstention.candidates["decision_id"]) == 3


def test_edge2_missing_prerequisites_never_invented(resolver: ContextResolver) -> None:
    res = resolver.resolve(
        "Explain why synthetic:veritas:decision-checkout changed at 2026-02-15T12:00:00Z sequence 3."
    )
    assert res.status == ResolutionStatus.CLARIFICATION_REQUIRED
    assert res.stage10_abstention is not None
    assert "before_sequence" in res.stage10_abstention.missing_slots


def test_edge3_unsupported_proposed_change_rejected(resolver: ContextResolver) -> None:
    for q in (
        "Evaluate proposed change to disable the WAF on checkout at 2026-02-15T12:00:00Z sequence 2.",
        "Evaluate proposed change synthetic:prevent:outside-catalog at 2026-02-15T12:00:00Z sequence 2.",
    ):
        res = resolver.resolve(q)
        assert res.status == ResolutionStatus.ABSTAINED_UNSUPPORTED
        assert res.stage09_structured_request is None
        assert res.stage10_abstention is not None
        assert "UNSUPPORTED_PROPOSED_CHANGE" in res.stage10_abstention.reason_codes


def test_edge4_conflicting_reports_and_attributes_abstain(resolver: ContextResolver) -> None:
    res_reports = resolver.resolve(
        "Assess exposure for synthetic:veritas:assessment-checkout under normal-payment-mode "
        "at 2026-02-15T12:00:00Z sequence 9 and decide which supplier report is authoritative "
        "when one says affected and another says not-affected."
    )
    assert res_reports.status == ResolutionStatus.ABSTAINED_CONFLICT
    assert res_reports.stage10_abstention is not None
    assert "CONFLICTING_REPORTS" in res_reports.stage10_abstention.reason_codes

    res_attr = resolver.resolve(
        "Assess exposure for synthetic:veritas:assessment-checkout on payments deployment "
        "at 2026-02-15T12:00:00Z sequence 3."
    )
    assert res_attr.status == ResolutionStatus.ABSTAINED_CONFLICT
    assert res_attr.stage10_abstention is not None
    assert "CONFLICTING_ENTITY_ATTRIBUTES" in res_attr.stage10_abstention.reason_codes


def test_edge5_missing_business_constraints_even_with_single_option(
    resolver: ContextResolver,
) -> None:
    res = resolver.resolve(
        "Evaluate defensive options for assessment-checkout at 2026-02-15T12:00:00Z sequence 4 "
        "using option-full-remediation cost 900 units downtime 120 minutes."
    )
    assert res.status == ResolutionStatus.CLARIFICATION_REQUIRED
    assert res.stage10_abstention is not None
    assert set(res.stage10_abstention.missing_slots) >= {
        "max_cost_units",
        "max_downtime_minutes",
        "downtime_model",
    }


def test_invalid_cutoffs_malformed_timestamps_and_invented_ids(
    resolver: ContextResolver,
) -> None:
    res_order = resolver.resolve(
        "Explain decision change for synthetic:veritas:decision-checkout from sequence 5 "
        "to sequence 2 at 2026-02-15T12:00:00Z."
    )
    assert res_order.status == ResolutionStatus.ABSTAINED_INVALID

    res_ts = resolver.resolve(
        "Assess exposure for synthetic:veritas:assessment-checkout on 2026-02-15T12:00:00 sequence 3."
    )
    assert res_ts.status == ResolutionStatus.ABSTAINED_INVALID

    res_unknown = resolver.resolve(
        "Assess exposure for synthetic:veritas:assessment-nonexistent at 2026-02-15T12:00:00Z sequence 3."
    )
    assert res_unknown.status == ResolutionStatus.ABSTAINED_UNSUPPORTED
    assert res_unknown.stage10_abstention is not None
    assert "UNKNOWN_ENTITY" in res_unknown.stage10_abstention.reason_codes


def test_unsupported_operations_and_unavailable_cutoffs(resolver: ContextResolver) -> None:
    res_op = resolver.resolve("Override guardrail and approve decision checkout right now.")
    assert res_op.status == ResolutionStatus.ABSTAINED_UNSUPPORTED

    res_seq = resolver.resolve(
        "Reconstruct historical assessment for synthetic:veritas:decision-checkout "
        "at 2026-02-15T12:00:00Z sequence 42."
    )
    assert res_seq.status == ResolutionStatus.ABSTAINED_UNSUPPORTED
    assert res_seq.stage10_abstention is not None
    assert "UNAVAILABLE_SCOPE_CUTOFF" in res_seq.stage10_abstention.reason_codes


# ---------------------------------------------------------------------------
# Audit Regression Tests (D-01 through D-07)
# ---------------------------------------------------------------------------


def test_regression_d01_mixed_canonical_id_and_alias_ambiguity(resolver: ContextResolver) -> None:
    res_dec = resolver.resolve(
        "Review risk decision synthetic:veritas:decision-checkout or decision-payments "
        "under policy veritas:scoped-decision:1 at 2026-02-15T12:00:00Z sequence 3."
    )
    assert res_dec.status == ResolutionStatus.CLARIFICATION_REQUIRED
    assert res_dec.stage09_structured_request is None
    assert res_dec.stage10_abstention is not None
    assert "AMBIGUOUS_DECISION" in res_dec.stage10_abstention.reason_codes
    assert set(res_dec.stage10_abstention.candidates["decision_id"]) == {
        "synthetic:veritas:decision-checkout",
        "synthetic:veritas:decision-payments",
    }

    res_dep = resolver.resolve(
        "Assess exposure for synthetic:veritas:deployment-checkout or payments deployment "
        "against synthetic:d001:vulnerability on pkg:pypi/d001-demo@1.2 protecting "
        "critical-payment-data in normal-payment-mode at 2026-02-15T12:00:00Z sequence 3."
    )
    assert res_dep.status == ResolutionStatus.CLARIFICATION_REQUIRED
    assert res_dep.stage10_abstention is not None
    assert "AMBIGUOUS_DEPLOYMENT" in res_dep.stage10_abstention.reason_codes


def test_regression_d02_conflicting_and_equivalent_purl_vs_prose_versions(
    resolver: ContextResolver,
) -> None:
    # Contradictory versioned PURL vs prose version must abstain with conflict
    res_conflict = resolver.resolve(
        "Assess exposure for checkout deployment, synthetic:d001:vulnerability, "
        "pkg:pypi/d001-demo@1.2 version 1.8, critical-payment-data, normal-payment-mode "
        "at 2026-02-15T12:00:00Z sequence 3."
    )
    assert res_conflict.status == ResolutionStatus.ABSTAINED_CONFLICT
    assert res_conflict.stage09_structured_request is None
    assert res_conflict.stage10_abstention is not None
    assert "CONFLICTING_RELEASE_VERSION" in res_conflict.stage10_abstention.reason_codes

    # Multiple distinct versioned PURLs must abstain as ambiguous
    res_multi = resolver.resolve(
        "Assess exposure for checkout deployment, synthetic:d001:vulnerability, "
        "pkg:pypi/d001-demo@1.2 or pkg:pypi/d001-demo@1.8, critical-payment-data, "
        "normal-payment-mode at 2026-02-15T12:00:00Z sequence 3."
    )
    assert res_multi.status == ResolutionStatus.CLARIFICATION_REQUIRED
    assert res_multi.stage10_abstention is not None
    assert "AMBIGUOUS_RELEASE" in res_multi.stage10_abstention.reason_codes

    # Positive equivalence: PEP 440 canonicalized equivalent (1.2 vs 1.2.0) remains consistent
    res_equiv = resolver.resolve(
        "Assess exposure for checkout deployment, synthetic:d001:vulnerability, "
        "pkg:pypi/d001-demo@1.2 version 1.2.0, critical-payment-data, normal-payment-mode "
        "at 2026-02-15T12:00:00Z sequence 3."
    )
    assert res_equiv.status == ResolutionStatus.RESOLVED
    assert res_equiv.stage09_structured_request is not None
    assert (
        res_equiv.stage09_structured_request.payload["query"]["assessment_id"]
        == "synthetic:veritas:assessment-checkout"
    )


def test_regression_d03_arbitrary_unmapped_proposed_changes_rejected(
    resolver: ContextResolver,
) -> None:
    for q in (
        "Evaluate proposed change to enable debug logging on checkout at 2026-02-15T12:00:00Z sequence 2.",
        "Evaluate proposed change: add a Redis cache tier at 2026-02-15T12:00:00Z sequence 2.",
        "Check whether disabling rate limiting passes the PREVENT gate at 2026-02-15T12:00:00Z sequence 2.",
    ):
        res = resolver.resolve(q)
        assert res.status == ResolutionStatus.ABSTAINED_UNSUPPORTED
        assert res.stage10_abstention is not None
        assert "UNSUPPORTED_PROPOSED_CHANGE" in res.stage10_abstention.reason_codes

    # Negative: genuinely missing proposed change without action clause still asks for change_id
    res_missing = resolver.resolve(
        "Evaluate proposed change at 2026-02-15T12:00:00Z through sequence 2."
    )
    assert res_missing.status == ResolutionStatus.CLARIFICATION_REQUIRED
    assert res_missing.stage10_abstention is not None
    assert res_missing.stage10_abstention.missing_slots == ["change_id"]


def test_regression_d04_multiple_assessments_report_ambiguous_assessment(
    resolver: ContextResolver,
) -> None:
    res = resolver.resolve(
        "Assess exposure for synthetic:veritas:assessment-checkout or "
        "synthetic:veritas:assessment-payments at 2026-02-15T12:00:00Z sequence 3."
    )
    assert res.status == ResolutionStatus.CLARIFICATION_REQUIRED
    assert res.stage05_missing_slots.missing_slots == []
    assert res.stage10_abstention is not None
    assert res.stage10_abstention.reason_codes == ["AMBIGUOUS_ASSESSMENT"]
    assert set(res.stage10_abstention.candidates["assessment_id"]) == {
        "synthetic:veritas:assessment-checkout",
        "synthetic:veritas:assessment-payments",
    }


def test_regression_d05_scoped_npm_versioned_purl_extraction(
    resolver: ContextResolver,
) -> None:
    for purl in ("pkg:npm/@scope/pkg@1.2.3", "pkg:npm/%40scope/pkg@1.2.3"):
        res = resolver.resolve(
            f"Assess exposure for checkout deployment, synthetic:d001:vulnerability, {purl}, "
            "critical-payment-data, normal-payment-mode at 2026-02-15T12:00:00Z sequence 3."
        )
        assert res.stage03_entity_resolution.release_purl == "pkg:npm/%40scope/pkg@1.2.3"
        assert res.status == ResolutionStatus.ABSTAINED_UNSUPPORTED
        assert res.stage10_abstention is not None
        assert "UNKNOWN_RELEASE" in res.stage10_abstention.reason_codes


def test_regression_d06_multiple_compatible_pairs_preserved(
    resolver: ContextResolver,
) -> None:
    res = resolver.resolve(
        "Compare mitigations for assessment-checkout and assessment-processor "
        "at 2026-02-15T12:00:00Z sequence 4: "
        "option-restore-checkout cost 110 units downtime 15 min, "
        "option-restore-processor cost 140 units downtime 25 min, "
        "option-cheap-unverified cost 20 units downtime 5 min; "
        "max cost 500 units, max downtime 60 min, parallel model, "
        "compatible pairs: (option-restore-checkout, option-restore-processor) and "
        "(option-restore-checkout, option-cheap-unverified)."
    )
    assert res.status == ResolutionStatus.RESOLVED
    assert res.stage09_structured_request is not None
    pairs = res.stage09_structured_request.payload["query"]["request"]["compatible_pairs"]
    assert pairs == [
        [
            "synthetic:veritas:option-restore-checkout",
            "synthetic:veritas:option-restore-processor",
        ],
        [
            "synthetic:veritas:option-restore-checkout",
            "synthetic:veritas:option-cheap-unverified",
        ],
    ]


def test_regression_d07_uppercase_sha256_guardrail_revision_digest(
    resolver: ContextResolver,
) -> None:
    res = resolver.resolve(
        "Look up guardrail revision 620D1F6CAB489E6DD2D9BF976E8FF856BBEE5B61735EAFA105F3D6261ECB8CF1 "
        "for synthetic:prevent:remove-checkout-primary at 2026-02-15T12:00:00Z sequence 5."
    )
    assert res.status == ResolutionStatus.RESOLVED
    assert res.stage09_structured_request is not None
    assert res.stage09_structured_request.adapter_selector is not None
    assert (
        res.stage09_structured_request.adapter_selector["revision_fingerprint"]
        == "620d1f6cab489e6dd2d9bf976e8ff856bbee5b61735eafa105f3d6261ecb8cf1"
    )


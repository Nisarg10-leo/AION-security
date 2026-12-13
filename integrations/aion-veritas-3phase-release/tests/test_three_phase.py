from datetime import UTC, datetime, timedelta

import pytest

from ontology import conforms, inventory_graph
from phase1.ingest_repo import inventory
from phase1.scan_sbom import load_snapshot, online_osv, scan
from phase2 import gemini_proposer
from phase2.gemini_proposer import draft, gate_demo
from phase2.quarantine_gate import review
from phase3.chain_evaluator import patch_reviews
from phase3.counterfactual_engine import mitigation
from phase3.prevent_engine import lifecycle
from phase3.veritas_engine import evaluate_change
from unified.service import Application


def test_pinned_demo_inventory():
    report = scan()
    assert conforms(inventory_graph(report))
    assert {(r["package"], r["advisory"]) for r in report["matches"]} == {
        ("requests", "CVE-2023-32681"),
        ("pillow", "CVE-2023-44271"),
    }
    assert len(report["advisories"]) == 4


def test_cyclonedx_resolution_and_manifest_rejection(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("requests>=2.1\n")
    with pytest.raises(ValueError, match="exact unconditional"):
        inventory(requirements)
    sbom = tmp_path / "cyclonedx.json"
    sbom.write_text(
        '{"bomFormat":"CycloneDX","components":[{"purl":"pkg:pypi/Pillow@9.5.0"},{"purl":"pkg:npm/example@1.0.0"}]}'
    )
    assert inventory(sbom) == {"pillow": ["9.5.0"]}


def test_modified_snapshot_rejected(tmp_path):
    point = tmp_path / "data"
    point.mkdir()
    (point / "frozen_snapshot.json").write_text("{}\n")
    (point / "frozen_snapshot.sha256").write_text(
        "0" * 64 + "  data/frozen_snapshot.json\n"
    )
    with pytest.raises(ValueError, match="snapshot hash mismatch"):
        load_snapshot(tmp_path)


def test_quarantine_cases_and_missing_evidence(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    report = scan()
    result = gate_demo(report, online=True)
    assert [v["status"] for v in result.values()] == [
        "STRUCTURE_REJECTED",
        "NO_NETWORK_PATH",
        "BLOCKED_BY_ACTIVE_CONTROL",
        "REVIEW_REQUIRED",
    ]
    assert all(v["admissionStatus"] == "QUARANTINED" for v in result.values())
    candidate = result["eligible_for_review"]["proposal"]
    assert candidate["proposedBy"] == "offline"
    seen = datetime.fromisoformat(report["recorded_at"])
    stale = review(candidate, report, now=seen + timedelta(days=91))
    assert stale["status"] == "INSUFFICIENT_EVIDENCE"
    assert (
        review(
            {**candidate, "excerpt": "unmatched text"}, report, now=datetime.now(UTC)
        )["status"]
        == "INSUFFICIENT_EVIDENCE"
    )
    assert (
        review({**candidate, "service_id": "nonexistent"}, report)["status"]
        == "STRUCTURE_REJECTED"
    )


def test_online_provider_still_quarantined(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-never-sent")
    invoked = []

    def fake(advisory_id, digest, title, model):
        invoked.append(advisory_id)
        return {"excerpt": title, "action": "REVIEW_PATCH"}

    monkeypatch.setattr(gemini_proposer, "_gemini", fake)
    report = scan()
    isolated = draft(report, "CVE-2023-32681", "isolated-hr-portal", online=True)
    assert isolated["status"] == "NO_NETWORK_PATH" and not invoked
    valid = draft(report, "CVE-2023-32681", "app-inventory", online=True)
    assert invoked == ["CVE-2023-32681"]
    assert (
        valid["status"] == "REVIEW_REQUIRED"
        and valid["admissionStatus"] == "QUARANTINED"
    )


def test_optional_feeds_are_limited_to_pinned_packages_and_matched_cves():
    calls = []

    def lookup(method, url, **params):
        calls.append((method, url, params))
        if method == "POST":
            return {
                "vulns": [
                    {"id": "CVE-2023-32681"},
                    {"id": "CVE-2023-44271", "withdrawn": "2024-01-01"},
                ]
            }
        return {
            "vulnerabilities": [
                {"cve": {"id": "CVE-2023-32681", "vulnStatus": "Analyzed"}}
            ]
        }

    results = online_osv({"requests": ["2.30.0"]}, lookup=lookup, include_nvd=True)
    assert len(calls) == 2
    assert calls[0][2]["json"] == {
        "package": {"name": "requests", "ecosystem": "PyPI"},
        "version": "2.30.0",
    }
    assert "cveId=CVE-2023-32681" in calls[1][1]
    assert results[0]["nvd"][0]["status"] == "Analyzed"


@pytest.fixture(scope="module")
def core_app():
    return Application()


def test_synthetic_control_what_if_uses_core_and_preserves_authority(core_app):
    rt = core_app.runtime
    log = rt.session.store.export_log()
    result = evaluate_change(rt)
    assert result["new_advisories"] == 0
    assert [d["before"] for d in result["decisions"]] == ["SUPPORTED_UNDER_POLICY"] * 3
    assert [d["after"] for d in result["decisions"]] == [
        "REVIEW_REQUIRED",
        "REVIEW_REQUIRED",
        "SUPPORTED_UNDER_POLICY",
    ]
    assert result["gate"]["status"] == "BLOCK_UNDER_MODELED_POLICY"
    assert rt.session.store.export_log() == log


def test_guardrail_lifecycle_is_recomputed(core_app):
    result = lifecycle(core_app.runtime)
    assert [row["status"] for row in result["rows"]] == [
        "ACTIVE",
        "HELD_FOR_REVIEW",
        "RETIRED",
        "ACTIVE",
    ]
    assert [row["cutoff"] for row in result["rows"]] == [4, 10, 14, 15]


def test_constraint_and_unverified_effect(core_app):
    result = mitigation(core_app, 30)
    assert result["status"] == "FEASIBLE"
    assert result["recommended"]["options"] == ["OPT-D"]
    assert result["recommended"]["downtime_minutes"] == 30
    assert any(
        row["status"] == "REJECTED_UNVERIFIED" for row in result["candidate_options"]
    )
    tighter = mitigation(core_app, 2)
    assert tighter["status"] == "NO_FEASIBLE_OPTION" and tighter["recommended"] is None


def test_fixed_patch_reviews_do_not_claim_exposure():
    result = patch_reviews(scan()["advisories"])
    assert [len(item["open_advisories"]) for item in result["rows"]] == [1, 1, 2, 1]
    assert [item["status"] for item in result["rows"]] == [
        "INDIVIDUAL_PATCH_REVIEW",
        "INDIVIDUAL_PATCH_REVIEW",
        "JOINT_PATCH_REVIEW_REQUIRED",
        "INDIVIDUAL_PATCH_REVIEW",
    ]
    assert result["public_joint_disclosure_date"] == "2024-01-10"

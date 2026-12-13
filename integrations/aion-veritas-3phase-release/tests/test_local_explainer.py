"""Local LLM stays a bounded language layer over deterministic evidence."""

import io
import json
from pathlib import Path

from jsonschema import Draft202012Validator

from phase2 import local_explainer

SCHEMA = json.loads(
    (Path(__file__).resolve().parents[1] / "schemas/repository-remediation-suggestion.v1.json").read_bytes()
)


def validate_contract(value):
    Draft202012Validator(SCHEMA).validate(value)


def test_empty_report_skips_model_inference(monkeypatch):
    monkeypatch.setattr(local_explainer, "status", lambda: {
        "provider": "Ollama local", "model": "local-test-model", "available": True, "status": "READY"
    })

    def unexpected_call(*_args, **_kwargs):
        raise AssertionError("empty findings must not trigger model inference")

    monkeypatch.setattr(local_explainer.urllib.request, "urlopen", unexpected_call)
    result = local_explainer.explain({"findings": []})
    validate_contract(result)
    assert result["status"] == "READY"
    assert result["items"] == []
    assert "No model inference" in result["role"]
    assert result["direct_changes_applied"] is False


def test_model_receives_evidence_only_and_unknown_items_are_discarded(monkeypatch):
    monkeypatch.setattr(local_explainer, "status", lambda: {
        "provider": "Ollama local", "model": "local-test-model", "available": True, "status": "READY"
    })
    report = {
        "counts": {"Affected": 1, "Needs review": 0, "No matching advisory": 0},
        "coverage": "An exact npm version was matched against OSV.",
        "findings": [{
            "package": "sample", "version": "1.2.3", "assessment": "Affected",
            "why": "The exact version query returned one OSV record.",
            "manifests": ["package-lock.json"],
            "advisories": [{"id": "GHSA-test-1234", "title": "Test advisory", "affected_ranges": ["fixed 1.2.4"], "fixed_versions": ["1.2.4"], "references": []}],
            "recommendation": "Review the linked OSV record.",
        }, {
            "package": "beta", "version": "4.0.0", "assessment": "Affected",
            "why": "A different exact release matched an OSV record.",
            "manifests": ["requirements.txt"],
            "advisories": [{"id": "GHSA-test-5678", "affected_ranges": ["fixed 4.1.0"], "fixed_versions": ["4.1.0"]}],
        }],
    }
    model_content = {
        "overview": "Review these recommendations against their linked OSV records.",
        "items": [
            {"finding_id": "finding-1", "suggestion": "Review the OSV-reported candidates for compatibility, then update through the repository workflow.", "why": "OSV matched this exact package release and reported a fixed-version candidate."},
            {"finding_id": "finding-2", "suggestion": "Upgrade to 9.9.9 immediately.", "why": "This version was invented."},
            {"finding_id": "finding-unknown", "suggestion": "Upgrade it.", "why": "This unsupported item should be dropped."},
        ],
    }

    def fake_urlopen(request, timeout):
        payload = json.loads(request.data)
        assert payload["think"] is False
        assert isinstance(payload["format"], dict)
        assert timeout <= 90
        content = payload["messages"][1]["content"]
        assert "sample" in content and "GHSA-test-1234" in content and "1.2.4" in content
        assert "finding-1" in content
        assert "CryptographicAsset" not in content
        system = payload["messages"][0]["content"]
        assert "Do not write code, patches" in system
        return io.BytesIO(json.dumps({"message": {"content": json.dumps(model_content)}}).encode())

    monkeypatch.setattr(local_explainer.urllib.request, "urlopen", fake_urlopen)
    result = local_explainer.explain(report)
    validate_contract(result)
    assert result["status"] == "READY"
    assert result["explanation"] == model_content["overview"]
    assert result["model_items_generated"] == 1
    assert result["direct_changes_applied"] is False
    assert len(result["items"]) == 2
    item = result["items"][0]
    assert item["package"] == "sample" and item["version"] == "1.2.3"
    assert item["suggestion"] == model_content["items"][0]["suggestion"]
    assert item["why"] == model_content["items"][0]["why"]
    assert item["target_versions"] == [{"advisory_id": "GHSA-test-1234", "versions": ["1.2.4"]}]
    assert item["review_required"] is True and item["changes_applied"] is False
    assert "Suggestion:" in item["explanation"] and "Why:" in item["explanation"]
    rejected = result["items"][1]
    assert rejected["package"] == "beta"
    assert rejected["generated_by_model"] is False
    assert "9.9.9" not in rejected["suggestion"]


def test_offline_model_keeps_evidence_based_review_suggestion(monkeypatch):
    monkeypatch.setattr(local_explainer, "status", lambda: {
        "provider": "Ollama local", "model": "offline-model", "available": False, "status": "OFFLINE"
    })
    result = local_explainer.explain({
        "findings": [{
            "package": "sample", "version": "1.2.3", "assessment": "Affected",
            "why": "OSV matched the exact version.", "manifests": ["requirements.txt"],
            "advisories": [{"id": "GHSA-test-1234", "fixed_versions": ["1.2.4"]}],
        }]
    })
    validate_contract(result)
    assert result["status"] == "OFFLINE"
    assert result["items"][0]["target_versions"][0]["versions"] == ["1.2.4"]
    assert result["items"][0]["changes_applied"] is False
    assert result["items"][0]["generated_by_model"] is False

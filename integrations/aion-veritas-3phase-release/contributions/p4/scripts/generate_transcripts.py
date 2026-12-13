"""Generate machine-readable and Markdown resolver transcripts from live ContextResolver runs."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from aion_context.pipeline.resolver import ContextResolver  # noqa: E402

TRANSCRIPT_CASES = [
    {
        "transcript_id": "T01_assess_exposure",
        "title": "Intent 1 — Assess exposure (5-tuple + PURL + scope resolution)",
        "category": "intent_happy_path",
        "question": (
            "Assess exposure for the checkout deployment against synthetic:d001:vulnerability "
            "on release pkg:pypi/d001-demo@1.2 protecting critical-payment-data in normal-payment-mode "
            "at 2026-02-15T12:00:00Z through sequence 3."
        ),
    },
    {
        "transcript_id": "T02_assess_risk_decision",
        "title": "Intent 2 — Review risk decision (decision + policy/rule pin + scope)",
        "category": "intent_happy_path",
        "question": (
            "Review risk decision synthetic:veritas:decision-checkout under policy "
            "veritas:scoped-decision:1 and rule version 1 at valid_at 2026-02-15T12:00:00Z "
            "through sequence 3."
        ),
    },
    {
        "transcript_id": "T03_explain_decision_change",
        "title": "Intent 3 — Explain decision change (decision + two historical cutoffs + same valid_at)",
        "category": "intent_happy_path",
        "question": (
            "Explain why risk decision synthetic:veritas:decision-checkout changed between "
            "sequence 2 and sequence 3 at valid time 2026-02-15T12:00:00Z."
        ),
    },
    {
        "transcript_id": "T04_explain_guardrail",
        "title": "Intent 4 — Explain a guardrail (approved change + scope + guardrail ID)",
        "category": "intent_happy_path",
        "question": (
            "Explain guardrail guardrail:f72c990a8f74ae678aa53a0a02cfa438aa246c6a565ca0543206c0a325d9ff9f "
            "for approved change synthetic:prevent:remove-checkout-primary at 2026-02-15T12:00:00Z "
            "and sequence 2."
        ),
    },
    {
        "transcript_id": "T05_evaluate_proposed_change",
        "title": "Intent 5 — Evaluate proposed change (approved PREVENT catalog entry + scope)",
        "category": "intent_happy_path",
        "question": (
            "Evaluate proposed change synthetic:prevent:remove-checkout-primary at valid time "
            "2026-02-15T12:00:00Z through sequence 2."
        ),
    },
    {
        "transcript_id": "T06_reconstruct_historical_assessment",
        "title": "Intent 6 — Reconstruct history (decision + world-valid time + ledger cutoff)",
        "category": "intent_happy_path",
        "question": (
            "Reconstruct historical assessment for synthetic:veritas:decision-checkout "
            "as of valid_at 2026-02-15T12:00:00Z and ledger cutoff sequence 2."
        ),
    },
    {
        "transcript_id": "T07_evaluate_defensive_options",
        "title": "Intent 7 — Compare mitigations (distinct assessments + options + business constraints)",
        "category": "intent_happy_path",
        "question": (
            "Compare mitigations for synthetic:veritas:assessment-checkout and "
            "synthetic:veritas:assessment-processor at 2026-02-15T12:00:00Z through sequence 4: "
            "option-full-remediation cost 900 units downtime 120 minutes, "
            "option-restore-checkout cost 110 units downtime 15 minutes, "
            "option-restore-processor cost 140 units downtime 25 minutes, "
            "option-cheap-unverified cost 20 units downtime 5 minutes; "
            "max cost 1000 units, max downtime 150 minutes, parallel downtime model, "
            "compatible pairs: restore-checkout and restore-processor."
        ),
    },
    {
        "transcript_id": "E01_ambiguous_identity",
        "title": "Edge Case 1 — Ambiguous identity (unqualified package name across PyPI & npm)",
        "category": "mandatory_edge_case",
        "question": (
            "Assess exposure for checkout deployment, d001 vulnerability, d001-demo version 1.2, "
            "critical-payment-data, normal-payment-mode at 2026-02-15T12:00:00Z through sequence 3."
        ),
    },
    {
        "transcript_id": "E02_missing_prerequisite",
        "title": "Edge Case 2 — Missing prerequisite (missing policy/rule pin and missing cutoff)",
        "category": "mandatory_edge_case",
        "question": (
            "Review risk decision synthetic:veritas:decision-checkout at 2026-02-15T12:00:00Z."
        ),
    },
    {
        "transcript_id": "E03_unsupported_proposed_change",
        "title": "Edge Case 3 — Unsupported proposed change (out-of-catalog WAF removal)",
        "category": "mandatory_edge_case",
        "question": (
            "Evaluate proposed change to disable the WAF on checkout at 2026-02-15T12:00:00Z "
            "through sequence 2."
        ),
    },
    {
        "transcript_id": "E04_conflicting_reports",
        "title": "Edge Case 4 — Conflicting reports (contradictory same-scope supplier statements)",
        "category": "mandatory_edge_case",
        "question": (
            "Assess exposure for synthetic:veritas:assessment-checkout under normal-payment-mode "
            "at 2026-02-15T12:00:00Z sequence 9 and decide which supplier report is authoritative "
            "when one says affected and another says not-affected."
        ),
    },
    {
        "transcript_id": "E05_missing_business_constraints",
        "title": "Edge Case 5 — Missing business constraints (mitigation comparison without limits/model)",
        "category": "mandatory_edge_case",
        "question": (
            "Compare mitigations for synthetic:veritas:assessment-checkout and "
            "synthetic:veritas:assessment-processor at 2026-02-15T12:00:00Z through sequence 4: "
            "option-restore-checkout cost 110 units downtime 15 minutes, "
            "option-restore-processor cost 140 units downtime 25 minutes."
        ),
    },
]


def main() -> int:
    resolver = ContextResolver()
    records = []
    md_lines = [
        "# Person 4 Resolver Transcripts (D004-A)",
        "",
        "> **Synthetic Data Notice:** All entity IDs (`synthetic:*`, `d001:*`), guardrails, "
        "and catalog entries below come from the synthetic D004-A Northstar Synthetic Bank fixture. "
        "Every transcript was generated directly by running `ContextResolver.resolve(...)`.",
        "",
    ]

    for case in TRANSCRIPT_CASES:
        t = resolver.resolve(case["question"])
        dump = t.model_dump(mode="json")
        records.append(
            {
                "transcript_id": case["transcript_id"],
                "title": case["title"],
                "category": case["category"],
                "synthetic_fixture": True,
                "transcript": dump,
            }
        )

        md_lines.append(f"## {case['transcript_id']}: {case['title']}")
        md_lines.append("")
        md_lines.append(f"- **Original User Question:** `{t.question}`")
        md_lines.append(
            f"- **Detected Intent (Stage 1):** `{t.stage01_intent.intent_id}` "
            f"(confidence: `{t.stage01_intent.confidence}`, signals: `{t.stage01_intent.matched_signals}`)"
        )
        md_lines.append(f"- **Final Status:** `{t.status.value}`")
        md_lines.append(f"- **Outcome Reason:** {t.outcome_reason}")
        md_lines.append("")
        md_lines.append("**Extracted Entities & Slots (Stage 2):**")
        md_lines.append("```json")
        md_lines.append(json.dumps(dump["stage02_extraction"], indent=2))
        md_lines.append("```")
        md_lines.append("")
        md_lines.append("**Canonical Resolution & Temporal Context (Stages 3–4):**")
        md_lines.append("```json")
        md_lines.append(
            json.dumps(
                {
                    "resolved_entities": dump["stage03_entity_resolution"],
                    "context_temporal": dump["stage04_context_temporal"],
                },
                indent=2,
            )
        )
        md_lines.append("```")
        md_lines.append("")
        md_lines.append("**Validation & Gating (Stages 5–8):**")
        md_lines.append("```json")
        md_lines.append(
            json.dumps(
                {
                    "missing_slots": dump["stage05_missing_slots"],
                    "ambiguity_conflict": dump["stage06_ambiguity_conflict"],
                    "unsupported": dump["stage07_unsupported"],
                    "schema_validation": dump["stage08_validation"],
                },
                indent=2,
            )
        )
        md_lines.append("```")
        md_lines.append("")
        if dump["stage09_structured_request"] is not None:
            md_lines.append("**Final Structured Request (Stage 9):**")
            md_lines.append("```json")
            md_lines.append(json.dumps(dump["stage09_structured_request"], indent=2))
            md_lines.append("```")
        else:
            md_lines.append("**Final Clarification / Abstention (Stage 10):**")
            md_lines.append("```json")
            md_lines.append(json.dumps(dump["stage10_abstention"], indent=2))
            md_lines.append("```")
        md_lines.append("")

    (ROOT / "transcripts" / "transcripts.json").write_text(
        json.dumps(records, indent=2) + "\n", encoding="utf-8"
    )
    (ROOT / "transcripts" / "TRANSCRIPTS.md").write_text(
        "\n".join(md_lines), encoding="utf-8"
    )
    print(f"Generated {len(records)} transcripts.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

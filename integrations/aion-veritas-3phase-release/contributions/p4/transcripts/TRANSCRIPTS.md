# Person 4 Resolver Transcripts (D004-A)

> **Synthetic Data Notice:** All entity IDs (`synthetic:*`, `d001:*`), guardrails, and catalog entries below come from the synthetic D004-A Northstar Synthetic Bank fixture. Every transcript was generated directly by running `ContextResolver.resolve(...)`.

## T01_assess_exposure: Intent 1 — Assess exposure (5-tuple + PURL + scope resolution)

- **Original User Question:** `Assess exposure for the checkout deployment against synthetic:d001:vulnerability on release pkg:pypi/d001-demo@1.2 protecting critical-payment-data in normal-payment-mode at 2026-02-15T12:00:00Z through sequence 3.`
- **Detected Intent (Stage 1):** `assess_exposure` (confidence: `1.0`, signals: `['explicit_op_name', 'assess_exposure_phrase']`)
- **Final Status:** `RESOLVED`
- **Outcome Reason:** Resolved intent 'assess_exposure' to schema-validated veritas.1 (assess_exposure) request.

**Extracted Entities & Slots (Stage 2):**
```json
{
  "assessment_refs": [],
  "deployment_refs": [
    "checkout deployment"
  ],
  "finding_refs": [
    "synthetic:d001:vulnerability"
  ],
  "release_refs": [
    "pkg:pypi/d001-demo@1.2"
  ],
  "package_refs": [],
  "ecosystem_hints": [
    "pypi"
  ],
  "version_refs": [],
  "asset_refs": [
    "critical-payment-data"
  ],
  "configurations": [
    "normal-payment-mode"
  ],
  "decision_refs": [],
  "policy_refs": [],
  "rule_version_refs": [],
  "change_refs": [],
  "guardrail_ids": [],
  "revision_digests": [],
  "timestamps": [
    "2026-02-15T12:00:00Z"
  ],
  "unpinned_time_phrases": [],
  "unpinned_version_phrases": [],
  "sequence_cutoffs": [
    3
  ],
  "before_sequence": null,
  "through_sequence": 3,
  "actions": [],
  "required_assessment_refs": [],
  "max_cost_units": null,
  "cost_limit_unit_explicit": false,
  "max_downtime_minutes": null,
  "downtime_limit_unit_explicit": false,
  "downtime_model": null,
  "compatible_pairs_raw": [],
  "compatibility_explicitly_none": false,
  "unmapped_proposed_change_phrases": [],
  "unsupported_operation_phrases": [],
  "raw_external_ids": [],
  "raw_repo_urls": [],
  "malformed_tokens": [],
  "extraction_notes": []
}
```

**Canonical Resolution & Temporal Context (Stages 3–4):**
```json
{
  "resolved_entities": {
    "assessment_id": "synthetic:veritas:assessment-checkout",
    "assessment_ids_for_options": [],
    "deployment_id": "synthetic:veritas:deployment-checkout",
    "finding_id": "synthetic:d001:vulnerability",
    "release_id": "d001:version:431886364c1c521e409060cabc1f4e95fb37245d169354d1ce199d2b089aace5",
    "release_purl": "pkg:pypi/d001-demo@1.2",
    "package_id": null,
    "package_purl": "pkg:pypi/d001-demo",
    "asset_id": "synthetic:veritas:critical-payment-data",
    "configuration": "normal-payment-mode",
    "decision_id": null,
    "change_id": null,
    "guardrail_id": null,
    "revision_fingerprint": null,
    "option_actions": [],
    "compatible_pairs": [],
    "normalized_external_ids": [],
    "normalized_repo_urls": [],
    "resolution_trace": [
      "release: 'pkg:pypi/d001-demo@1.2' -> d001:version:431886364c1c521e409060cabc1f4e95fb37245d169354d1ce199d2b089aace5 (pkg:pypi/d001-demo@1.2)",
      "deployment: 'checkout deployment' -> synthetic:veritas:deployment-checkout (alias)",
      "finding: 'synthetic:d001:vulnerability' -> synthetic:d001:vulnerability (exact_id)",
      "asset: 'critical-payment-data' -> synthetic:veritas:critical-payment-data (alias)",
      "configuration: normal-payment-mode",
      "assessment_id (5-tuple): -> synthetic:veritas:assessment-checkout"
    ],
    "ambiguous_matches": [],
    "unknown_identifiers": [],
    "normalization_errors": []
  },
  "context_temporal": {
    "valid_at": "2026-02-15T12:00:00Z",
    "through_sequence": 3,
    "before_sequence": null,
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e",
    "temporal_issues": [],
    "context_notes": [
      "Normalized valid_at to UTC: 2026-02-15T12:00:00Z"
    ]
  }
}
```

**Validation & Gating (Stages 5–8):**
```json
{
  "missing_slots": {
    "missing_slots": [],
    "details": []
  },
  "ambiguity_conflict": {
    "ambiguities": [],
    "conflicts": []
  },
  "unsupported": {
    "unsupported": []
  },
  "schema_validation": {
    "valid": true,
    "schema_name": "Operations.schema.json#/$defs/assess_exposure_request",
    "errors": []
  }
}
```

**Final Structured Request (Stage 9):**
```json
{
  "contract_version": "veritas.1",
  "target_op": "assess_exposure",
  "payload": {
    "schema_version": "veritas.1",
    "query": {
      "op": "assess_exposure",
      "scope": {
        "valid_at": "2026-02-15T12:00:00Z",
        "through_sequence": 3
      },
      "assessment_id": "synthetic:veritas:assessment-checkout"
    }
  },
  "adapter_selector": null,
  "context_pins": {
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e"
  }
}
```

## T02_assess_risk_decision: Intent 2 — Review risk decision (decision + policy/rule pin + scope)

- **Original User Question:** `Review risk decision synthetic:veritas:decision-checkout under policy veritas:scoped-decision:1 and rule version 1 at valid_at 2026-02-15T12:00:00Z through sequence 3.`
- **Detected Intent (Stage 1):** `assess_risk_decision` (confidence: `1.0`, signals: `['review_risk_decision_phrase', 'decision_policy_hint']`)
- **Final Status:** `RESOLVED`
- **Outcome Reason:** Resolved intent 'assess_risk_decision' to schema-validated veritas.1 (assess_risk_decision) request.

**Extracted Entities & Slots (Stage 2):**
```json
{
  "assessment_refs": [],
  "deployment_refs": [],
  "finding_refs": [],
  "release_refs": [],
  "package_refs": [],
  "ecosystem_hints": [],
  "version_refs": [],
  "asset_refs": [],
  "configurations": [],
  "decision_refs": [
    "synthetic:veritas:decision-checkout"
  ],
  "policy_refs": [
    "veritas:scoped-decision:1"
  ],
  "rule_version_refs": [
    "1"
  ],
  "change_refs": [],
  "guardrail_ids": [],
  "revision_digests": [],
  "timestamps": [
    "2026-02-15T12:00:00Z"
  ],
  "unpinned_time_phrases": [],
  "unpinned_version_phrases": [],
  "sequence_cutoffs": [
    3
  ],
  "before_sequence": null,
  "through_sequence": 3,
  "actions": [],
  "required_assessment_refs": [],
  "max_cost_units": null,
  "cost_limit_unit_explicit": false,
  "max_downtime_minutes": null,
  "downtime_limit_unit_explicit": false,
  "downtime_model": null,
  "compatible_pairs_raw": [],
  "compatibility_explicitly_none": false,
  "unmapped_proposed_change_phrases": [],
  "unsupported_operation_phrases": [],
  "raw_external_ids": [],
  "raw_repo_urls": [],
  "malformed_tokens": [],
  "extraction_notes": []
}
```

**Canonical Resolution & Temporal Context (Stages 3–4):**
```json
{
  "resolved_entities": {
    "assessment_id": null,
    "assessment_ids_for_options": [],
    "deployment_id": null,
    "finding_id": null,
    "release_id": null,
    "release_purl": null,
    "package_id": null,
    "package_purl": null,
    "asset_id": null,
    "configuration": null,
    "decision_id": "synthetic:veritas:decision-checkout",
    "change_id": null,
    "guardrail_id": null,
    "revision_fingerprint": null,
    "option_actions": [],
    "compatible_pairs": [],
    "normalized_external_ids": [],
    "normalized_repo_urls": [],
    "resolution_trace": [
      "decision_id: 'synthetic:veritas:decision-checkout' -> synthetic:veritas:decision-checkout (exact_id)"
    ],
    "ambiguous_matches": [],
    "unknown_identifiers": [],
    "normalization_errors": []
  },
  "context_temporal": {
    "valid_at": "2026-02-15T12:00:00Z",
    "through_sequence": 3,
    "before_sequence": null,
    "policy": "veritas:scoped-decision:1",
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": "1",
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e",
    "temporal_issues": [],
    "context_notes": [
      "Explicit policy resolved: veritas:scoped-decision:1",
      "Explicit rule version resolved: 1",
      "Normalized valid_at to UTC: 2026-02-15T12:00:00Z"
    ]
  }
}
```

**Validation & Gating (Stages 5–8):**
```json
{
  "missing_slots": {
    "missing_slots": [],
    "details": []
  },
  "ambiguity_conflict": {
    "ambiguities": [],
    "conflicts": []
  },
  "unsupported": {
    "unsupported": []
  },
  "schema_validation": {
    "valid": true,
    "schema_name": "Operations.schema.json#/$defs/assess_risk_decision_request",
    "errors": []
  }
}
```

**Final Structured Request (Stage 9):**
```json
{
  "contract_version": "veritas.1",
  "target_op": "assess_risk_decision",
  "payload": {
    "schema_version": "veritas.1",
    "query": {
      "op": "assess_risk_decision",
      "scope": {
        "valid_at": "2026-02-15T12:00:00Z",
        "through_sequence": 3
      },
      "decision_id": "synthetic:veritas:decision-checkout"
    }
  },
  "adapter_selector": null,
  "context_pins": {
    "policy": "veritas:scoped-decision:1",
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": "1",
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e"
  }
}
```

## T03_explain_decision_change: Intent 3 — Explain decision change (decision + two historical cutoffs + same valid_at)

- **Original User Question:** `Explain why risk decision synthetic:veritas:decision-checkout changed between sequence 2 and sequence 3 at valid time 2026-02-15T12:00:00Z.`
- **Detected Intent (Stage 1):** `explain_decision_change` (confidence: `1.0`, signals: `['explain_decision_change_phrase', 'decision_change_phrase']`)
- **Final Status:** `RESOLVED`
- **Outcome Reason:** Resolved intent 'explain_decision_change' to schema-validated veritas.1 (explain_decision_change) request.

**Extracted Entities & Slots (Stage 2):**
```json
{
  "assessment_refs": [],
  "deployment_refs": [],
  "finding_refs": [],
  "release_refs": [],
  "package_refs": [],
  "ecosystem_hints": [],
  "version_refs": [],
  "asset_refs": [],
  "configurations": [],
  "decision_refs": [
    "synthetic:veritas:decision-checkout"
  ],
  "policy_refs": [],
  "rule_version_refs": [],
  "change_refs": [],
  "guardrail_ids": [],
  "revision_digests": [],
  "timestamps": [
    "2026-02-15T12:00:00Z"
  ],
  "unpinned_time_phrases": [],
  "unpinned_version_phrases": [],
  "sequence_cutoffs": [
    2,
    3
  ],
  "before_sequence": 2,
  "through_sequence": 3,
  "actions": [],
  "required_assessment_refs": [],
  "max_cost_units": null,
  "cost_limit_unit_explicit": false,
  "max_downtime_minutes": null,
  "downtime_limit_unit_explicit": false,
  "downtime_model": null,
  "compatible_pairs_raw": [],
  "compatibility_explicitly_none": false,
  "unmapped_proposed_change_phrases": [],
  "unsupported_operation_phrases": [],
  "raw_external_ids": [],
  "raw_repo_urls": [],
  "malformed_tokens": [],
  "extraction_notes": []
}
```

**Canonical Resolution & Temporal Context (Stages 3–4):**
```json
{
  "resolved_entities": {
    "assessment_id": null,
    "assessment_ids_for_options": [],
    "deployment_id": null,
    "finding_id": null,
    "release_id": null,
    "release_purl": null,
    "package_id": null,
    "package_purl": null,
    "asset_id": null,
    "configuration": null,
    "decision_id": "synthetic:veritas:decision-checkout",
    "change_id": null,
    "guardrail_id": null,
    "revision_fingerprint": null,
    "option_actions": [],
    "compatible_pairs": [],
    "normalized_external_ids": [],
    "normalized_repo_urls": [],
    "resolution_trace": [
      "decision_id: 'synthetic:veritas:decision-checkout' -> synthetic:veritas:decision-checkout (exact_id)"
    ],
    "ambiguous_matches": [],
    "unknown_identifiers": [],
    "normalization_errors": []
  },
  "context_temporal": {
    "valid_at": "2026-02-15T12:00:00Z",
    "through_sequence": 3,
    "before_sequence": 2,
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e",
    "temporal_issues": [],
    "context_notes": [
      "Normalized valid_at to UTC: 2026-02-15T12:00:00Z"
    ]
  }
}
```

**Validation & Gating (Stages 5–8):**
```json
{
  "missing_slots": {
    "missing_slots": [],
    "details": []
  },
  "ambiguity_conflict": {
    "ambiguities": [],
    "conflicts": []
  },
  "unsupported": {
    "unsupported": []
  },
  "schema_validation": {
    "valid": true,
    "schema_name": "Operations.schema.json#/$defs/explain_decision_change_request",
    "errors": []
  }
}
```

**Final Structured Request (Stage 9):**
```json
{
  "contract_version": "veritas.1",
  "target_op": "explain_decision_change",
  "payload": {
    "schema_version": "veritas.1",
    "query": {
      "op": "explain_decision_change",
      "scope": {
        "valid_at": "2026-02-15T12:00:00Z",
        "through_sequence": 3
      },
      "before_sequence": 2,
      "decision_id": "synthetic:veritas:decision-checkout"
    }
  },
  "adapter_selector": null,
  "context_pins": {
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e"
  }
}
```

## T04_explain_guardrail: Intent 4 — Explain a guardrail (approved change + scope + guardrail ID)

- **Original User Question:** `Explain guardrail guardrail:f72c990a8f74ae678aa53a0a02cfa438aa246c6a565ca0543206c0a325d9ff9f for approved change synthetic:prevent:remove-checkout-primary at 2026-02-15T12:00:00Z and sequence 2.`
- **Detected Intent (Stage 1):** `explain_guardrail` (confidence: `1.0`, signals: `['explicit_op_name', 'explain_guardrail_phrase', 'guardrail_id_present']`)
- **Final Status:** `RESOLVED`
- **Outcome Reason:** Resolved intent 'explain_guardrail' to schema-validated dashboard.1 (guardrails) request.

**Extracted Entities & Slots (Stage 2):**
```json
{
  "assessment_refs": [],
  "deployment_refs": [],
  "finding_refs": [],
  "release_refs": [],
  "package_refs": [],
  "ecosystem_hints": [],
  "version_refs": [],
  "asset_refs": [],
  "configurations": [],
  "decision_refs": [],
  "policy_refs": [],
  "rule_version_refs": [],
  "change_refs": [
    "synthetic:prevent:remove-checkout-primary"
  ],
  "guardrail_ids": [
    "guardrail:f72c990a8f74ae678aa53a0a02cfa438aa246c6a565ca0543206c0a325d9ff9f"
  ],
  "revision_digests": [],
  "timestamps": [
    "2026-02-15T12:00:00Z"
  ],
  "unpinned_time_phrases": [],
  "unpinned_version_phrases": [],
  "sequence_cutoffs": [
    2
  ],
  "before_sequence": null,
  "through_sequence": 2,
  "actions": [],
  "required_assessment_refs": [],
  "max_cost_units": null,
  "cost_limit_unit_explicit": false,
  "max_downtime_minutes": null,
  "downtime_limit_unit_explicit": false,
  "downtime_model": null,
  "compatible_pairs_raw": [],
  "compatibility_explicitly_none": false,
  "unmapped_proposed_change_phrases": [],
  "unsupported_operation_phrases": [],
  "raw_external_ids": [],
  "raw_repo_urls": [],
  "malformed_tokens": [],
  "extraction_notes": []
}
```

**Canonical Resolution & Temporal Context (Stages 3–4):**
```json
{
  "resolved_entities": {
    "assessment_id": null,
    "assessment_ids_for_options": [],
    "deployment_id": null,
    "finding_id": null,
    "release_id": null,
    "release_purl": null,
    "package_id": null,
    "package_purl": null,
    "asset_id": null,
    "configuration": null,
    "decision_id": null,
    "change_id": "synthetic:prevent:remove-checkout-primary",
    "guardrail_id": "guardrail:f72c990a8f74ae678aa53a0a02cfa438aa246c6a565ca0543206c0a325d9ff9f",
    "revision_fingerprint": null,
    "option_actions": [],
    "compatible_pairs": [],
    "normalized_external_ids": [],
    "normalized_repo_urls": [],
    "resolution_trace": [
      "change_id: 'synthetic:prevent:remove-checkout-primary' -> synthetic:prevent:remove-checkout-primary (exact_id)",
      "guardrail_id: -> guardrail:f72c990a8f74ae678aa53a0a02cfa438aa246c6a565ca0543206c0a325d9ff9f"
    ],
    "ambiguous_matches": [],
    "unknown_identifiers": [],
    "normalization_errors": []
  },
  "context_temporal": {
    "valid_at": "2026-02-15T12:00:00Z",
    "through_sequence": 2,
    "before_sequence": null,
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e",
    "temporal_issues": [],
    "context_notes": [
      "Normalized valid_at to UTC: 2026-02-15T12:00:00Z"
    ]
  }
}
```

**Validation & Gating (Stages 5–8):**
```json
{
  "missing_slots": {
    "missing_slots": [],
    "details": []
  },
  "ambiguity_conflict": {
    "ambiguities": [],
    "conflicts": []
  },
  "unsupported": {
    "unsupported": []
  },
  "schema_validation": {
    "valid": true,
    "schema_name": "DashboardRequest.schema.json",
    "errors": []
  }
}
```

**Final Structured Request (Stage 9):**
```json
{
  "contract_version": "dashboard.1",
  "target_op": "guardrails",
  "payload": {
    "schema_version": "dashboard.1",
    "op": "guardrails",
    "change_id": "synthetic:prevent:remove-checkout-primary",
    "state": {
      "scenario": "prevent",
      "sequence": 2
    }
  },
  "adapter_selector": {
    "change_id": "synthetic:prevent:remove-checkout-primary",
    "scope": {
      "valid_at": "2026-02-15T12:00:00Z",
      "through_sequence": 2
    },
    "guardrail_id": "guardrail:f72c990a8f74ae678aa53a0a02cfa438aa246c6a565ca0543206c0a325d9ff9f",
    "revision_fingerprint": null
  },
  "context_pins": {
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e"
  }
}
```

## T05_evaluate_proposed_change: Intent 5 — Evaluate proposed change (approved PREVENT catalog entry + scope)

- **Original User Question:** `Evaluate proposed change synthetic:prevent:remove-checkout-primary at valid time 2026-02-15T12:00:00Z through sequence 2.`
- **Detected Intent (Stage 1):** `evaluate_proposed_change` (confidence: `1.0`, signals: `['explicit_op_name', 'proposed_change_phrase', 'prevent_change_id_hint']`)
- **Final Status:** `RESOLVED`
- **Outcome Reason:** Resolved intent 'evaluate_proposed_change' to schema-validated prevent.1 (gate) request.

**Extracted Entities & Slots (Stage 2):**
```json
{
  "assessment_refs": [],
  "deployment_refs": [],
  "finding_refs": [],
  "release_refs": [],
  "package_refs": [],
  "ecosystem_hints": [],
  "version_refs": [],
  "asset_refs": [],
  "configurations": [],
  "decision_refs": [],
  "policy_refs": [],
  "rule_version_refs": [],
  "change_refs": [
    "synthetic:prevent:remove-checkout-primary"
  ],
  "guardrail_ids": [],
  "revision_digests": [],
  "timestamps": [
    "2026-02-15T12:00:00Z"
  ],
  "unpinned_time_phrases": [],
  "unpinned_version_phrases": [],
  "sequence_cutoffs": [
    2
  ],
  "before_sequence": null,
  "through_sequence": 2,
  "actions": [],
  "required_assessment_refs": [],
  "max_cost_units": null,
  "cost_limit_unit_explicit": false,
  "max_downtime_minutes": null,
  "downtime_limit_unit_explicit": false,
  "downtime_model": null,
  "compatible_pairs_raw": [],
  "compatibility_explicitly_none": false,
  "unmapped_proposed_change_phrases": [],
  "unsupported_operation_phrases": [],
  "raw_external_ids": [],
  "raw_repo_urls": [],
  "malformed_tokens": [],
  "extraction_notes": []
}
```

**Canonical Resolution & Temporal Context (Stages 3–4):**
```json
{
  "resolved_entities": {
    "assessment_id": null,
    "assessment_ids_for_options": [],
    "deployment_id": null,
    "finding_id": null,
    "release_id": null,
    "release_purl": null,
    "package_id": null,
    "package_purl": null,
    "asset_id": null,
    "configuration": null,
    "decision_id": null,
    "change_id": "synthetic:prevent:remove-checkout-primary",
    "guardrail_id": null,
    "revision_fingerprint": null,
    "option_actions": [],
    "compatible_pairs": [],
    "normalized_external_ids": [],
    "normalized_repo_urls": [],
    "resolution_trace": [
      "change_id: 'synthetic:prevent:remove-checkout-primary' -> synthetic:prevent:remove-checkout-primary (exact_id)"
    ],
    "ambiguous_matches": [],
    "unknown_identifiers": [],
    "normalization_errors": []
  },
  "context_temporal": {
    "valid_at": "2026-02-15T12:00:00Z",
    "through_sequence": 2,
    "before_sequence": null,
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e",
    "temporal_issues": [],
    "context_notes": [
      "Normalized valid_at to UTC: 2026-02-15T12:00:00Z"
    ]
  }
}
```

**Validation & Gating (Stages 5–8):**
```json
{
  "missing_slots": {
    "missing_slots": [],
    "details": []
  },
  "ambiguity_conflict": {
    "ambiguities": [],
    "conflicts": []
  },
  "unsupported": {
    "unsupported": []
  },
  "schema_validation": {
    "valid": true,
    "schema_name": "GateRequest.schema.json",
    "errors": []
  }
}
```

**Final Structured Request (Stage 9):**
```json
{
  "contract_version": "prevent.1",
  "target_op": "gate",
  "payload": {
    "schema_version": "prevent.1",
    "change_id": "synthetic:prevent:remove-checkout-primary",
    "scope": {
      "valid_at": "2026-02-15T12:00:00Z",
      "through_sequence": 2
    }
  },
  "adapter_selector": null,
  "context_pins": {
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e"
  }
}
```

## T06_reconstruct_historical_assessment: Intent 6 — Reconstruct history (decision + world-valid time + ledger cutoff)

- **Original User Question:** `Reconstruct historical assessment for synthetic:veritas:decision-checkout as of valid_at 2026-02-15T12:00:00Z and ledger cutoff sequence 2.`
- **Detected Intent (Stage 1):** `reconstruct_historical_assessment` (confidence: `1.0`, signals: `['explicit_op_name', 'reconstruct_history_phrase', 'historical_decision_phrase']`)
- **Final Status:** `RESOLVED`
- **Outcome Reason:** Resolved intent 'reconstruct_historical_assessment' to schema-validated veritas.1 (reconstruct_historical_assessment) request.

**Extracted Entities & Slots (Stage 2):**
```json
{
  "assessment_refs": [],
  "deployment_refs": [],
  "finding_refs": [],
  "release_refs": [],
  "package_refs": [],
  "ecosystem_hints": [],
  "version_refs": [],
  "asset_refs": [],
  "configurations": [],
  "decision_refs": [
    "synthetic:veritas:decision-checkout"
  ],
  "policy_refs": [],
  "rule_version_refs": [],
  "change_refs": [],
  "guardrail_ids": [],
  "revision_digests": [],
  "timestamps": [
    "2026-02-15T12:00:00Z"
  ],
  "unpinned_time_phrases": [],
  "unpinned_version_phrases": [],
  "sequence_cutoffs": [
    2
  ],
  "before_sequence": null,
  "through_sequence": 2,
  "actions": [],
  "required_assessment_refs": [],
  "max_cost_units": null,
  "cost_limit_unit_explicit": false,
  "max_downtime_minutes": null,
  "downtime_limit_unit_explicit": false,
  "downtime_model": null,
  "compatible_pairs_raw": [],
  "compatibility_explicitly_none": false,
  "unmapped_proposed_change_phrases": [],
  "unsupported_operation_phrases": [],
  "raw_external_ids": [],
  "raw_repo_urls": [],
  "malformed_tokens": [],
  "extraction_notes": []
}
```

**Canonical Resolution & Temporal Context (Stages 3–4):**
```json
{
  "resolved_entities": {
    "assessment_id": null,
    "assessment_ids_for_options": [],
    "deployment_id": null,
    "finding_id": null,
    "release_id": null,
    "release_purl": null,
    "package_id": null,
    "package_purl": null,
    "asset_id": null,
    "configuration": null,
    "decision_id": "synthetic:veritas:decision-checkout",
    "change_id": null,
    "guardrail_id": null,
    "revision_fingerprint": null,
    "option_actions": [],
    "compatible_pairs": [],
    "normalized_external_ids": [],
    "normalized_repo_urls": [],
    "resolution_trace": [
      "decision_id: 'synthetic:veritas:decision-checkout' -> synthetic:veritas:decision-checkout (exact_id)"
    ],
    "ambiguous_matches": [],
    "unknown_identifiers": [],
    "normalization_errors": []
  },
  "context_temporal": {
    "valid_at": "2026-02-15T12:00:00Z",
    "through_sequence": 2,
    "before_sequence": null,
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e",
    "temporal_issues": [],
    "context_notes": [
      "Normalized valid_at to UTC: 2026-02-15T12:00:00Z"
    ]
  }
}
```

**Validation & Gating (Stages 5–8):**
```json
{
  "missing_slots": {
    "missing_slots": [],
    "details": []
  },
  "ambiguity_conflict": {
    "ambiguities": [],
    "conflicts": []
  },
  "unsupported": {
    "unsupported": []
  },
  "schema_validation": {
    "valid": true,
    "schema_name": "Operations.schema.json#/$defs/reconstruct_historical_assessment_request",
    "errors": []
  }
}
```

**Final Structured Request (Stage 9):**
```json
{
  "contract_version": "veritas.1",
  "target_op": "reconstruct_historical_assessment",
  "payload": {
    "schema_version": "veritas.1",
    "query": {
      "op": "reconstruct_historical_assessment",
      "scope": {
        "valid_at": "2026-02-15T12:00:00Z",
        "through_sequence": 2
      },
      "decision_id": "synthetic:veritas:decision-checkout"
    }
  },
  "adapter_selector": null,
  "context_pins": {
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e"
  }
}
```

## T07_evaluate_defensive_options: Intent 7 — Compare mitigations (distinct assessments + options + business constraints)

- **Original User Question:** `Compare mitigations for synthetic:veritas:assessment-checkout and synthetic:veritas:assessment-processor at 2026-02-15T12:00:00Z through sequence 4: option-full-remediation cost 900 units downtime 120 minutes, option-restore-checkout cost 110 units downtime 15 minutes, option-restore-processor cost 140 units downtime 25 minutes, option-cheap-unverified cost 20 units downtime 5 minutes; max cost 1000 units, max downtime 150 minutes, parallel downtime model, compatible pairs: restore-checkout and restore-processor.`
- **Detected Intent (Stage 1):** `evaluate_defensive_options` (confidence: `0.9`, signals: `['compare_mitigations_phrase']`)
- **Final Status:** `RESOLVED`
- **Outcome Reason:** Resolved intent 'evaluate_defensive_options' to schema-validated veritas.1 (evaluate_defensive_options) request.

**Extracted Entities & Slots (Stage 2):**
```json
{
  "assessment_refs": [
    "synthetic:veritas:assessment-checkout",
    "synthetic:veritas:assessment-processor"
  ],
  "deployment_refs": [],
  "finding_refs": [],
  "release_refs": [],
  "package_refs": [],
  "ecosystem_hints": [],
  "version_refs": [],
  "asset_refs": [],
  "configurations": [],
  "decision_refs": [],
  "policy_refs": [],
  "rule_version_refs": [],
  "change_refs": [],
  "guardrail_ids": [],
  "revision_digests": [],
  "timestamps": [
    "2026-02-15T12:00:00Z"
  ],
  "unpinned_time_phrases": [],
  "unpinned_version_phrases": [],
  "sequence_cutoffs": [
    4
  ],
  "before_sequence": null,
  "through_sequence": 4,
  "actions": [
    {
      "raw_name": "synthetic:veritas:option-full-remediation",
      "estimated_cost_units": 900,
      "estimated_downtime_minutes": 120,
      "cost_unit_explicit": true,
      "downtime_unit_explicit": true
    },
    {
      "raw_name": "synthetic:veritas:option-restore-checkout",
      "estimated_cost_units": 110,
      "estimated_downtime_minutes": 15,
      "cost_unit_explicit": true,
      "downtime_unit_explicit": true
    },
    {
      "raw_name": "synthetic:veritas:option-restore-processor",
      "estimated_cost_units": 140,
      "estimated_downtime_minutes": 25,
      "cost_unit_explicit": true,
      "downtime_unit_explicit": true
    },
    {
      "raw_name": "synthetic:veritas:option-cheap-unverified",
      "estimated_cost_units": 20,
      "estimated_downtime_minutes": 5,
      "cost_unit_explicit": true,
      "downtime_unit_explicit": true
    }
  ],
  "required_assessment_refs": [
    "synthetic:veritas:assessment-checkout",
    "synthetic:veritas:assessment-processor"
  ],
  "max_cost_units": 1000,
  "cost_limit_unit_explicit": true,
  "max_downtime_minutes": 150,
  "downtime_limit_unit_explicit": true,
  "downtime_model": "parallel",
  "compatible_pairs_raw": [
    [
      "synthetic:veritas:option-restore-checkout",
      "synthetic:veritas:option-restore-processor"
    ]
  ],
  "compatibility_explicitly_none": false,
  "unmapped_proposed_change_phrases": [],
  "unsupported_operation_phrases": [],
  "raw_external_ids": [],
  "raw_repo_urls": [],
  "malformed_tokens": [],
  "extraction_notes": []
}
```

**Canonical Resolution & Temporal Context (Stages 3–4):**
```json
{
  "resolved_entities": {
    "assessment_id": null,
    "assessment_ids_for_options": [
      "synthetic:veritas:assessment-checkout",
      "synthetic:veritas:assessment-processor"
    ],
    "deployment_id": null,
    "finding_id": null,
    "release_id": null,
    "release_purl": null,
    "package_id": null,
    "package_purl": null,
    "asset_id": null,
    "configuration": null,
    "decision_id": null,
    "change_id": null,
    "guardrail_id": null,
    "revision_fingerprint": null,
    "option_actions": [
      {
        "option_id": "synthetic:veritas:option-full-remediation",
        "estimated_cost_units": 900,
        "estimated_downtime_minutes": 120,
        "cost_unit_explicit": true,
        "downtime_unit_explicit": true
      },
      {
        "option_id": "synthetic:veritas:option-restore-checkout",
        "estimated_cost_units": 110,
        "estimated_downtime_minutes": 15,
        "cost_unit_explicit": true,
        "downtime_unit_explicit": true
      },
      {
        "option_id": "synthetic:veritas:option-restore-processor",
        "estimated_cost_units": 140,
        "estimated_downtime_minutes": 25,
        "cost_unit_explicit": true,
        "downtime_unit_explicit": true
      },
      {
        "option_id": "synthetic:veritas:option-cheap-unverified",
        "estimated_cost_units": 20,
        "estimated_downtime_minutes": 5,
        "cost_unit_explicit": true,
        "downtime_unit_explicit": true
      }
    ],
    "compatible_pairs": [
      [
        "synthetic:veritas:option-restore-checkout",
        "synthetic:veritas:option-restore-processor"
      ]
    ],
    "normalized_external_ids": [],
    "normalized_repo_urls": [],
    "resolution_trace": [
      "required_assessment_ids: 'synthetic:veritas:assessment-checkout' -> synthetic:veritas:assessment-checkout (exact_id)",
      "required_assessment_ids: 'synthetic:veritas:assessment-processor' -> synthetic:veritas:assessment-processor (exact_id)",
      "option_id: 'synthetic:veritas:option-full-remediation' -> synthetic:veritas:option-full-remediation (exact_id)",
      "option_id: 'synthetic:veritas:option-restore-checkout' -> synthetic:veritas:option-restore-checkout (exact_id)",
      "option_id: 'synthetic:veritas:option-restore-processor' -> synthetic:veritas:option-restore-processor (exact_id)",
      "option_id: 'synthetic:veritas:option-cheap-unverified' -> synthetic:veritas:option-cheap-unverified (exact_id)"
    ],
    "ambiguous_matches": [],
    "unknown_identifiers": [],
    "normalization_errors": []
  },
  "context_temporal": {
    "valid_at": "2026-02-15T12:00:00Z",
    "through_sequence": 4,
    "before_sequence": null,
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e",
    "temporal_issues": [],
    "context_notes": [
      "Normalized valid_at to UTC: 2026-02-15T12:00:00Z"
    ]
  }
}
```

**Validation & Gating (Stages 5–8):**
```json
{
  "missing_slots": {
    "missing_slots": [],
    "details": []
  },
  "ambiguity_conflict": {
    "ambiguities": [],
    "conflicts": []
  },
  "unsupported": {
    "unsupported": []
  },
  "schema_validation": {
    "valid": true,
    "schema_name": "Operations.schema.json#/$defs/evaluate_defensive_options_request",
    "errors": []
  }
}
```

**Final Structured Request (Stage 9):**
```json
{
  "contract_version": "veritas.1",
  "target_op": "evaluate_defensive_options",
  "payload": {
    "schema_version": "veritas.1",
    "query": {
      "op": "evaluate_defensive_options",
      "scope": {
        "valid_at": "2026-02-15T12:00:00Z",
        "through_sequence": 4
      },
      "request": {
        "actions": [
          {
            "option_id": "synthetic:veritas:option-full-remediation",
            "estimated_cost_units": 900,
            "estimated_downtime_minutes": 120
          },
          {
            "option_id": "synthetic:veritas:option-restore-checkout",
            "estimated_cost_units": 110,
            "estimated_downtime_minutes": 15
          },
          {
            "option_id": "synthetic:veritas:option-restore-processor",
            "estimated_cost_units": 140,
            "estimated_downtime_minutes": 25
          },
          {
            "option_id": "synthetic:veritas:option-cheap-unverified",
            "estimated_cost_units": 20,
            "estimated_downtime_minutes": 5
          }
        ],
        "required_assessment_ids": [
          "synthetic:veritas:assessment-checkout",
          "synthetic:veritas:assessment-processor"
        ],
        "max_downtime_minutes": 150,
        "max_cost_units": 1000,
        "downtime_model": "parallel",
        "compatible_pairs": [
          [
            "synthetic:veritas:option-restore-checkout",
            "synthetic:veritas:option-restore-processor"
          ]
        ]
      }
    }
  },
  "adapter_selector": null,
  "context_pins": {
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e"
  }
}
```

## E01_ambiguous_identity: Edge Case 1 — Ambiguous identity (unqualified package name across PyPI & npm)

- **Original User Question:** `Assess exposure for checkout deployment, d001 vulnerability, d001-demo version 1.2, critical-payment-data, normal-payment-mode at 2026-02-15T12:00:00Z through sequence 3.`
- **Detected Intent (Stage 1):** `assess_exposure` (confidence: `1.0`, signals: `['explicit_op_name', 'assess_exposure_phrase']`)
- **Final Status:** `CLARIFICATION_REQUIRED`
- **Outcome Reason:** CLARIFICATION_REQUIRED: Clarification required: missing mandatory slots or ambiguous identity/scope.

**Extracted Entities & Slots (Stage 2):**
```json
{
  "assessment_refs": [],
  "deployment_refs": [
    "checkout deployment"
  ],
  "finding_refs": [
    "d001 vulnerability"
  ],
  "release_refs": [],
  "package_refs": [
    "d001-demo"
  ],
  "ecosystem_hints": [],
  "version_refs": [
    "1.2"
  ],
  "asset_refs": [
    "critical-payment-data"
  ],
  "configurations": [
    "normal-payment-mode"
  ],
  "decision_refs": [],
  "policy_refs": [],
  "rule_version_refs": [],
  "change_refs": [],
  "guardrail_ids": [],
  "revision_digests": [],
  "timestamps": [
    "2026-02-15T12:00:00Z"
  ],
  "unpinned_time_phrases": [],
  "unpinned_version_phrases": [],
  "sequence_cutoffs": [
    3
  ],
  "before_sequence": null,
  "through_sequence": 3,
  "actions": [],
  "required_assessment_refs": [],
  "max_cost_units": null,
  "cost_limit_unit_explicit": false,
  "max_downtime_minutes": null,
  "downtime_limit_unit_explicit": false,
  "downtime_model": null,
  "compatible_pairs_raw": [],
  "compatibility_explicitly_none": false,
  "unmapped_proposed_change_phrases": [],
  "unsupported_operation_phrases": [],
  "raw_external_ids": [],
  "raw_repo_urls": [],
  "malformed_tokens": [],
  "extraction_notes": []
}
```

**Canonical Resolution & Temporal Context (Stages 3–4):**
```json
{
  "resolved_entities": {
    "assessment_id": null,
    "assessment_ids_for_options": [],
    "deployment_id": "synthetic:veritas:deployment-checkout",
    "finding_id": "synthetic:d001:vulnerability",
    "release_id": null,
    "release_purl": null,
    "package_id": null,
    "package_purl": null,
    "asset_id": "synthetic:veritas:critical-payment-data",
    "configuration": "normal-payment-mode",
    "decision_id": null,
    "change_id": null,
    "guardrail_id": null,
    "revision_fingerprint": null,
    "option_actions": [],
    "compatible_pairs": [],
    "normalized_external_ids": [],
    "normalized_repo_urls": [],
    "resolution_trace": [
      "deployment: 'checkout deployment' -> synthetic:veritas:deployment-checkout (alias)",
      "finding: 'd001 vulnerability' -> synthetic:d001:vulnerability (alias)",
      "asset: 'critical-payment-data' -> synthetic:veritas:critical-payment-data (alias)",
      "configuration: normal-payment-mode"
    ],
    "ambiguous_matches": [
      {
        "code": "AMBIGUOUS_PACKAGE_ECOSYSTEM",
        "field": "package",
        "message": "Package name 'd001-demo' exists across multiple ecosystems (pkg:npm/d001-demo, pkg:pypi/d001-demo); specify ecosystem or canonical PURL.",
        "candidates": [
          "pkg:npm/d001-demo",
          "pkg:pypi/d001-demo"
        ]
      }
    ],
    "unknown_identifiers": [],
    "normalization_errors": []
  },
  "context_temporal": {
    "valid_at": "2026-02-15T12:00:00Z",
    "through_sequence": 3,
    "before_sequence": null,
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e",
    "temporal_issues": [],
    "context_notes": [
      "Normalized valid_at to UTC: 2026-02-15T12:00:00Z"
    ]
  }
}
```

**Validation & Gating (Stages 5–8):**
```json
{
  "missing_slots": {
    "missing_slots": [],
    "details": []
  },
  "ambiguity_conflict": {
    "ambiguities": [
      {
        "code": "AMBIGUOUS_PACKAGE_ECOSYSTEM",
        "field": "package",
        "message": "Package name 'd001-demo' exists across multiple ecosystems (pkg:npm/d001-demo, pkg:pypi/d001-demo); specify ecosystem or canonical PURL.",
        "candidates": [
          "pkg:npm/d001-demo",
          "pkg:pypi/d001-demo"
        ]
      }
    ],
    "conflicts": []
  },
  "unsupported": {
    "unsupported": []
  },
  "schema_validation": {
    "valid": false,
    "schema_name": null,
    "errors": []
  }
}
```

**Final Clarification / Abstention (Stage 10):**
```json
{
  "status": "CLARIFICATION_REQUIRED",
  "reason_codes": [
    "AMBIGUOUS_PACKAGE_ECOSYSTEM"
  ],
  "message": "Clarification required: missing mandatory slots or ambiguous identity/scope.",
  "missing_slots": [],
  "clarifying_questions": [
    "Package name 'd001-demo' exists across multiple ecosystems (pkg:npm/d001-demo, pkg:pypi/d001-demo); specify ecosystem or canonical PURL."
  ],
  "candidates": {
    "package": [
      "pkg:npm/d001-demo",
      "pkg:pypi/d001-demo"
    ]
  },
  "conflicts": []
}
```

## E02_missing_prerequisite: Edge Case 2 — Missing prerequisite (missing policy/rule pin and missing cutoff)

- **Original User Question:** `Review risk decision synthetic:veritas:decision-checkout at 2026-02-15T12:00:00Z.`
- **Detected Intent (Stage 1):** `assess_risk_decision` (confidence: `0.85`, signals: `['review_risk_decision_phrase']`)
- **Final Status:** `CLARIFICATION_REQUIRED`
- **Outcome Reason:** CLARIFICATION_REQUIRED: Clarification required: missing mandatory slots or ambiguous identity/scope.

**Extracted Entities & Slots (Stage 2):**
```json
{
  "assessment_refs": [],
  "deployment_refs": [],
  "finding_refs": [],
  "release_refs": [],
  "package_refs": [],
  "ecosystem_hints": [],
  "version_refs": [],
  "asset_refs": [],
  "configurations": [],
  "decision_refs": [
    "synthetic:veritas:decision-checkout"
  ],
  "policy_refs": [],
  "rule_version_refs": [],
  "change_refs": [],
  "guardrail_ids": [],
  "revision_digests": [],
  "timestamps": [
    "2026-02-15T12:00:00Z"
  ],
  "unpinned_time_phrases": [],
  "unpinned_version_phrases": [],
  "sequence_cutoffs": [],
  "before_sequence": null,
  "through_sequence": null,
  "actions": [],
  "required_assessment_refs": [],
  "max_cost_units": null,
  "cost_limit_unit_explicit": false,
  "max_downtime_minutes": null,
  "downtime_limit_unit_explicit": false,
  "downtime_model": null,
  "compatible_pairs_raw": [],
  "compatibility_explicitly_none": false,
  "unmapped_proposed_change_phrases": [],
  "unsupported_operation_phrases": [],
  "raw_external_ids": [],
  "raw_repo_urls": [],
  "malformed_tokens": [],
  "extraction_notes": []
}
```

**Canonical Resolution & Temporal Context (Stages 3–4):**
```json
{
  "resolved_entities": {
    "assessment_id": null,
    "assessment_ids_for_options": [],
    "deployment_id": null,
    "finding_id": null,
    "release_id": null,
    "release_purl": null,
    "package_id": null,
    "package_purl": null,
    "asset_id": null,
    "configuration": null,
    "decision_id": "synthetic:veritas:decision-checkout",
    "change_id": null,
    "guardrail_id": null,
    "revision_fingerprint": null,
    "option_actions": [],
    "compatible_pairs": [],
    "normalized_external_ids": [],
    "normalized_repo_urls": [],
    "resolution_trace": [
      "decision_id: 'synthetic:veritas:decision-checkout' -> synthetic:veritas:decision-checkout (exact_id)"
    ],
    "ambiguous_matches": [],
    "unknown_identifiers": [],
    "normalization_errors": []
  },
  "context_temporal": {
    "valid_at": "2026-02-15T12:00:00Z",
    "through_sequence": null,
    "before_sequence": null,
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e",
    "temporal_issues": [],
    "context_notes": [
      "Normalized valid_at to UTC: 2026-02-15T12:00:00Z"
    ]
  }
}
```

**Validation & Gating (Stages 5–8):**
```json
{
  "missing_slots": {
    "missing_slots": [
      "through_sequence",
      "policy_rule_version"
    ],
    "details": [
      {
        "code": "MISSING_MANDATORY_SLOT",
        "field": "through_sequence",
        "message": "Missing exact ledger commit cutoff (through_sequence).",
        "candidates": []
      },
      {
        "code": "MISSING_MANDATORY_SLOT",
        "field": "policy_rule_version",
        "message": "Missing explicit policy or rule version pin (e.g., policy veritas:scoped-decision:1 / rule version 1).",
        "candidates": []
      }
    ]
  },
  "ambiguity_conflict": {
    "ambiguities": [],
    "conflicts": []
  },
  "unsupported": {
    "unsupported": []
  },
  "schema_validation": {
    "valid": false,
    "schema_name": null,
    "errors": []
  }
}
```

**Final Clarification / Abstention (Stage 10):**
```json
{
  "status": "CLARIFICATION_REQUIRED",
  "reason_codes": [
    "MISSING_MANDATORY_SLOT"
  ],
  "message": "Clarification required: missing mandatory slots or ambiguous identity/scope.",
  "missing_slots": [
    "through_sequence",
    "policy_rule_version"
  ],
  "clarifying_questions": [
    "Missing exact ledger commit cutoff (through_sequence).",
    "Missing explicit policy or rule version pin (e.g., policy veritas:scoped-decision:1 / rule version 1)."
  ],
  "candidates": {},
  "conflicts": []
}
```

## E03_unsupported_proposed_change: Edge Case 3 — Unsupported proposed change (out-of-catalog WAF removal)

- **Original User Question:** `Evaluate proposed change to disable the WAF on checkout at 2026-02-15T12:00:00Z through sequence 2.`
- **Detected Intent (Stage 1):** `evaluate_proposed_change` (confidence: `1.0`, signals: `['explicit_op_name', 'proposed_change_phrase']`)
- **Final Status:** `ABSTAINED_UNSUPPORTED`
- **Outcome Reason:** ABSTAINED_UNSUPPORTED: Abstaining: request involves unsupported operations, out-of-catalog changes, unapproved pins, or unavailable scope.

**Extracted Entities & Slots (Stage 2):**
```json
{
  "assessment_refs": [],
  "deployment_refs": [],
  "finding_refs": [],
  "release_refs": [],
  "package_refs": [],
  "ecosystem_hints": [],
  "version_refs": [],
  "asset_refs": [],
  "configurations": [],
  "decision_refs": [],
  "policy_refs": [],
  "rule_version_refs": [],
  "change_refs": [],
  "guardrail_ids": [],
  "revision_digests": [],
  "timestamps": [
    "2026-02-15T12:00:00Z"
  ],
  "unpinned_time_phrases": [],
  "unpinned_version_phrases": [],
  "sequence_cutoffs": [
    2
  ],
  "before_sequence": null,
  "through_sequence": 2,
  "actions": [],
  "required_assessment_refs": [],
  "max_cost_units": null,
  "cost_limit_unit_explicit": false,
  "max_downtime_minutes": null,
  "downtime_limit_unit_explicit": false,
  "downtime_model": null,
  "compatible_pairs_raw": [],
  "compatibility_explicitly_none": false,
  "unmapped_proposed_change_phrases": [
    "disable the WAF",
    "disable the WAF on checkout"
  ],
  "unsupported_operation_phrases": [],
  "raw_external_ids": [],
  "raw_repo_urls": [],
  "malformed_tokens": [],
  "extraction_notes": []
}
```

**Canonical Resolution & Temporal Context (Stages 3–4):**
```json
{
  "resolved_entities": {
    "assessment_id": null,
    "assessment_ids_for_options": [],
    "deployment_id": null,
    "finding_id": null,
    "release_id": null,
    "release_purl": null,
    "package_id": null,
    "package_purl": null,
    "asset_id": null,
    "configuration": null,
    "decision_id": null,
    "change_id": null,
    "guardrail_id": null,
    "revision_fingerprint": null,
    "option_actions": [],
    "compatible_pairs": [],
    "normalized_external_ids": [],
    "normalized_repo_urls": [],
    "resolution_trace": [],
    "ambiguous_matches": [],
    "unknown_identifiers": [],
    "normalization_errors": []
  },
  "context_temporal": {
    "valid_at": "2026-02-15T12:00:00Z",
    "through_sequence": 2,
    "before_sequence": null,
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e",
    "temporal_issues": [],
    "context_notes": [
      "Normalized valid_at to UTC: 2026-02-15T12:00:00Z"
    ]
  }
}
```

**Validation & Gating (Stages 5–8):**
```json
{
  "missing_slots": {
    "missing_slots": [],
    "details": []
  },
  "ambiguity_conflict": {
    "ambiguities": [],
    "conflicts": []
  },
  "unsupported": {
    "unsupported": [
      {
        "code": "UNSUPPORTED_PROPOSED_CHANGE",
        "field": "change_id",
        "message": "Proposed change ['disable the WAF', 'disable the WAF on checkout'] is outside the approved PREVENT catalog (synthetic:prevent:approved-v1); requires evidence review and catalog admission.",
        "candidates": []
      }
    ]
  },
  "schema_validation": {
    "valid": false,
    "schema_name": null,
    "errors": []
  }
}
```

**Final Clarification / Abstention (Stage 10):**
```json
{
  "status": "ABSTAINED_UNSUPPORTED",
  "reason_codes": [
    "UNSUPPORTED_PROPOSED_CHANGE"
  ],
  "message": "Abstaining: request involves unsupported operations, out-of-catalog changes, unapproved pins, or unavailable scope.",
  "missing_slots": [],
  "clarifying_questions": [
    "Proposed change ['disable the WAF', 'disable the WAF on checkout'] is outside the approved PREVENT catalog (synthetic:prevent:approved-v1); requires evidence review and catalog admission."
  ],
  "candidates": {},
  "conflicts": []
}
```

## E04_conflicting_reports: Edge Case 4 — Conflicting reports (contradictory same-scope supplier statements)

- **Original User Question:** `Assess exposure for synthetic:veritas:assessment-checkout under normal-payment-mode at 2026-02-15T12:00:00Z sequence 9 and decide which supplier report is authoritative when one says affected and another says not-affected.`
- **Detected Intent (Stage 1):** `assess_exposure` (confidence: `1.0`, signals: `['explicit_op_name', 'assess_exposure_phrase', 'assessment_id_hint']`)
- **Final Status:** `ABSTAINED_CONFLICT`
- **Outcome Reason:** ABSTAINED_CONFLICT: Abstaining: conflicting entity references, scopes, or contradictory reports detected; preserving all provenance without guessing.

**Extracted Entities & Slots (Stage 2):**
```json
{
  "assessment_refs": [
    "synthetic:veritas:assessment-checkout"
  ],
  "deployment_refs": [],
  "finding_refs": [],
  "release_refs": [],
  "package_refs": [],
  "ecosystem_hints": [],
  "version_refs": [],
  "asset_refs": [],
  "configurations": [
    "normal-payment-mode"
  ],
  "decision_refs": [],
  "policy_refs": [],
  "rule_version_refs": [],
  "change_refs": [],
  "guardrail_ids": [],
  "revision_digests": [],
  "timestamps": [
    "2026-02-15T12:00:00Z"
  ],
  "unpinned_time_phrases": [],
  "unpinned_version_phrases": [],
  "sequence_cutoffs": [
    9
  ],
  "before_sequence": null,
  "through_sequence": 9,
  "actions": [],
  "required_assessment_refs": [],
  "max_cost_units": null,
  "cost_limit_unit_explicit": false,
  "max_downtime_minutes": null,
  "downtime_limit_unit_explicit": false,
  "downtime_model": null,
  "compatible_pairs_raw": [],
  "compatibility_explicitly_none": false,
  "unmapped_proposed_change_phrases": [],
  "unsupported_operation_phrases": [],
  "raw_external_ids": [],
  "raw_repo_urls": [],
  "malformed_tokens": [],
  "extraction_notes": []
}
```

**Canonical Resolution & Temporal Context (Stages 3–4):**
```json
{
  "resolved_entities": {
    "assessment_id": "synthetic:veritas:assessment-checkout",
    "assessment_ids_for_options": [],
    "deployment_id": null,
    "finding_id": null,
    "release_id": null,
    "release_purl": null,
    "package_id": null,
    "package_purl": null,
    "asset_id": null,
    "configuration": "normal-payment-mode",
    "decision_id": null,
    "change_id": null,
    "guardrail_id": null,
    "revision_fingerprint": null,
    "option_actions": [],
    "compatible_pairs": [],
    "normalized_external_ids": [],
    "normalized_repo_urls": [],
    "resolution_trace": [
      "assessment_id: 'synthetic:veritas:assessment-checkout' -> synthetic:veritas:assessment-checkout (exact_id)",
      "configuration: normal-payment-mode"
    ],
    "ambiguous_matches": [],
    "unknown_identifiers": [],
    "normalization_errors": []
  },
  "context_temporal": {
    "valid_at": "2026-02-15T12:00:00Z",
    "through_sequence": 9,
    "before_sequence": null,
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e",
    "temporal_issues": [],
    "context_notes": [
      "Normalized valid_at to UTC: 2026-02-15T12:00:00Z"
    ]
  }
}
```

**Validation & Gating (Stages 5–8):**
```json
{
  "missing_slots": {
    "missing_slots": [],
    "details": []
  },
  "ambiguity_conflict": {
    "ambiguities": [],
    "conflicts": [
      {
        "code": "CONFLICTING_REPORTS",
        "field": "evidence",
        "message": "Materially conflicting reports exist on the same scope; both reports and their source provenance must remain preserved for adjudication.",
        "candidates": [
          "synthetic:veritas:statement-normal (affected, source_family=a)",
          "synthetic:veritas:statement-same-scope (not-affected, source_family=c)"
        ]
      }
    ]
  },
  "unsupported": {
    "unsupported": []
  },
  "schema_validation": {
    "valid": false,
    "schema_name": null,
    "errors": []
  }
}
```

**Final Clarification / Abstention (Stage 10):**
```json
{
  "status": "ABSTAINED_CONFLICT",
  "reason_codes": [
    "CONFLICTING_REPORTS"
  ],
  "message": "Abstaining: conflicting entity references, scopes, or contradictory reports detected; preserving all provenance without guessing.",
  "missing_slots": [],
  "clarifying_questions": [
    "Resolve the conflicting entity attributes, scope, or contradictory source reports before proceeding."
  ],
  "candidates": {
    "evidence": [
      "synthetic:veritas:statement-normal (affected, source_family=a)",
      "synthetic:veritas:statement-same-scope (not-affected, source_family=c)"
    ]
  },
  "conflicts": [
    "Materially conflicting reports exist on the same scope; both reports and their source provenance must remain preserved for adjudication."
  ]
}
```

## E05_missing_business_constraints: Edge Case 5 — Missing business constraints (mitigation comparison without limits/model)

- **Original User Question:** `Compare mitigations for synthetic:veritas:assessment-checkout and synthetic:veritas:assessment-processor at 2026-02-15T12:00:00Z through sequence 4: option-restore-checkout cost 110 units downtime 15 minutes, option-restore-processor cost 140 units downtime 25 minutes.`
- **Detected Intent (Stage 1):** `evaluate_defensive_options` (confidence: `0.9`, signals: `['compare_mitigations_phrase']`)
- **Final Status:** `CLARIFICATION_REQUIRED`
- **Outcome Reason:** CLARIFICATION_REQUIRED: Clarification required: missing mandatory slots or ambiguous identity/scope.

**Extracted Entities & Slots (Stage 2):**
```json
{
  "assessment_refs": [
    "synthetic:veritas:assessment-checkout",
    "synthetic:veritas:assessment-processor"
  ],
  "deployment_refs": [],
  "finding_refs": [],
  "release_refs": [],
  "package_refs": [],
  "ecosystem_hints": [],
  "version_refs": [],
  "asset_refs": [],
  "configurations": [],
  "decision_refs": [],
  "policy_refs": [],
  "rule_version_refs": [],
  "change_refs": [],
  "guardrail_ids": [],
  "revision_digests": [],
  "timestamps": [
    "2026-02-15T12:00:00Z"
  ],
  "unpinned_time_phrases": [],
  "unpinned_version_phrases": [],
  "sequence_cutoffs": [
    4
  ],
  "before_sequence": null,
  "through_sequence": 4,
  "actions": [
    {
      "raw_name": "synthetic:veritas:option-restore-checkout",
      "estimated_cost_units": 110,
      "estimated_downtime_minutes": 15,
      "cost_unit_explicit": true,
      "downtime_unit_explicit": true
    },
    {
      "raw_name": "synthetic:veritas:option-restore-processor",
      "estimated_cost_units": 140,
      "estimated_downtime_minutes": 25,
      "cost_unit_explicit": true,
      "downtime_unit_explicit": true
    }
  ],
  "required_assessment_refs": [
    "synthetic:veritas:assessment-checkout",
    "synthetic:veritas:assessment-processor"
  ],
  "max_cost_units": null,
  "cost_limit_unit_explicit": false,
  "max_downtime_minutes": null,
  "downtime_limit_unit_explicit": false,
  "downtime_model": null,
  "compatible_pairs_raw": [],
  "compatibility_explicitly_none": false,
  "unmapped_proposed_change_phrases": [],
  "unsupported_operation_phrases": [],
  "raw_external_ids": [],
  "raw_repo_urls": [],
  "malformed_tokens": [],
  "extraction_notes": []
}
```

**Canonical Resolution & Temporal Context (Stages 3–4):**
```json
{
  "resolved_entities": {
    "assessment_id": null,
    "assessment_ids_for_options": [
      "synthetic:veritas:assessment-checkout",
      "synthetic:veritas:assessment-processor"
    ],
    "deployment_id": null,
    "finding_id": null,
    "release_id": null,
    "release_purl": null,
    "package_id": null,
    "package_purl": null,
    "asset_id": null,
    "configuration": null,
    "decision_id": null,
    "change_id": null,
    "guardrail_id": null,
    "revision_fingerprint": null,
    "option_actions": [
      {
        "option_id": "synthetic:veritas:option-restore-checkout",
        "estimated_cost_units": 110,
        "estimated_downtime_minutes": 15,
        "cost_unit_explicit": true,
        "downtime_unit_explicit": true
      },
      {
        "option_id": "synthetic:veritas:option-restore-processor",
        "estimated_cost_units": 140,
        "estimated_downtime_minutes": 25,
        "cost_unit_explicit": true,
        "downtime_unit_explicit": true
      }
    ],
    "compatible_pairs": [],
    "normalized_external_ids": [],
    "normalized_repo_urls": [],
    "resolution_trace": [
      "required_assessment_ids: 'synthetic:veritas:assessment-checkout' -> synthetic:veritas:assessment-checkout (exact_id)",
      "required_assessment_ids: 'synthetic:veritas:assessment-processor' -> synthetic:veritas:assessment-processor (exact_id)",
      "option_id: 'synthetic:veritas:option-restore-checkout' -> synthetic:veritas:option-restore-checkout (exact_id)",
      "option_id: 'synthetic:veritas:option-restore-processor' -> synthetic:veritas:option-restore-processor (exact_id)"
    ],
    "ambiguous_matches": [],
    "unknown_identifiers": [],
    "normalization_errors": []
  },
  "context_temporal": {
    "valid_at": "2026-02-15T12:00:00Z",
    "through_sequence": 4,
    "before_sequence": null,
    "policy": null,
    "rule_set_id": "cybersecurity:veritas",
    "rule_version": null,
    "rule_pin_fingerprint": "800fd43c3fc4a46e5f036b332f7ef739e56abe907bada1a48e6859ec17b6dae2",
    "ontology_version": "https://aion.example/cybersecurity/veritas-v1",
    "ontology_fingerprint": "6d7bd6b3e8c68c20656d201d915f9bc97c8389ed8ed2ae5f08284a9217fb810e",
    "temporal_issues": [],
    "context_notes": [
      "Normalized valid_at to UTC: 2026-02-15T12:00:00Z"
    ]
  }
}
```

**Validation & Gating (Stages 5–8):**
```json
{
  "missing_slots": {
    "missing_slots": [
      "max_cost_units",
      "max_downtime_minutes",
      "downtime_model",
      "compatible_pairs"
    ],
    "details": [
      {
        "code": "MISSING_MANDATORY_SLOT",
        "field": "max_cost_units",
        "message": "Missing mandatory business cost limit (max_cost_units).",
        "candidates": []
      },
      {
        "code": "MISSING_MANDATORY_SLOT",
        "field": "max_downtime_minutes",
        "message": "Missing mandatory business downtime limit (max_downtime_minutes).",
        "candidates": []
      },
      {
        "code": "MISSING_MANDATORY_SLOT",
        "field": "downtime_model",
        "message": "Missing mandatory downtime scheduling model ('serial' or 'parallel').",
        "candidates": []
      },
      {
        "code": "MISSING_MANDATORY_SLOT",
        "field": "compatible_pairs",
        "message": "Comparing multiple candidate options requires explicit compatibility declaration (compatible_pairs or explicitly independent/incompatible).",
        "candidates": []
      }
    ]
  },
  "ambiguity_conflict": {
    "ambiguities": [],
    "conflicts": []
  },
  "unsupported": {
    "unsupported": []
  },
  "schema_validation": {
    "valid": false,
    "schema_name": null,
    "errors": []
  }
}
```

**Final Clarification / Abstention (Stage 10):**
```json
{
  "status": "CLARIFICATION_REQUIRED",
  "reason_codes": [
    "MISSING_MANDATORY_SLOT"
  ],
  "message": "Clarification required: missing mandatory slots or ambiguous identity/scope.",
  "missing_slots": [
    "max_cost_units",
    "max_downtime_minutes",
    "downtime_model",
    "compatible_pairs"
  ],
  "clarifying_questions": [
    "Missing mandatory business cost limit (max_cost_units).",
    "Missing mandatory business downtime limit (max_downtime_minutes).",
    "Missing mandatory downtime scheduling model ('serial' or 'parallel').",
    "Comparing multiple candidate options requires explicit compatibility declaration (compatible_pairs or explicitly independent/incompatible)."
  ],
  "candidates": {},
  "conflicts": []
}
```

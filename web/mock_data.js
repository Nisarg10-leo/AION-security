/* Mock view model adapted from the user-provided synthetic orders fixture. */
window.VERITAS_MOCK_DATA = {
  label: "SYNTHETIC FIXTURE · MOCK RESPONSE · NOT CORE OUTPUT",
  eventId: "EVT-T2",
  finding: {
    id: "CVE-2025-64459",
    service: "orders-api",
    package: "Django",
    version: "5.2.7",
    fixedIn: "5.2.8"
  },
  decision: {
    id: "DEC-004",
    asset: "orders-db",
    decidedAt: "2026-12-01T09:00:00Z",
    expiresAt: "2026-12-31T23:59:59Z",
    assumptionId: "ASM-004"
  },
  control: {
    id: "cloudflare-waf-sqli-rule",
    mitigates: "CWE-89",
    eventAt: "2026-12-10T14:30:00Z",
    eventReason: "Debugging a checkout timeout"
  },
  snapshots: {
    t1: {
      label: "T1 · BEFORE EVENT",
      decisionStatus: "MITIGATED_UNDER_POLICY",
      controlStatus: "ACTIVE",
      assumptionStatus: "SUPPORTED IN T1 FIXTURE",
      summary: "At T1, the fixture records the decision as mitigated under policy because its required WAF assumption is active.",
      stateNote: "The supplied T1 deployment and decision records agree that the WAF assumption is active.",
      eventNote: "Replay the synthetic T2 control change to view a preconfigured mock response.",
      reviewReason: null
    },
    t2: {
      label: "T2 · AFTER EVENT",
      decisionStatus: "REVIEW_REQUIRED",
      controlStatus: "INACTIVE",
      assumptionStatus: "INVALIDATED IN MOCK SCENARIO",
      summary: "The mock response flags DEC-004 for review because the T2 event changes the required WAF assumption from active to inactive.",
      stateNote: "The event invalidates ASM-004 in this mock scenario. The vulnerability inventory and dependency version stay unchanged.",
      eventNote: "Mock response loaded from the local scenario adapter; no engine was called.",
      reviewReason: "The required ASM-004 assumption says the WAF rule is active; EVT-T2 records it as inactive. This is a review trigger, not proof of exploitation."
    }
  },
  evidence: [
    { id: "DEC-004", title: "T1 risk-acceptance record", detail: "Status and required assumption from the supplied synthetic fixture.", source: "risk-acceptance-t1.json" },
    { id: "ASM-004", title: "Required WAF assumption", detail: "The cloudflare WAF SQL-injection rule is expected to remain active for orders-api.", source: "T1 decision record" },
    { id: "EVT-T2", title: "T2 control-change event", detail: "The fixture records the WAF rule changing from active to inactive during debugging.", source: "event-t2-waf-disabled.json" }
  ]
};

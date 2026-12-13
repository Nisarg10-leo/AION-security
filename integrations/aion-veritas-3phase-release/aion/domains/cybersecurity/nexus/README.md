# D004-B · NEXUS

NEXUS is an additive AION policy for **two distinct known findings within one declared defensive assurance scope**. It uses the identical single-vulnerability `ExposureAssessment` shape from VERITAS. A composition requires compatible deployment, asset, configuration and validity, two grounded member assessments and an explicitly evidenced shared assurance condition. A status applies only to that declared scope and policy.

The **synthetic payment review fixture** illustrates alternative evidence, review policy and conditional protection. It contains no operational attack sequence. The model expresses a shared defensive review requirement and separate verified control assurance.

## Run offline

From the repository root with Python 3.12 and the locked environment:

```bash
python -m aion validate-adapter domains/cybersecurity/nexus
python -m aion.domains.nexus demo
python -m aion.domains.nexus request domains/cybersecurity/nexus/integration/combined-assessment.request.json
python -m aion.domains.nexus request domains/cybersecurity/nexus/integration/prevent-new.request.json
python -m aion.domains.nexus request domains/cybersecurity/nexus/integration/counterfactual.request.json
```

Before `demo`, optional `--out PATH` records the result and `--build-fixtures` regenerates release-owned adapter and examples. The public CLI reads an approved fixture log and catalog. Requests may identify approved synthetic proposals and options, with the standard typed downtime, compatibility and cost constraints.

[Ontology delta and inline SHACL](nexus-delta.ttl) · [Approved declarative rules](rules.json) · [Event fixtures](events/) · [Expected development outcomes](development-expectations.json) · [Observed experiments](results.json) · [Team integration](INTEGRATION.md)

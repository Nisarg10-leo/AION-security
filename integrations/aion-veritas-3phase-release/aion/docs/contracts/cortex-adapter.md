# Adapter conformance

Run the installed CLI from the repository root.

```bash
python -m aion validate-adapter domains/fixtures/library/cortex
python -m aion validate-adapter domains/fixtures/garden/cortex
python -m aion validate-adapter domains/fixtures/malformed
```

The CLI emits a JSON `ValidationDecision`. Exit status is 0 for validated, 1 for quarantined and 2 for rejected. The malformed fixture contains changed content under a declared digest, a missing evidence ID and a wrong relationship type.

| File | Contents |
| --- | --- |
| `cortex-manifest.json` | V2 `AdapterManifest` with domain ID, namespace, nested v1 `DomainAdapterManifest`, protected concepts and optional `required_cardinalities`. Promised shapes must match the target, path and bounds. |
| `ontology.ttl` | The CORTEX formal fragment, bound to the manifest by a raw-byte SHA-256. |
| `records.json` | One v2 `IngestionBatch` for the manifest version. Supply evidence, entities and claims as envelopes that contain the existing v1 records. |

The checker validates contract versions, manifest identity, ontology namespace and profile, promised shapes, typed records, identifiers, evidence integrity and references. Claims may reference evidence and entities in the same batch. The CLI builds an isolated registry. Trusted composition can load multiple adapters into a shared registry to check namespace uniqueness between domains.

## Migration

Wrap the existing v1 manifest as `provenance` in an `AdapterManifest`, add its domain ID and namespace, and update the raw Turtle digest when the ontology changes. Declare promised integrity requirements using formal shapes. Put the original v1 objects inside the corresponding v2 envelopes under `record`. Include original UTF-8 source content where integrity should be checked. Evidence and claims can carry optional metadata, and entities can carry additional asserted classes. CORTEX returns the v2 disposition and rule trace. The nine published v1 schemas, examples and GENESIS endpoint retain their existing wire format.

The development memory store now exposes a read-only public surface. Direct `MemoryKnowledgeStore.put_*` callers must migrate to the validated `KnowledgePipeline` or authorized `CortexPipeline.ingest` path.

[Four v2 schemas](../../schemas/v2) · [V2 examples](examples-v2) · [V1 rules](v1.md)

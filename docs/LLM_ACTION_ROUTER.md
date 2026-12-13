# P5 local LLM action router

## Purpose

This optional prototype uses a local language model to route one analyst task to a fixed AION operation. It does not answer the analyst in prose. A deterministic P5 layer validates the chosen operation and constructs the actual `dashboard.1` request; Core supplies the decision, graph, and evidence result.

## Closed operation set

| Planner choice | Core operation | Constraint |
| --- | --- | --- |
| `inspect_decisions` | `decisions` | Reads the current loaded scenario. |
| `inspect_graph` | `graph` | Reads the current scoped graph. |
| `inspect_guardrails` | `guardrails` | Allowed only when the loaded scenario is `prevent`. |
| `review_next_event` | `Person5Controller.review_next_event` | VERITAS synthetic fixture only; caller must pass `--allow-fixture-advance`. It replays exactly the runtime-provided next event. |
| `abstain` | None | Used when the request is unsupported or ambiguous. |

The model returns only an operation enum. It cannot supply entity IDs, query filters, Core request fields, evidence, status conclusions, arbitrary tool calls, or free-form answers. P5 rejects malformed output. Core remains authoritative for risk and evidence. No operation applies remediation or writes to a production system.

## Local model

The selected free model is **Qwen3.5 2B Q4_K_M** through Ollama, running on loopback. The listed Q4_K_M artifact is about 1.9 GB and uses the Apache 2.0 license. It keeps the 2B model size while using less disk and memory than the Q8 default. This is a quality/memory compromise for the current Mac (8 GB RAM and limited free disk), not a claim that it is the strongest model available. It has only been tried on two developer example tasks; independent routing accuracy has not been evaluated. See the [Ollama model page](https://ollama.com/library/qwen3.5:2b-q4_K_M).

The planner sends only the task text and scenario label to the local server. It requests a JSON-schema-constrained response, temperature 0, a 4K context, and immediate model unload after the response. The server is configured with cloud features disabled. No hosted model or API key is used.

## Setup on this Mac

Ollama 0.40.21 is installed. The model store is project-local at `.models/ollama/` and is git-ignored. Start the local service from the project root:

```bash
OLLAMA_MODELS="$PWD/.models/ollama" OLLAMA_NO_CLOUD=1 ollama serve
```

In another terminal, pull the model:

```bash
ollama pull qwen3.5:2b-q4_K_M
```

The model download is separate from the source package and is not included in source ZIPs. Once available, route a read-only request:

```bash
.venv/bin/python scripts/p5_llm_demo.py "show the current risk decisions"
```

To allow the model to select a single next-event review, explicitly enable advancement of the synthetic fixture:

```bash
.venv/bin/python scripts/p5_llm_demo.py "review the next accepted event and explain decision changes" --allow-fixture-advance
```

## Remaining integration work

The Person 4 task-resolution contract and VERITAS task-to-operation mapping are still required to consume resolved `StructuredTask` records. The current planner prototype routes plain task text only to the four operations above. It is one LLM planning step, not a multi-step autonomous agent. Person 6 should evaluate routing accuracy on independent cases before this is treated as a dependable workflow.

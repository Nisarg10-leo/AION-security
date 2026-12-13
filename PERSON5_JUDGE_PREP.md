# VERITAS Judge Preparation — Person 5

**Role:** Non-UI deterministic controller and integration layer. The team lead owns the command-center UI.  
**Tagline:** *Run approved VERITAS operations and preserve the engine's evidence.*

## Direction in plain language

AION/VERITAS checks whether earlier security risk decisions remain supported after evidence or infrastructure changes. A fictional service may have deferred a fix because a compensating control was in place. A later fixture event changes the control evidence. Core reassesses whether the prior decision still holds and which defensive options fit the modeled constraints.

A decision needing review does not mean an attack happened or the service is confirmed exploitable. Core owns the authoritative assessment and preserves evidence and uncertainty.

## What Person 5 owns

P5 connects to the lead's pinned D004-A dashboard facade. Its deterministic controller can load a frozen scenario, dispatch approved `dashboard.1` operations, and replay only the exact next accepted event returned by the local runtime. An optional local LLM routes a task to one fixed operation; P5 validates and constructs every Core request. P5 preserves Core results for the lead and Person 6.

P5 does not own the UI, ontology, knowledge graph, temporal reasoning, decision engine, or mitigation optimizer. D003 recommendations remain hypothetical; P5 does not apply remediation.

## How the pieces fit

1. The D004-A release supplies the P5 synthetic controller fixture, versioned schemas, local runtime, and paired transcripts. Person 2 separately supplies source-grounded adapters and temporal transactions.
2. Person 3 supplies a separately approved graph projection if the team needs Neo4j; the release's projection is provisional.
3. Person 4 supplies task resolution and the still-needed mapping from analyst tasks to VERITAS operations.
4. AION Core/D002/D003 computes decision support, history, evidence, and defensive options.
5. Person 5 dispatches approved operations and preserves their actual outputs for the lead's UI.
6. Person 6 independently evaluates against separate holdouts.

The ZIP's `StructuredTask` example is for a library-domain task; it does not provide the VERITAS task mapping. P5 must not guess that bridge.

## A concise P5 pitch

> My Person 5 work is the non-UI controller behind the VERITAS command center. A local LLM can route a task to a bounded operation, but P5 constructs the request and Core remains authoritative for decisions. The controller preserves Core's evidence and uncertainty. It does not apply infrastructure changes.

## Likely judge questions

**What does Person 5 contribute if the lead builds the UI?**  
A bounded non-UI controller and integration boundary that dispatch approved dashboard operations, replay the next authorized fixture event, and return the unchanged engine result.

**Is this already a full agentic controller?**  
Not yet. The local LLM is a one-step router over a closed operation set. P4's resolved VERITAS task contract is needed for broader task-driven action selection and multi-step planning.

**What does the LLM do?**  
A local model chooses one operation from a closed set or abstains. P5 executes a fixed typed request and Core remains authoritative for every result.

**Does the controller fix infrastructure automatically?**  
No. It can return hypothetical D003 options. Applying a production change requires a separate authorized executor and is outside this P5 scope.

**Does losing a control assumption prove exploitability?**  
No. It may mean a prior decision needs review. Exploitability requires separate evidence and an engine result.

**What is available now?**  
The pinned D004-A source, local runtime, schemas, and development transcripts are extracted. The P4 task mapping and Person 6 holdout protocol remain open. The archive's release checks have not been rerun by P5 here.

## Claims to avoid

- “A control changed, therefore a breach occurred.”
- “The service is exploitable” without engine evidence.
- “The controller has fixed the system” when it only returned a mitigation option.
- Guaranteed security, ROI, or performance without independent measurement.
- Presenting synthetic development transcripts as held-out evaluation.

## Current local status

The D004-A release is extracted and all 359 listed file hashes matched. The pinned dependencies and AION/P5 packages are installed in `.venv` on macOS arm64/Python 3.12.4. The fixture demo succeeded and the D004-A suite passed 414 tests. The optional local LLM route uses Qwen3.5 2B through Ollama; the lead owns the UI.

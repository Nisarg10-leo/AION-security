"""Bounded traversal of versioned justifications and original evidence citations."""

from aion.contracts import canonical_json

from .contracts import BaseAssertion, Derivation, Explanation, ReasoningView
from .registry import ReasoningError


def explain(view: ReasoningView, conclusion_id: str, *, max_nodes: int = 128) -> Explanation:
    view = ReasoningView.model_validate(view)
    if not 1 <= max_nodes <= 4096:
        raise ValueError("proof traversal limit must be between 1 and 4096")
    if view.state != "COMPLETE":
        return Explanation(
            schema_version="4.0",
            context=view.context,
            conclusion_id=conclusion_id,
            conclusion=None,
            status="EVALUATION_INCOMPLETE",
            limitations=view.limitations,
        )
    conclusions = {item.conclusion_id: item for item in view.conclusions}
    derivations = {item.derivation_id: item for item in view.derivations}
    bases = {item.premise_id: item for item in view.bases}
    root = conclusions.get(conclusion_id)
    if root is None:
        return Explanation(
            schema_version="4.0",
            context=view.context,
            conclusion_id=conclusion_id,
            conclusion=None,
            status="NOT_EVALUATED",
            limitations=view.limitations,
        )
    visited: set[tuple[str, str]] = set()
    pending = [("conclusion", conclusion_id)]
    facts: dict[str, BaseAssertion] = {}
    proof: dict[str, Derivation] = {}
    truncated = False
    while pending:
        kind, key = pending.pop()
        if (kind, key) in visited:
            continue
        if len(visited) >= max_nodes:
            truncated = True
            break
        visited.add((kind, key))
        if kind == "conclusion":
            row = conclusions.get(key)
            if row is None:
                raise ReasoningError("reasoning view has an unresolved conclusion reference")
            pending.extend(("derivation", item) for item in reversed(row.justification_ids))
        elif kind == "derivation":
            entry = derivations.get(key)
            if entry is None:
                raise ReasoningError("reasoning view has an unresolved derivation reference")
            proof[key] = entry
            pending.extend((ref.kind, ref.reference_id) for ref in reversed(entry.premises))
        else:
            base = bases.get(key)
            if base is None:
                raise ReasoningError("reasoning view has an unresolved base assertion reference")
            facts[key] = base
    origins = {item for base in facts.values() for item in base.evidence}
    retired = tuple(item for item in view.invalidated if item.conclusion_id == conclusion_id)
    if len(retired) > max_nodes:
        retired = retired[:max_nodes]
        truncated = True
    notes = view.limitations + (
        ("Proof traversal limit reached; alternatives or evidence may be omitted.",)
        if truncated
        else ()
    )
    proof_result = Explanation(
        schema_version="4.0",
        context=view.context,
        conclusion_id=conclusion_id,
        conclusion=root,
        status=root.status,
        bases=tuple(facts[key] for key in sorted(facts)),
        derivations=tuple(proof[key] for key in sorted(proof)),
        invalidated=retired,
        source_ids=tuple(sorted({item.source_id for item in origins})),
        evidence_origins=tuple(
            sorted(
                origins,
                key=lambda item: (
                    item.source_id,
                    item.source_record_id,
                    item.revision,
                    item.evidence_id,
                ),
            )
        ),
        truncated=truncated,
        limitations=notes,
    )
    if len(canonical_json(proof_result)) <= Explanation.max_wire_bytes:
        return proof_result
    return Explanation(
        schema_version="4.0",
        context=view.context,
        conclusion_id=conclusion_id,
        conclusion=root,
        status=root.status,
        truncated=True,
        limitations=(*notes, "Proof output byte budget exceeded; proof details omitted."),
    )

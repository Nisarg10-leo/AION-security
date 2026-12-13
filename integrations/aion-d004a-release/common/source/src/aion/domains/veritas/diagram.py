"""Export a readable diagram of the compiled additive VERITAS ontology."""

import argparse
import subprocess
from pathlib import Path

from aion.contracts.ontology import ObjectPredicate
from aion.cortex.registry import OntologyIndex
from aion.domains.cybersecurity.diagram import local
from aion.domains.cybersecurity.domain import NS

from .vocabulary import OUTPUTS, VOCABULARY, checked_index


def diagram(index: OntologyIndex) -> str:
    vocabulary = set(VOCABULARY)
    shown = {
        p.domain.removeprefix(NS)
        for p in index.ontology.definition.predicates
        if p.domain.removeprefix(NS) in vocabulary
    }
    statements = [
        "digraph VERITAS {",
        '  graph [rankdir=TB, pad=.36, nodesep=.28, ranksep=.74, fontname="DejaVu Sans",',
        '         labelloc=t, bgcolor="white", fontsize=18, label="VERITAS · Typed decision assurance\\nBlue dashed = approved rule output  |  Blue fill = reused D001 class"];',
        '  node [shape=box, style="rounded,filled", color="#668ca2", fillcolor="#f5fbfb",',
        '        fontname="DejaVu Sans", fontsize=10, margin=".13,.10"];',
        '  edge [fontname="DejaVu Sans", color="#52707d", fontsize=8, arrowsize=.65];',
    ]
    for kind in sorted(vocabulary):
        signature = [
            f"{local(p.predicate_id)} · {local(p.range)}"
            for p in index.ontology.definition.predicates
            if p.kind == "datatype" and local(p.domain) == kind
        ]
        label = "\\l".join((kind, *signature)) + ("\\l" if signature else "")
        statements.append(f'  {kind} [label="{label}"];')
    reuse = set()
    for p in index.ontology.definition.predicates:
        if isinstance(p, ObjectPredicate) and local(p.domain) in shown:
            start, stop, name = local(p.domain), local(p.range), local(p.predicate_id)
            if stop not in vocabulary:
                reuse.add(stop)
            style = (
                ', style=dashed, color="#2c55a7", fontcolor="#2c55a7", constraint=false'
                if name in OUTPUTS
                else ""
            )
            statements.append(f'  {start} -> {stop} [label="{name}"{style}];')
    for kind in sorted(reuse):
        statements.append(f'  {kind} [fillcolor="#dceefe"];')
    return "\n".join((*statements, "}", ""))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", type=Path, default=Path("domains/cybersecurity/veritas"))
    args = parser.parse_args()
    root: Path = args.adapter
    source = root / "ontology.dot"
    source.write_text(diagram(checked_index(root)), encoding="utf-8")
    subprocess.run(["dot", "-Tsvg", str(source), "-o", str(root / "ontology.svg")], check=True)


if __name__ == "__main__":
    main()

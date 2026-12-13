"""Render DOT and a zoomable SVG from the CORTEX-compiled ontology."""

import argparse
import json
import re
import subprocess
from pathlib import Path

from aion.contracts.ontology import ObjectPredicate
from aion.cortex.contracts import CortexOntology

from .domain import NS, OUTPUT_PREDICATES, load_domain

GROUPS = {
    "Software and inventory": (
        "IdentifiedThing",
        "SoftwareRepository",
        "SoftwareComponent",
        "Package",
        "PackageVersion",
        "DependencyOccurrence",
        "ConfigurationSetting",
    ),
    "Vulnerability intelligence": (
        "Vulnerability",
        "SecurityAdvisory",
        "AdvisoryRevision",
        "AffectedRange",
        "RangeEvent",
        "Remediation",
        "Weakness",
    ),
    "Threat intelligence": ("AttackTechnique", "TechniqueRevision", "ExplicitTechniqueAssociation"),
    "Provenance projection": (
        "Source",
        "SourceSnapshot",
        "SourceRecord",
        "Evidence",
        "Claim",
        "DerivationReference",
    ),
}


def local(iri: str) -> str:
    return iri.removeprefix(NS) if iri.startswith(NS) else iri.split("#")[-1]


def render(ontology: CortexOntology) -> str:
    classes = {local(entry.type_id) for entry in ontology.definition.entity_types}
    grouping = [name for group in GROUPS.values() for name in group]
    if classes != set(grouping) or len(grouping) != len(classes):
        raise ValueError("update diagram grouping for the changed ontology classes")
    rows = [
        'digraph "D001" {',
        '  graph [rankdir=TB, compound=true, newrank=true, bgcolor="white", pad=.24,',
        '         labelloc=t, fontsize=19, fontname="DejaVu Sans", nodesep=.32, ranksep=.65,',
        '         label="AION D001 · Cybersecurity ontology\\nSolid: typed property    Blue dashed: SYNAPSE output    Gray dotted: subclass"];',
        '  node [shape=box, style="rounded,filled", fillcolor="white", color="#7893a7",',
        '        fontname="DejaVu Sans", fontsize=10, margin=".13,.08"];',
        '  edge [color="#526776", fontcolor="#233743", fontname="DejaVu Sans", fontsize=8, arrowsize=.59];',
    ]
    for number, (group, members) in enumerate(GROUPS.items()):
        rows.extend(
            (
                f"  subgraph cluster_{number} {{",
                f'    label={json.dumps(group)}; color="#b8cad8"; style="rounded,filled"; fillcolor="#f2f7fb";',
            )
        )
        for name in members:
            attrs = [
                f"{local(p.predicate_id)}: {local(p.range)}"
                for p in ontology.definition.predicates
                if p.kind == "datatype" and local(p.domain) == name
            ]
            label = "\\l".join([name, *attrs]) + ("\\l" if attrs else "")
            encoded = '"' + label + '"'
            rows.append(f"    {name} [label={encoded}];")
        rows.append("  }")
    for link in ontology.subclasses:
        child, parent = local(link.child), local(link.parent)
        rows.append(
            f'  {child} -> {parent} [style=dotted, color="#96a5b1", arrowhead=empty, constraint=false];'
        )
    for predicate in ontology.definition.predicates:
        if not isinstance(predicate, ObjectPredicate):
            continue
        name = local(predicate.predicate_id)
        words = " ".join(re.sub(r"([a-z])([A-Z])", r"\1 \2", name).split())
        at = words.split()
        wrap = len(at) // 2
        label = " ".join(at[:wrap]) + "\\n" + " ".join(at[wrap:]) if len(words) > 25 else words
        style = (
            ', color="#2454a1", fontcolor="#2454a1", style=dashed, constraint=false'
            if name in OUTPUT_PREDICATES
            else ""
        )
        rows.append(
            f'  {local(predicate.domain)} -> {local(predicate.range)} [label="{label}", tooltip="{name}"{style}];'
        )
    return "\n".join((*rows, "}", ""))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--domain", type=Path, default=Path("domains/cybersecurity"))
    parsed = parser.parse_args()
    root: Path = parsed.domain
    bundle = load_domain(root)
    path = root / "ontology.dot"
    path.write_text(render(bundle.index.ontology), encoding="utf-8")
    subprocess.run(["dot", "-Tsvg", str(path), "-o", str(root / "ontology.svg")], check=True)


if __name__ == "__main__":
    main()

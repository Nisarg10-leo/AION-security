"""Build redacted, standalone release ZIPs from the pinned synthetic repository."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

from aion.contracts import canonical_json
from aion.domains.convergence.graph import create, vocabulary
from aion.domains.convergence.runtime import BASELINE, DashboardRequest, DashboardResponse, Runtime
from aion.domains.cybersecurity.domain import load_domain
from aion.domains.veritas.contracts import (
    Counterfactual,
    Decision,
    DecisionChange,
    Exposure,
    Options,
)
from aion.domains.veritas.prevent import GateRequest, GateResult, Guardrail

ROOT = Path(__file__).resolve().parents[1]
WORKSTREAMS = tuple(f"person-{role}" for role in range(2, 7))
ALLOW = (
    "AGENTS.md",
    "README.md",
    "TEAM_INTEGRATION.md",
    "pyproject.toml",
    "requirements-genesis.lock",
    "src/aion",
    "schemas",
    "docs/contracts",
    "docs/milestones",
    "docs/research",
    "docs/architecture",
    "docs/decisions",
    "domains",
    "experiments",
    "tests",
)


def write(path: Path, data: object) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def generate() -> None:
    common = ROOT / "handoffs" / "common"
    examples = ROOT / "handoffs" / "person-5" / "examples"
    examples.mkdir(exist_ok=True)
    contract_dir = common / "schemas"
    contract_dir.mkdir(exist_ok=True)
    for model in (
        Exposure,
        Decision,
        DecisionChange,
        Options,
        Counterfactual,
        Guardrail,
        GateRequest,
        GateResult,
        DashboardRequest,
        DashboardResponse,
    ):
        write(contract_dir / f"{model.__name__}.schema.json", model.model_json_schema())
    adapter = ROOT / "domains" / "cybersecurity"
    prevent = Runtime(adapter / "veritas", "prevent")
    veritas = Runtime(adapter / "veritas", "veritas")
    pins = {}
    d001 = load_domain(adapter)
    for name, artifact, index, rule in (
        ("d001", adapter, d001.index, d001.pin),
        ("veritas", adapter / "veritas", veritas.session.index, veritas.session.pin),
    ):
        pins[name] = {
            "ontology_version": index.ontology.definition.version,
            "ontology_fingerprint": index.fingerprint,
            "namespace": index.ontology.namespace,
            "ontology_ttl_sha256": hashlib.sha256(
                (artifact / "ontology.ttl").read_bytes()
            ).hexdigest(),
            "rule_pin": rule.model_dump(mode="json"),
            "cardinalities": len(index.ontology.cardinalities),
        }
        write(common / f"{name}-ontology-map.json", vocabulary(index))
    write(common / "PINS.json", {"source_commit": BASELINE, **pins})
    person3 = ROOT / "handoffs" / "person-3"
    graph = create(prevent, 5)
    graph.write(person3 / "reference-load", prevent.session.index)
    checkout = "synthetic:prevent:remove-checkout-primary"

    def existing(name):
        return json.loads(
            (adapter / "veritas" / "integration" / f"{name}.request.json").read_bytes()
        )

    graphs = {"prevent-5": graph}
    for label, runtime, cutoff in (("veritas-2", veritas, 2), ("veritas-3", veritas, 3)):
        graphs[label] = create(runtime, cutoff)
    chosen_claim = next(
        row["id"]
        for row in graphs["veritas-3"].nodes.values()
        if row["label"] == "AionAssertion"
        and row["predicate"].endswith("/decisionRequiresAssumption")
    )
    event = next(
        value.event_id
        for commit in veritas.log.commits[:3]
        for value in commit.events
        if any(
            edge["predicate"] == "REASSESSED" and edge["from_key"] == f"AionEvent:{value.event_id}"
            for edge in graphs["veritas-3"].edges.values()
        )
    )
    write(
        person3 / "workload-parameters.json",
        {
            "scopes": {name: value.scope for name, value in graphs.items()},
            "scope": graphs["veritas-3"].scope,
            "previousScope": graphs["veritas-2"].scope,
            "repository": "synthetic:d001:repo-transitive",
            "decision": "synthetic:veritas:decision-checkout",
            "asset": "synthetic:veritas:critical-payment-data",
            "change": "synthetic:prevent:remove-checkout-primary",
            "claim": chosen_claim,
            "event": event,
        },
    )
    examples_to_run = {
        "load": {"op": "load"},
        "reset": {"op": "reset", "state": {"scenario": "prevent", "sequence": 5}},
        "graph": {"op": "graph", "state": {"scenario": "prevent", "sequence": 2}},
        "decisions": {"op": "decisions", "state": {"scenario": "veritas", "sequence": 3}},
        "guardrails": {"op": "guardrails", "state": {"scenario": "prevent", "sequence": 5}},
        "evaluate-block": {"op": "evaluate_change", "change_id": checkout},
        "evaluate-pass": {
            "op": "evaluate_change",
            "state": {"scenario": "prevent", "sequence": 5},
            "change_id": checkout,
        },
        "replay-accepted": {
            "op": "replay_event",
            "state": {"scenario": "veritas", "sequence": 2},
            "accepted_request_id": veritas.next_id(2),
        },
        "historical-decision": {
            "op": "historical_decision",
            "state": {"scenario": "veritas", "sequence": 3},
            "analytical": existing("reconstruct-historical-assessment"),
        },
        "mitigation": {
            "op": "mitigation",
            "state": {"scenario": "veritas", "sequence": 4},
            "analytical": existing("evaluate-defensive-options"),
        },
        "rejected-event": {"op": "replay_event", "accepted_request_id": "unapproved:fixture-event"},
    }
    for name, request in examples_to_run.items():
        raw = {"schema_version": "dashboard.1", **request}
        typed = DashboardRequest.from_json(json.dumps(raw))
        engine = prevent if typed.state.scenario == "prevent" else veritas
        result = DashboardResponse.from_json(canonical_json(engine.operate(typed)))
        if (result.error is not None) != (name == "rejected-event"):
            raise RuntimeError(f"failed example {name}")
        write(examples / f"{name}.request.json", typed.model_dump(mode="json"))
        write(examples / f"{name}.response.json", result.model_dump(mode="json"))


SECRET_SIGNATURE = re.compile(
    rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
    rb"|ghp_[A-Za-z0-9]{36}\b|github_pat_[A-Za-z0-9_]{70,}\b|AKIA[A-Z0-9]{16}\b"
)


def zip_member(archive: zipfile.ZipFile, name: str, data: bytes, mode: int = 0o644) -> None:
    member = zipfile.ZipInfo(name)
    member.create_system = 3
    member.external_attr = (0o100000 | mode) << 16
    archive.writestr(member, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)


def packages(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".convergence-", dir=out) as scratch:
        staging = Path(scratch) / "stage"
        staging.mkdir()
        source = staging / "common" / "source"
        source.mkdir(parents=True)
        tracked = Path(scratch) / "source.tar"
        subprocess.run(
            ["git", "archive", "--format=tar", f"--output={tracked}", BASELINE, *ALLOW],
            check=True,
            cwd=ROOT,
        )
        with tarfile.open(tracked) as tar:
            tar.extractall(source, filter="data")
        shutil.copytree(
            ROOT / "handoffs" / "common",
            staging / "common",
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        shutil.copytree(
            ROOT / "src/aion/domains/convergence",
            source / "src/aion/domains/convergence",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        shutil.copytree(
            ROOT / "tests/convergence",
            source / "tests/convergence",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        for role in WORKSTREAMS:
            shutil.copytree(
                ROOT / "handoffs" / role,
                staging / role,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
        for names, label in (
            (("common", *WORKSTREAMS), "aion-d004a-unified"),
            *((("common", role), f"aion-d004a-{role}") for role in WORKSTREAMS),
        ):
            inputs = [
                path
                for dirname in names
                for path in (staging / dirname).rglob("*")
                if path.is_file()
            ]
            if any(
                path.is_symlink()
                or path.name == ".env"
                or path.suffix in {".pem", ".key", ".sqlite"}
                for path in inputs
            ):
                raise RuntimeError("release contains a private or indirect file")
            destination = Path(scratch) / f"{label}.zip"
            with zipfile.ZipFile(
                destination, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6
            ) as zip_:
                hashes = {}
                for path in sorted(inputs):
                    rel = path.relative_to(staging).as_posix()
                    data = path.read_bytes()
                    if SECRET_SIGNATURE.search(data):
                        raise RuntimeError(f"private credential signature in package file {rel}")
                    hashes[rel] = hashlib.sha256(data).hexdigest()
                    zip_member(zip_, rel, data, mode=path.stat().st_mode & 0o777)
                zip_member(
                    zip_,
                    "MANIFEST.sha256",
                    "".join(f"{digest}  {rel}\n" for rel, digest in hashes.items()).encode(),
                )
            with zipfile.ZipFile(destination) as check:
                manifest = check.read("MANIFEST.sha256").decode()
                if check.testzip() is not None or any(
                    hashlib.sha256(check.read(path)).hexdigest() != expected
                    for expected, path in (line.split("  ", 1) for line in manifest.splitlines())
                ):
                    raise RuntimeError("archive verification failed")
            destination.replace(out / destination.name)
    (out / "SHA256SUMS").write_text(
        "".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
            for path in sorted(out.glob("aion-d004a-*.zip"))
        )
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.generate:
        generate()
    if args.out is not None:
        packages(args.out)

"""Read pinned inventory and declared defensive context from local files."""

import json
import re
from pathlib import Path
from urllib.parse import unquote

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version
from pydantic import BaseModel, ConfigDict, model_validator

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "data/demo_repo"
IDENT = re.compile(r"[a-z][a-z0-9-]{0,62}")
PURL = re.compile(r"pkg:pypi/([^@/?#]+)@([^/?#]+)")


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Service(Model):
    id: str
    packages: list[str]
    iam_role: str
    asset: str
    controls: list[str]
    review_control: str | None


class Control(Model):
    id: str
    status: str


class Topology(Model):
    scenario: str
    services: list[Service]
    can_reach: list[list[str]]
    controls: list[Control]
    ingress: str

    @model_validator(mode="after")
    def integrity(self):
        services = {s.id for s in self.services}
        controls = {c.id for c in self.controls}
        if len(services) != len(self.services) or len(controls) != len(self.controls):
            raise ValueError("Duplicate topology identifier")
        if self.ingress in services or any(
            c.status not in {"ACTIVE", "INACTIVE"} for c in self.controls
        ):
            raise ValueError("Invalid ingress or control state")
        if any(
            not IDENT.fullmatch(i)
            for i in services | controls | {self.scenario, self.ingress}
        ):
            raise ValueError("Invalid topology identifier")
        nodes = services | {self.ingress}
        if any(
            len(row) != 2 or any(i not in nodes for i in row) for row in self.can_reach
        ):
            raise ValueError("Unknown declared relationship endpoint")
        for service in self.services:
            if any(not IDENT.fullmatch(i) for i in (service.asset, service.iam_role)):
                raise ValueError("Invalid asset or IAM identifier")
            if not set(service.controls) <= controls:
                raise ValueError("Unknown service control")
            if (
                service.review_control is not None
                and service.review_control not in service.controls
            ):
                raise ValueError("Review control must be assigned to its service")
        return self


def bounded(path: Path, limit: int = 2_000_000) -> bytes:
    if not path.is_file():
        raise FileNotFoundError(path)
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"Input exceeds {limit} bytes")
    return data


def inventory_bytes(raw: bytes, suffix: str = ".txt") -> dict[str, list[str]]:
    """Parse one bounded local or remote manifest into exact PyPI pins."""
    if len(raw) > 2_000_000:
        raise ValueError("Input exceeds 2000000 bytes")
    pairs: set[tuple[str, str]] = set()
    if suffix.lower() == ".json":
        bom = json.loads(raw)
        if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX" or not isinstance(
            bom.get("components"), list
        ):
            raise ValueError("Only CycloneDX JSON component inventory is supported")
        for component in bom["components"]:
            purl = PURL.fullmatch(component.get("purl", ""))
            if purl:
                name, version = map(unquote, purl.groups())
                pairs.add(
                    (canonicalize_name(name, validate=True), str(Version(version)))
                )
    else:
        for line in raw.decode().splitlines():
            line = line.partition("#")[0].strip()
            if not line:
                continue
            requirement = Requirement(line)
            specs = list(requirement.specifier)
            if (
                len(specs) != 1
                or specs[0].operator != "=="
                or "*" in specs[0].version
                or requirement.marker is not None
                or requirement.url
            ):
                raise ValueError(
                    "Use a resolved inventory with exact unconditional PyPI pins"
                )
            pairs.add(
                (
                    canonicalize_name(requirement.name, validate=True),
                    str(Version(specs[0].version)),
                )
            )
    if not pairs or len(pairs) > 250:
        raise ValueError("Supply between 1 and 250 PyPI name/version pairs")
    resolved: dict[str, list[str]] = {}
    for name, version in sorted(pairs):
        resolved.setdefault(name, []).append(version)
    return resolved


def inventory(manifest: Path) -> dict[str, list[str]]:
    return inventory_bytes(bounded(manifest), manifest.suffix)


def read_topology(path: Path, packages: dict[str, list[str]]) -> Topology:
    result = Topology.model_validate_json(bounded(path))
    if any(
        pack != canonicalize_name(pack) or pack not in packages
        for s in result.services
        for pack in s.packages
    ):
        raise ValueError(
            "Topology packages must be normalized identities from the manifest"
        )
    return result

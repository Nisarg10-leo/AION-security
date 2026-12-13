"""Join a resolved package inventory to pinned data, or explicitly query public advisory APIs."""

import hashlib
import json
from pathlib import Path
from urllib.parse import urlencode

import requests
from packaging.specifiers import SpecifierSet
from packaging.version import Version

from .ingest_repo import DEMO, ROOT, bounded, inventory, read_topology

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV = "https://api.osv.dev/v1/query"


def load_snapshot(root: Path = ROOT) -> tuple[dict, str]:
    snapshot = bounded(root / "data/frozen_snapshot.json")
    digest = hashlib.sha256(snapshot).hexdigest()
    expected = bounded(root / "data/frozen_snapshot.sha256", 1024).decode().split()[0]
    if digest != expected:
        raise ValueError("Frozen advisory snapshot hash mismatch")
    values = json.loads(snapshot)
    if values["schema_version"] != "inventory-advisories.1":
        raise ValueError("Unsupported snapshot schema")
    return values, digest


def _json(method, url, **kwargs):
    with requests.request(
        method, url, timeout=(3, 8), allow_redirects=False, stream=True, **kwargs
    ) as response:
        response.raise_for_status()
        if response.status_code != 200:
            raise ValueError("Unexpected advisory API status")
        data = bytearray()
        for chunk in response.iter_content(65536):
            data.extend(chunk)
            if len(data) > 2_000_000:
                raise ValueError("Advisory API result exceeds the response limit")
        return json.loads(data)


def online_osv(packages, *, lookup=_json, include_nvd=False):
    """Explicit opt-in advisory lookup. Only public ecosystem, name, and version leave the host."""
    if sum(map(len, packages.values())) > 25:
        raise ValueError("Online mode allows at most 25 exact version queries")
    matched = []
    for name, versions in packages.items():
        for version in versions:
            rows = lookup(
                "POST",
                OSV,
                json={
                    "package": {"name": name, "ecosystem": "PyPI"},
                    "version": version,
                },
            )
            if rows.get("next_page_token"):
                raise ValueError(
                    "OSV returned a paginated result; use a reviewed snapshot for this scope"
                )
            for record in rows.get("vulns", ()):
                if record.get("withdrawn"):
                    continue
                cve_ids = sorted(
                    {
                        i
                        for i in [record["id"], *record.get("aliases", [])]
                        if i.startswith("CVE-") and i[4:].replace("-", "").isdigit()
                    }
                )
                matched.append(
                    {
                        "package": name,
                        "version": version,
                        "advisory": record["id"],
                        "cve_ids": cve_ids,
                        "modified": record.get("modified"),
                        "source": OSV,
                    }
                )
    if include_nvd:
        cves = sorted({i for row in matched for i in row["cve_ids"]})
        if len(cves) > 10:
            raise ValueError("NVD lookup is capped at 10 already matched CVEs")
        for cve in cves:
            result = lookup("GET", NVD + "?" + urlencode({"cveId": cve}))
            refs = [
                row["cve"]
                for row in result.get("vulnerabilities", [])
                if row["cve"]["id"] == cve
            ]
            for row in matched:
                if cve in row["cve_ids"] and refs:
                    row.setdefault("nvd", []).append(
                        {"id": cve, "status": refs[0].get("vulnStatus"), "source": NVD}
                    )
    return matched


def scan(manifest=DEMO / "requirements.txt", topology_path=DEMO / "topology.json"):
    packages = inventory(manifest)
    topology = read_topology(topology_path, packages)
    snapshot, digest = load_snapshot()
    advisories = {row["id"]: row for row in snapshot["advisories"]}
    matches = [
        {
            "package": row["package"],
            "version": version,
            "advisory": row["id"],
            "source_snapshot": digest,
        }
        for row in advisories.values()
        if row["affected"] and row["ecosystem"] == "PyPI"
        for version in packages.get(row["package"], ())
        if SpecifierSet(row["affected"]).contains(Version(version), prereleases=True)
    ]
    return {
        "packages": packages,
        "topology": topology.model_dump(),
        "matches": matches,
        "advisories": advisories,
        "snapshot_sha256": digest,
        "recorded_at": snapshot["recorded_at"],
        "coverage": snapshot["scope"],
    }


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEMO / "requirements.txt")
    parser.add_argument("--topology", type=Path, default=DEMO / "topology.json")
    parser.add_argument("--online-osv", action="store_true")
    parser.add_argument("--nvd-matched-only", action="store_true")
    args = parser.parse_args()
    if args.nvd_matched_only and not args.online_osv:
        parser.error("--nvd-matched-only requires --online-osv")
    out = scan(args.manifest, args.topology)
    if args.online_osv:
        out["online_advisories"] = online_osv(
            out["packages"], include_nvd=args.nvd_matched_only
        )
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

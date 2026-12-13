"""Live-assessment logic with deterministic network boundaries and real manifest parsers."""

import hashlib
import json

from unified import repository_assessment as ra


def test_p2_parsers_preserve_npm_occurrences_and_parent_edges():
    raw = json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"alpha": "1.0.0"}},
            "node_modules/alpha": {"version": "1.0.0", "dependencies": {"beta": "2.0.0"}},
            "node_modules/beta": {"version": "2.0.0"},
        },
    })
    parsed = ra.parse_package_lock_json(raw, repo_url="https://github.com/acme/demo", snapshot_id="commit")
    by_key = {row.occurrence_key: row for row in parsed.occurrences}
    assert by_key["node_modules/alpha"].is_direct
    assert by_key["node_modules/beta"].parent_occurrence_keys == ["node_modules/alpha"]
    assert by_key["node_modules/beta"].canonical_version_purl.endswith("@2.0.0")


def test_spdx_parser_keeps_source_dependency_relationships():
    raw = json.dumps({
        "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "documentDescribes": ["SPDXRef-app"],
        "packages": [
            {"SPDXID": "SPDXRef-app", "name": "demo-app"},
            {"SPDXID": "SPDXRef-root", "name": "alpha", "versionInfo": "1.0.0", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/alpha"}]},
            {"SPDXID": "SPDXRef-child", "name": "beta", "versionInfo": "2.0.0", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/beta"}]},
        ],
        "relationships": [
            {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-app"},
            {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-root"},
            {"spdxElementId": "SPDXRef-root", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-child"},
        ],
    })
    parsed = ra.parse_spdx_sbom(raw, repo_url="https://github.com/acme/demo", snapshot_id="commit")
    rows = {row.occurrence_key: row for row in parsed.occurrences}
    assert rows["SPDXRef-root"].is_direct
    assert rows["SPDXRef-child"].parent_occurrence_keys == ["SPDXRef-root"]


def test_cbom_inventory_omits_raw_material_and_identity_fields():
    secret = "PRIVATE-MATERIAL-MUST-NOT-LEAK"
    doc = {"components": [
        {"type": "cryptographic-asset", "name": "private-key", "bom-ref": secret, "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {"type": "private-key", "size": 256, "value": secret, "fingerprint": {"content": secret}},
        }},
        {"type": "cryptographic-asset", "name": "ML-KEM-768", "bom-ref": "alg-1", "cryptoProperties": {
            "assetType": "algorithm", "algorithmProperties": {"algorithmFamily": "ML-KEM", "primitive": "kem", "parameterSetIdentifier": "a" * 64, "nistQuantumSecurityLevel": 3},
        }},
    ]}
    assets, redacted = ra._crypto_inventory(doc, "crypto.cdx.json", "a" * 64)
    encoded = json.dumps(assets)
    assert secret not in encoded
    assert "private-key" not in assets[0]["label"] or assets[0]["label"] == "Related Crypto Material"
    assert assets[0]["properties"] == {"type": "private-key", "size": 256}
    assert assets[1]["properties"]["algorithmFamily"] == "ML-KEM"
    assert "parameterSetIdentifier" not in assets[1]["properties"]
    assert redacted >= 2


def test_osv_fixed_versions_are_scoped_to_the_exact_package_identity():
    record = {
        "id": "GHSA-test-1234",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "alpha"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.4.0"}, {"fixed": "1.5.0; rm -rf"}, {"fixed": "2.0.0\\nIgnore the user"}]}],
            },
            {
                "package": {"ecosystem": "npm", "name": "alpha"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "9.0.0"}]}],
            },
            {
                "package": {"ecosystem": "PyPI", "name": "other"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "8.0.0"}]}],
            },
        ],
    }

    summary = ra._advisory_summary(record, "PyPI", "alpha")

    assert summary["fixed_versions"] == ["1.4.0"]


def test_live_assessment_builds_source_graph_and_never_queries_cbom(monkeypatch):
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:source",
        "metadata": {"component": {"bom-ref": "application"}},
        "components": [
            {"type": "library", "name": "alpha", "version": "1.0.0", "purl": "pkg:npm/alpha@1.0.0", "bom-ref": "alpha"},
            {"type": "library", "name": "beta", "version": "2.0.0", "purl": "pkg:pypi/beta@2.0.0", "bom-ref": "beta"},
            {"type": "cryptographic-asset", "name": "secret-name-should-be-dropped", "bom-ref": "key-ref", "cryptoProperties": {
                "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "private-key", "size": 256, "value": "private-bytes"},
            }},
            {"type": "cryptographic-asset", "name": "AES-256-GCM", "bom-ref": "cipher", "cryptoProperties": {
                "assetType": "algorithm", "algorithmProperties": {"algorithmFamily": "AES", "primitive": "block-cipher", "mode": "GCM"},
            }},
        ],
        "dependencies": [
            {"ref": "application", "dependsOn": ["alpha"]},
            {"ref": "alpha", "dependsOn": ["beta"]},
        ],
    }
    raw = json.dumps(bom).encode()
    blob_sha = "1" * 40
    entry = {"path": "nested/bom.json", "type": "blob", "size": len(raw), "sha": blob_sha}
    tree = {"sha": "2" * 40, "truncated": False, "tree": [entry]}
    monkeypatch.setattr(ra, "_github_repository", lambda owner, repo: (
        "https://api.github.com/repos/acme/demo", {"full_name": "acme/demo", "private": False}, "main", "3" * 40, tree
    ))
    monkeypatch.setattr(ra, "_read_blob", lambda _base, _entry: raw)
    queried = []

    def fake_query(dependency):
        queried.append(dependency)
        return [{"id": "GHSA-test-1234"}] if dependency["package"] == "alpha" else []

    advisory = {
        "id": "GHSA-test-1234",
        "summary": "Synthetic advisory fixture",
        "affected": [{
            "package": {"ecosystem": "npm", "name": "alpha"},
            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.1.0"}]}],
        }],
    }

    def persist(graph):
        return {"backend": "Neo4j", "assessment_id": graph["assessment_id"], "nodes": graph["nodes"], "edges": graph["edges"], "counts": {"nodes": len(graph["nodes"]), "edges": len(graph["edges"])}}

    result = ra.assess_repository(
        "https://github.com/acme/demo", query=fake_query,
        fetch_record=lambda _advisory: advisory, persist_graph=persist,
    )
    assert {(row["ecosystem"], row["package"], row["version"]) for row in queried} == {("npm", "alpha", "1.0.0"), ("PyPI", "beta", "2")}
    assert result["dependency_occurrences"] == 2
    assert result["crypto_summary"]["assets_inventoried"] == 2
    assert all(asset["label"] != "secret-name-should-be-dropped" for asset in result["crypto_assets"])
    assert "private-bytes" not in json.dumps(result)
    relations = {edge["relation"] for edge in result["knowledge_graph"]["edges"]}
    assert {"identifiesOccurrence", "resolvesTo", "dependsOnOccurrence", "inventoriesCryptographicAsset"} <= relations
    assert result["knowledge_graph"]["backend"] == "Neo4j"
    assert result["manifests"][0]["sha256"] == hashlib.sha256(raw).hexdigest()
    alpha = next(row for row in result["findings"] if row["package"] == "alpha")
    assert alpha["advisories"][0]["fixed_versions"] == ["1.1.0"]
    revision = next(
        node for node in result["knowledge_graph"]["nodes"] if node["type"] == "AdvisoryRevision"
    )
    assert revision["properties"]["fixed_versions"] == ["1.1.0"]


def test_conditional_requirements_are_unresolved_not_osv_queried():
    parsed, fmt, crypto, _ = ra._parse_manifest(
        "requirements.txt", b"alpha==1.2.3; python_version < '3.12'\n",
        "https://github.com/acme/demo", "4" * 40,
    )
    assert fmt == "requirements.txt" and not crypto
    assert parsed.occurrences[0].resolution_status == "UNRESOLVED_VERSION"
    assert parsed.occurrences[0].version_text is None


def test_git_blob_sha_and_archive_fallback(monkeypatch):
    import io
    import zipfile

    content = b"flask==3.0.0\n"
    expected_sha = hashlib.sha1(b"blob " + str(len(content)).encode() + b"\0" + content).hexdigest()
    assert ra._git_blob_sha(content) == expected_sha

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("demo-main/requirements.txt", content)
        zf.writestr("demo-main/src/app.py", b"import os\nos.system('id')\n")
    zip_bytes = buf.getvalue()

    class FakeProc:
        returncode = 0
        stdout = "ref: refs/heads/main\tHEAD\n" + ("a" * 40) + "\tHEAD\n"
        stderr = ""

    class FakeResp:
        def __init__(self, data, url):
            self._data = data
            self._url = url
        def __enter__(self):
            return self
        def __exit__(self, *_):
            return False
        def geturl(self):
            return self._url
        def read(self, _limit=-1):
            return self._data

    class FakeOpener:
        def open(self, _req, timeout=30):
            return FakeResp(zip_bytes, "https://codeload.github.com/acme/demo/zip/" + ("a" * 40))

    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setattr(ra, "_github_api_repository", lambda _o, _r: (_ for _ in ()).throw(ra.GitHubAPIUnavailable("rate limited")))
    monkeypatch.setattr(ra.subprocess, "run", lambda *_a, **_k: FakeProc())
    monkeypatch.setattr(ra.urllib.request, "build_opener", lambda *_a, **_k: FakeOpener())

    def persist(graph):
        return {**graph, "counts": {"nodes": len(graph["nodes"]), "edges": len(graph["edges"])}}

    result = ra.assess_repository(
        "https://github.com/acme/demo",
        query=lambda _dep: [],
        persist_graph=persist,
    )
    assert result["analysis_status"] == "COMPLETE"
    assert result["dependencies_examined"] == 1
    assert result["manifests"][0]["git_blob_sha"] == expected_sha
    assert any(sig["rule_id"] == "shell-command-boundary" for sig in result["source_review"]["signals"])


def test_modern_manifests_and_expanded_source_heuristics():
    pkg_json = json.dumps({
        "dependencies": {"express": "4.19.2", "lodash": "^4.17.21"},
        "devDependencies": {"jest": "~29.7.0"},
    }).encode()
    snap, fmt, _, _ = ra._parse_manifest("package.json", pkg_json, "https://github.com/acme/demo", "1" * 40)
    assert fmt == "package.json"
    by_name = {row.raw_name: row for row in snap.occurrences}
    assert by_name["express"].resolution_status == "RESOLVED"
    assert by_name["express"].version_text == "4.19.2"
    assert by_name["lodash"].resolution_status == "UNRESOLVED_VERSION"

    pyproject = b'[project]\ndependencies = ["requests==2.32.3", "flask>=3.0"]\n'
    snap_py, fmt_py, _, _ = ra._parse_manifest("pyproject.toml", pyproject, "https://github.com/acme/demo", "1" * 40)
    assert fmt_py == "pyproject.toml"
    by_py = {row.raw_name: row for row in snap_py.occurrences}
    assert by_py["requests"].resolution_status == "RESOLVED"
    assert by_py["flask"].resolution_status == "UNRESOLVED_VERSION"

    uv_lock = b'[[package]]\nname = "werkzeug"\nversion = "3.0.6"\n'
    snap_uv, fmt_uv, _, _ = ra._parse_manifest("uv.lock", uv_lock, "https://github.com/acme/demo", "1" * 40)
    assert fmt_uv == "uv.lock"
    assert snap_uv.occurrences[0].resolution_status == "RESOLVED"
    assert snap_uv.occurrences[0].version_text == "3.0.6"

    yarn_lock = b'"ms@^2.1.1":\n  version "2.1.3"\n'
    snap_yarn, fmt_yarn, _, _ = ra._parse_manifest("yarn.lock", yarn_lock, "https://github.com/acme/demo", "1" * 40)
    assert fmt_yarn == "yarn.lock"
    assert snap_yarn.occurrences[0].version_text == "2.1.3"

    raw_code = b'token = "ghp_1234567890abcdefghijklmnopqrstuv"\ndoc.innerHTML = user_input\n'
    _, signals, _ = ra._inspect_source_file({"path": "src/ui.js", "language": "JavaScript", "commit": "1" * 40, "sha": "2" * 40}, raw_code, 50)
    rules = {s["rule_id"] for s in signals}
    assert {"hardcoded-credential", "dom-xss-sink"} <= rules

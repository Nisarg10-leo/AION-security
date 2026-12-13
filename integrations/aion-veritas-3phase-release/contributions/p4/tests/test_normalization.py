"""Tests for D001 PURL, release, external ID, repository URL, and timestamp normalization."""

from __future__ import annotations

import pytest

from aion_context.normalization import (
    canonical_purl,
    external_identifier,
    package_purl,
    parse_rfc3339_utc,
    parse_versioned_purl,
    record_id,
    repository_identity,
    version_purl,
)


def test_pypi_pep503_and_pep440_normalization() -> None:
    assert package_purl("PyPI", "D001_Demo") == "pkg:pypi/d001-demo"
    assert canonical_purl("pkg:pypi/D001_Demo") == "pkg:pypi/d001-demo"
    assert version_purl("pkg:pypi/D001_Demo", "2.0") == "pkg:pypi/d001-demo@2"
    pkg, ver = parse_versioned_purl("pkg:pypi/D001_Demo@1.2")
    assert pkg == "pkg:pypi/d001-demo"
    assert ver == "pkg:pypi/d001-demo@1.2"
    assert (
        record_id("version", ver)
        == "d001:version:431886364c1c521e409060cabc1f4e95fb37245d169354d1ce199d2b089aace5"
    )


def test_npm_scoped_and_unscoped_purl_normalization() -> None:
    assert package_purl("npm", "d001-demo") == "pkg:npm/d001-demo"
    assert package_purl("npm", "@scope/pkg-name") == "pkg:npm/%40scope/pkg-name"
    assert canonical_purl("pkg:npm/%40scope/pkg-name") == "pkg:npm/%40scope/pkg-name"
    pkg, ver = parse_versioned_purl("pkg:npm/@scope/pkg-name@1.2.3")
    assert pkg == "pkg:npm/%40scope/pkg-name"
    assert ver == "pkg:npm/%40scope/pkg-name@1.2.3"
    pkg2, ver2 = parse_versioned_purl("pkg:npm/%40scope/pkg-name@1.2.3")
    assert (pkg2, ver2) == (pkg, ver)


def test_unsupported_ecosystem_and_local_version_rejected() -> None:
    with pytest.raises(ValueError, match="unsupported package identity ecosystem"):
        canonical_purl("pkg:maven/org.example/app")
    with pytest.raises(ValueError, match="local build versions"):
        version_purl("pkg:pypi/d001-demo", "1.2+local1")


def test_external_identifiers_and_repository_urls() -> None:
    assert external_identifier("cve", "cve-2026-0001") == "cve:CVE-2026-0001"
    assert external_identifier("ghsa", "ghsa-cfgh-jmpq-rvwx") == "ghsa:GHSA-cfgh-jmpq-rvwx"
    assert external_identifier("attack", "t1059.001") == "attack:T1059.001"
    assert external_identifier("cwe", "cwe-79") == "cwe:CWE-79"
    assert (
        repository_identity("https://github.com/Synthetic-D001/Direct.git/")
        == "https://github.com/synthetic-d001/direct"
    )
    with pytest.raises(ValueError, match="normalization policy"):
        repository_identity("https://gitlab.com/org/repo")


def test_rfc3339_utc_normalization_and_rejections() -> None:
    assert parse_rfc3339_utc("2026-02-15T17:30:00+05:30") == "2026-02-15T12:00:00Z"
    assert parse_rfc3339_utc("2026-02-15T12:00:00Z") == "2026-02-15T12:00:00Z"
    for bad in ("2026-02-15", "2026-02-15T12:00:00", "2026-02-15T12:00:00-00:00"):
        with pytest.raises(ValueError):
            parse_rfc3339_utc(bad)

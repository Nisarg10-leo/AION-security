"""Conservative D001 identity, PURL, release, external ID, and timestamp normalization.

Aligned with D004-A `common/source/src/aion/domains/cybersecurity/identity.py` and
`common/source/src/aion/contracts/base.py`.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from hashlib import sha256
from json import dumps
from urllib.parse import quote, unquote, urlsplit
from uuid import UUID

from packaging.utils import InvalidName, canonicalize_name, canonicalize_version
from packaging.version import InvalidVersion, Version

_NPM_PATTERN = re.compile(r"[a-z0-9][a-z0-9._-]{0,126}", re.ASCII)
_TIME_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$",
    re.ASCII,
)
SUPPORTED_ECOSYSTEMS = frozenset({"pypi", "npm"})


def public_version(value: str) -> Version:
    """Validate and parse a bounded PyPI public PEP 440 version."""
    if not 1 <= len(value) <= 128 or not value.isascii() or value != value.strip():
        raise ValueError("expected a bounded PyPI public version")
    try:
        parsed = Version(value)
    except InvalidVersion as error:
        raise ValueError("invalid PyPI public version") from error
    if parsed.local is not None:
        raise ValueError("local build versions require separate review")
    return parsed


def package_purl(ecosystem: str, name: str, namespace: str | None = None) -> str:
    """Normalize a PyPI or npm package name to a canonical unversioned PURL."""
    eco = ecosystem.casefold()
    if not 1 <= len(name) <= 128 or not name.isascii():
        raise ValueError("invalid package name")
    if eco == "pypi":
        if namespace is not None:
            raise ValueError("PyPI identities have no namespace")
        try:
            normalized = canonicalize_name(name, validate=True)
        except InvalidName as error:
            raise ValueError("invalid PyPI project name") from error
        return f"pkg:pypi/{normalized}"
    if eco == "npm":
        if namespace is None and name.startswith("@") and name.count("/") == 1:
            namespace, name = name.split("/")
        if not _NPM_PATTERN.fullmatch(name) or (
            namespace is not None
            and (not namespace.startswith("@") or not _NPM_PATTERN.fullmatch(namespace[1:]))
        ):
            raise ValueError("invalid npm package name or scope")
        path = name if namespace is None else f"{quote(namespace, safe='')}/{name}"
        return f"pkg:npm/{path}"
    raise ValueError(f"unsupported package identity ecosystem: {ecosystem!r}")


def canonical_purl(value: str) -> str:
    """Parse and canonicalize an unversioned public-registry PyPI/npm PURL."""
    if (
        len(value) > 400
        or not value.startswith("pkg:")
        or any(mark in value for mark in ("?", "#", "@"))
    ):
        raise ValueError("expected an unversioned and unqualified package PURL")
    kind, sep, path = value[4:].partition("/")
    if not sep:
        raise ValueError("missing package path")
    segments = path.split("/")
    if len(segments) > 2 or any(
        not segment or re.search(r"%(?![0-9A-Fa-f]{2})", segment) for segment in segments
    ):
        raise ValueError("malformed package path")
    try:
        decoded = [unquote(segment, encoding="utf-8", errors="strict") for segment in segments]
    except UnicodeDecodeError as error:
        raise ValueError("invalid PURL encoding") from error
    if any("/" in part for part in decoded):
        raise ValueError("encoded path separator in a package segment")
    return package_purl(kind, decoded[-1], decoded[0] if len(decoded) == 2 else None)


def version_purl(package: str, version: str) -> str:
    """Construct a canonical versioned PURL using D001 PyPI/npm rules."""
    canonical_pkg = canonical_purl(package)
    if canonical_pkg.startswith("pkg:pypi/"):
        normalized = canonicalize_version(str(public_version(version)))
    elif re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,127}", version, re.ASCII):
        normalized = version
    else:
        raise ValueError("invalid opaque npm release identity")
    return f"{canonical_pkg}@{quote(normalized, safe='')}"


def parse_versioned_purl(raw_purl: str) -> tuple[str, str]:
    """Split and canonicalize a versioned PURL into (unversioned_purl, versioned_purl)."""
    if "@" not in raw_purl:
        raise ValueError("expected a versioned PURL containing '@<version>'")
    # Scoped npm PURLs may arrive percent-encoded ('%40scope/pkg@v') or unescaped ('@scope/pkg@v').
    pkg_part, version_part = raw_purl.rsplit("@", 1)
    if not version_part or "/" in version_part or any(mark in version_part for mark in ("?", "#")):
        raise ValueError("invalid version suffix in PURL")
    decoded_version = unquote(version_part, encoding="utf-8", errors="strict")
    if pkg_part.startswith("pkg:npm/@") and pkg_part.count("/") == 2:
        scope_and_name = pkg_part[len("pkg:npm/") :]
        canon_pkg = package_purl("npm", scope_and_name)
    else:
        canon_pkg = canonical_purl(pkg_part)
    canon_ver = version_purl(canon_pkg, decoded_version)
    return canon_pkg, canon_ver


def external_identifier(authority: str, value: str) -> str:
    """Normalize namespaced external IDs without asserting cross-authority equivalence."""
    patterns = {
        "cve": r"CVE-[0-9]{4}-[0-9]{4,19}",
        "ghsa": r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}",
        "cwe": r"CWE-[1-9][0-9]{0,9}",
        "attack": r"T[0-9]{4}(?:\.[0-9]{3})?",
        "osv": r"[A-Za-z0-9][A-Za-z0-9.-]{0,30}-[A-Za-z0-9][A-Za-z0-9._-]{0,99}",
        "stix": r"[a-z][a-z0-9-]{0,50}--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    }
    key = authority.lower()
    normalized = (
        value.upper()
        if key in {"cve", "cwe", "attack"}
        else value.lower()
        if key == "stix"
        else value
    )
    if key == "ghsa":
        normalized = "GHSA-" + value[5:].lower() if value[:5].upper() == "GHSA-" else value
    if (
        not value.isascii()
        or key not in patterns
        or not re.fullmatch(patterns[key], normalized, re.ASCII)
    ):
        raise ValueError("identifier is outside the declared authority profile")
    if key == "stix" and UUID(normalized.split("--", 1)[1]).version not in {4, 5}:
        raise ValueError("expected a STIX UUIDv4/v5 identity")
    return f"{key}:{normalized}"


def repository_identity(url: str) -> str:
    """Normalize a plain HTTPS GitHub owner/repository URL per D001 policy."""
    if not 1 <= len(url) <= 512 or not url.isascii() or any(ord(c) <= 32 for c in url):
        raise ValueError("invalid repository URL")
    parts = urlsplit(url)
    if (
        parts.scheme != "https"
        or parts.username is not None
        or parts.password is not None
        or parts.port is not None
        or parts.query
        or parts.fragment
    ):
        raise ValueError("expected a plain HTTPS GitHub repository URL")
    if parts.hostname != "github.com":
        raise ValueError("repository host requires an explicit normalization policy")
    path = parts.path.removesuffix("/").removesuffix(".git")
    if not re.fullmatch(
        r"/[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}", path
    ) or path.rsplit("/", 1)[1] in {".", ".."}:
        raise ValueError("expected owner and repository name only")
    return f"https://github.com{path.lower()}"


def record_id(kind: str, *identity: str) -> str:
    """Compute the deterministic D001 SHA-256 record ID."""
    data = dumps(identity, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return f"d001:{kind}:{sha256(data).hexdigest()}"


def parse_rfc3339_utc(value: str) -> str:
    """Validate RFC 3339 timestamp with explicit offset and normalize to UTC ISO '...Z'."""
    if not _TIME_PATTERN.fullmatch(value) or value.endswith("-00:00"):
        raise ValueError("expected RFC 3339 timestamp with explicit UTC offset")
    if value[-1] != "Z" and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
        raise ValueError("invalid UTC offset")
    parsed = datetime.fromisoformat(value).astimezone(UTC)
    if parsed.microsecond:
        return parsed.isoformat().replace("+00:00", "Z")
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")

"""Conservative D001 identity profiles. Original source spellings stay in evidence."""

import re
from hashlib import sha256
from urllib.parse import quote, unquote, urlsplit
from uuid import UUID

from packaging.utils import InvalidName, canonicalize_name, canonicalize_version
from packaging.version import InvalidVersion, Version

_NPM = re.compile(r"[a-z0-9][a-z0-9._-]{0,126}", re.ASCII)


def public_version(value: str) -> Version:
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
        if not _NPM.fullmatch(name) or (
            namespace is not None
            and (not namespace.startswith("@") or not _NPM.fullmatch(namespace[1:]))
        ):
            raise ValueError("invalid npm package name or scope")
        path = name if namespace is None else f"{quote(namespace, safe='')}/{name}"
        return f"pkg:npm/{path}"
    raise ValueError("unsupported package identity ecosystem")


def canonical_purl(value: str) -> str:
    """Parse the unversioned public-registry PyPI/npm profile."""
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
    package = canonical_purl(package)
    if package.startswith("pkg:pypi/"):
        normalized = canonicalize_version(str(public_version(version)))
    elif re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,127}", version, re.ASCII):
        normalized = version
    else:
        raise ValueError("invalid opaque npm release identity")
    return f"{package}@{quote(normalized, safe='')}"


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
    from json import dumps

    data = dumps(identity, ensure_ascii=False, separators=(",", ":")).encode()
    return f"d001:{kind}:{sha256(data).hexdigest()}"


def alias_membership(
    identifier: str,
    reviewed_groups: tuple[frozenset[str], ...],
) -> frozenset[str]:
    """Only an explicit reviewed group permits shared vulnerability identity."""

    def validate(value: str) -> None:
        authority, separator, spelling = value.partition(":")
        if not separator or authority not in {"cve", "ghsa", "osv"}:
            raise ValueError("alias groups cannot merge different entity kinds")
        if external_identifier(authority, spelling) != value:
            raise ValueError("aliases require canonical source identifiers")

    validate(identifier)
    matches = tuple(group for group in reviewed_groups if identifier in group)
    if len(matches) > 1 or any(
        sum(member in group for group in reviewed_groups) > 1
        for member in (matches[0] if matches else ())
    ):
        raise ValueError("overlapping alias groups require review")
    membership = matches[0] if matches else frozenset({identifier})
    for member in membership:
        validate(member)
    return membership

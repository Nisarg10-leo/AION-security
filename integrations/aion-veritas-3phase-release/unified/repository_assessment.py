"""Build a source-pinned repository SBOM/CBOM assessment and graph payload.

The P2 manifest parser supplies software dependency occurrences and edges. CBOM
fields are separately allowlisted because CycloneDX can carry key material.
Only exact supported package versions are sent to OSV. The local model receives
software assessment evidence only; it never receives cryptographic material.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import ssl
import stat
import subprocess
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from pathlib import PurePosixPath
from uuid import uuid4

import certifi
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from rdflib import RDF, Graph, Namespace, URIRef

GITHUB_API = "https://api.github.com"
OSV_QUERY = "https://api.osv.dev/v1/query"
OSV_QUERY_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_RECORD = "https://api.osv.dev/v1/vulns/"
MAX_MANIFEST = 12_000_000
MAX_TREE = 12_000_000
MAX_ARCHIVE_BYTES = 60_000_000
MAX_ARCHIVE_UNCOMPRESSED = 180_000_000
MAX_ARCHIVE_FILES = 100_000
MAX_MANIFESTS = 50
MAX_OCCURRENCES = 25_000
MAX_UNIQUE_RELEASES = 600
MAX_ADVISORIES = 500
SUPPORTED = "requirements*.txt, pyproject.toml, poetry.lock, uv.lock, Pipfile.lock, package.json, package-lock.json, yarn.lock, pnpm-lock.yaml, SPDX JSON, and CycloneDX JSON SBOM/CBOM files"
_SAFE_OSV_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,127}\Z")
MAX_SOURCE_FILES = 80
MAX_SOURCE_FILE_BYTES = 256_000
MAX_SOURCE_TOTAL_BYTES = 8_000_000
MAX_SOURCE_SIGNALS = 200

_SOURCE_EXTENSIONS = {
    ".py": "Python", ".pyi": "Python", ".js": "JavaScript", ".mjs": "JavaScript",
    ".cjs": "JavaScript", ".jsx": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript",
    ".vue": "Vue", ".svelte": "Svelte", ".go": "Go", ".rs": "Rust", ".java": "Java",
    ".kt": "Kotlin", ".kts": "Kotlin", ".scala": "Scala", ".sc": "Scala", ".rb": "Ruby",
    ".php": "PHP", ".phtml": "PHP", ".cs": "C#", ".fs": "F#", ".fsx": "F#",
    ".c": "C", ".h": "C/C++", ".cc": "C++", ".cpp": "C++", ".cxx": "C++",
    ".hpp": "C++", ".hh": "C++", ".swift": "Swift", ".m": "Objective-C", ".mm": "Objective-C++",
    ".dart": "Dart", ".sol": "Solidity", ".vy": "Vyper", ".move": "Move", ".cairo": "Cairo",
    ".rego": "Rego", ".bicep": "Bicep", ".tfvars": "Terraform variables", ".jsonnet": "Jsonnet",
    ".ipynb": "Jupyter notebook", ".proto": "Protocol Buffers", ".graphql": "GraphQL", ".gql": "GraphQL",
    ".prisma": "Prisma", ".kotlin": "Kotlin", ".ex": "Elixir", ".exs": "Elixir", ".erl": "Erlang", ".hrl": "Erlang",
    ".hs": "Haskell", ".lhs": "Haskell", ".clj": "Clojure", ".cljs": "ClojureScript",
    ".cljc": "Clojure", ".lua": "Lua", ".pl": "Perl", ".pm": "Perl", ".r": "R",
    ".jl": "Julia", ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell",
    ".ps1": "PowerShell", ".psm1": "PowerShell", ".sql": "SQL", ".tf": "Terraform",
    ".hcl": "HCL", ".yaml": "YAML/config", ".yml": "YAML/config", ".toml": "TOML/config",
    ".ini": "INI/config", ".cfg": "INI/config", ".xml": "XML/config", ".json": "JSON/config",
    ".gradle": "Gradle", ".properties": "Java properties", ".html": "HTML", ".htm": "HTML",
    ".css": "CSS", ".scss": "CSS", ".less": "CSS", ".md": "Markdown/config",
}
_SOURCE_EXCLUDED_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "dist", "build", "target", "coverage", ".next", "__pycache__", ".tox"}
_SOURCE_RULES = (
    ("private-key-marker", "Potential embedded private-key material", "Inspect the file and rotate or remove any real private key. The matched content is not retained.", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", re.IGNORECASE)),
    ("hardcoded-credential", "Possible hard-coded credential or token", "Confirm whether this is a live credential or token. If it is, revoke it and load secrets from an approved secret store. The matched value is not retained.", re.compile(r"""(?i)(?:(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|secret)\s*[:=]\s*['"]([^'"]{12,})['"]|\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{12,}|sk-(?:proj-|live-)?[A-Za-z0-9]{20,})\b)""")),
    ("disabled-tls-verification", "TLS certificate verification appears disabled", "Review the connection's trust configuration and restore certificate verification where this is not an intentional test fixture.", re.compile(r"(?i)(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|CERT_NONE|_create_unverified_context)")),
    ("shell-command-boundary", "Shell command execution requires input review", "Trace whether untrusted input can reach this process execution call; prefer argument arrays and explicit validation.", re.compile(r"(?i)(?:subprocess\.(?:run|Popen|call|check_output)\s*\([^\n]*shell\s*=\s*True|os\.system\s*\(|child_process\.(?:exec|execSync)\s*\(|Runtime\.getRuntime\(\)\.exec\s*\()")),
    ("dynamic-evaluation", "Dynamic code evaluation requires input review", "Check whether untrusted data can reach this evaluation call; this signal alone does not establish a vulnerability.", re.compile(r"(?i)(?:\beval\s*\(|new\s+Function\s*\(|php\s*:\s*eval)")),
    ("unsafe-deserialization", "Unsafe deserialization or YAML loader pattern", "Replace untrusted pickle/marshal/yaml.load calls with safe parsers (such as json or yaml.safe_load).", re.compile(r"(?i)(?:\b(?:pickle|cPickle|marshal)\.loads?\s*\(|yaml\.load\s*\([^)\n]*(?!SafeLoader)[^)\n]*\))")),
    ("dom-xss-sink", "Unsanitized HTML or DOM injection sink", "Verify that rendered markup is strictly sanitized or encoded before assigning to DOM HTML sinks.", re.compile(r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\()")),
    ("sql-string-formatting", "Dynamic SQL string construction requires review", "Prefer parameterized queries over string interpolation or concatenation in SQL statements.", re.compile(r"""(?i)(?:f['"]|\$\{[^}]+\}|['"]\s*\+\s*\w+)\s*[^;\n]{0,40}\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b|\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^\n]*(?:\$\{[^}]+\}|['"]\s*\+\s*[A-Za-z_]\w*|\{[^}]+\})""")),
    ("weak-cryptography", "Legacy cryptographic primitive detected", "Confirm whether MD5, SHA-1, DES, or ECB mode is used for security-sensitive hashing/encryption rather than a non-security checksum.", re.compile(r"(?i)(?:hashlib\.(?:md5|sha1)\s*\(|createHash\s*\(\s*['\"](?:md5|sha1)['\"]|Cipher\.getInstance\s*\(\s*['\"](?:DES|AES/ECB|RC4)|AES\.MODE_ECB)")),
    ("insecure-transport", "Unencrypted HTTP URL in source or configuration", "Verify whether TLS (https://) should be enforced for this external endpoint instead of plaintext http://.", re.compile(r"""(?i)http://(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|example\.com|www\.w3\.org|schemas\.|purl\.org|json-schema\.org|spdx\.org))[A-Za-z0-9.-]+\.[A-Za-z]{2,}""")),
)
_SIGNAL_CATEGORIES = {
    "private-key-marker": "Secrets",
    "hardcoded-credential": "Secrets",
    "disabled-tls-verification": "Transport",
    "insecure-transport": "Transport",
    "shell-command-boundary": "Execution",
    "dynamic-evaluation": "Execution",
    "unsafe-deserialization": "Deserialization",
    "dom-xss-sink": "Injection",
    "sql-string-formatting": "Injection",
    "weak-cryptography": "Cryptography",
}

_P2_SOURCE = str(__import__("pathlib").Path(__file__).resolve().parents[1] / "contributions/p2")
if _P2_SOURCE not in sys.path:
    sys.path.insert(0, _P2_SOURCE)
from src.normalization.d001_identity import package_purl, public_version, version_purl
from src.parsers.repo_manifest_parser import (
    ParsedOccurrence,
    ParsedRepositorySnapshot,
    parse_cyclonedx_sbom,
    parse_package_lock_json,
    parse_requirements_txt,
    parse_spdx_sbom,
)


class AssessmentError(ValueError):
    """A user-facing failure in repository retrieval or manifest parsing."""


class GitHubAPIUnavailable(AssessmentError):
    """A public-repository API failure that can use the archive fallback."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _ArchiveRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).hostname not in {"github.com", "codeload.github.com"}:
            raise AssessmentError("GitHub redirected the archive request to an unexpected host.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _request_json(url, *, payload=None, headers=None, limit=MAX_TREE, timeout=12):
    body = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(
        url,
        data=body,
        headers={"Accept": "application/json", "User-Agent": "AION-VERITAS-local"}
        | (headers or {}),
        method="GET" if body is None else "POST",
    )
    try:
        tls = urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=certifi.where()))
        with urllib.request.build_opener(_NoRedirect, tls).open(request, timeout=timeout) as response:
            raw = response.read(limit + 1)
    except urllib.error.HTTPError as exc:
        if "api.github.com" in url and exc.code == 404:
            raise AssessmentError("GitHub could not read this repository. It may be private or the URL may be incorrect.") from exc
        if "api.github.com" in url and exc.code in {403, 429}:
            raise GitHubAPIUnavailable("GitHub REST API is throttling or denying this read; AION will try a commit-pinned public archive instead.") from exc
        raise AssessmentError(f"The source returned HTTP {exc.code} while retrieving assessment data.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AssessmentError("Could not reach the public source. Check the network and try again.") from exc
    if len(raw) > limit:
        raise AssessmentError("The source response is larger than this assessment accepts.")
    try:
        return json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AssessmentError("The source returned unreadable JSON.") from exc


def _parse_github_url(value):
    if not isinstance(value, str) or len(value) > 500:
        raise AssessmentError("Enter a public GitHub repository URL.")
    candidate = value.strip()
    if candidate.startswith("http://"):
        candidate = "https://" + candidate[len("http://"):]
    elif re.match(r"^(?:www\.)?github\.com/", candidate, re.IGNORECASE):
        candidate = "https://" + candidate
    parsed = urllib.parse.urlsplit(candidate)
    host = (parsed.hostname or "").lower()
    if host == "www.github.com":
        host = "github.com"
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if (
        parsed.scheme != "https" or host != "github.com" or parsed.port
        or parsed.username or parsed.password or parsed.query or parsed.fragment
        or len(parts) < 2
    ):
        raise AssessmentError("Use a repository URL like https://github.com/owner/project.")
    if len(parts) > 2:
        raise AssessmentError("Use the root repository URL like https://github.com/owner/project (without /tree/ or subpaths).")
    owner, repo = parts
    repo = repo.removesuffix(".git")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", owner) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", repo):
        raise AssessmentError("The GitHub owner or repository name is not valid.")
    return owner, repo


def _github_api_repository(owner, repo):
    base = f"{GITHUB_API}/repos/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(repo, safe='')}"
    api_headers = {"X-GitHub-Api-Version": "2022-11-28"}
    if os.environ.get("GITHUB_TOKEN"):
        api_headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    meta = _request_json(base, limit=256_000, headers=api_headers)
    if not isinstance(meta, dict):
        raise AssessmentError("GitHub returned invalid repository metadata.")
    if meta.get("private") is not False:
        raise AssessmentError("This assessment reads public GitHub repositories only.")
    branch = meta.get("default_branch")
    if not isinstance(branch, str) or not branch:
        raise AssessmentError("GitHub did not provide a default branch for this repository.")
    branch_data = _request_json(base + "/branches/" + urllib.parse.quote(branch, safe=""), limit=256_000, headers=api_headers)
    if not isinstance(branch_data, dict):
        raise AssessmentError("GitHub returned invalid branch metadata.")
    commit_data = branch_data.get("commit", {})
    commit = commit_data.get("sha")
    tree_sha = commit_data.get("commit", {}).get("tree", {}).get("sha")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise AssessmentError("GitHub did not provide a stable commit ID.")
    if not isinstance(tree_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", tree_sha):
        raise AssessmentError("GitHub did not provide a root tree ID for this commit.")
    tree = _request_json(base + "/git/trees/" + tree_sha + "?recursive=1", limit=MAX_TREE, headers=api_headers)
    if not isinstance(tree, dict) or not isinstance(tree.get("tree"), list):
        raise AssessmentError("GitHub returned an invalid repository tree.")
    if tree.get("truncated"):
        raise GitHubAPIUnavailable("The repository tree exceeded GitHub REST tree limits; trying commit-pinned archive instead.")
    return base, meta, branch, commit, tree


def _github_repository(owner, repo):
    """Fetch a public repository tree via commit-pinned archive first (no API rate limit), or authenticated REST API."""
    if os.environ.get("GITHUB_TOKEN"):
        try:
            return _github_api_repository(owner, repo)
        except GitHubAPIUnavailable:
            return _github_archive_repository(owner, repo)
    try:
        return _github_archive_repository(owner, repo)
    except AssessmentError as archive_exc:
        if "download limit" in str(archive_exc) or "processing limit" in str(archive_exc):
            return _github_api_repository(owner, repo)
        raise


def _git_blob_sha(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def _github_archive_repository(owner, repo):
    """Resolve a public HEAD using Git's read protocol and fetch its pinned ZIP archive."""
    remote = f"https://github.com/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(repo, safe='')}.git"
    environment = os.environ.copy()
    environment.update({
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    })
    try:
        resolved = subprocess.run(
            ["git", "-c", "credential.helper=", "ls-remote", "--symref", remote, "HEAD"],
            check=False, capture_output=True, text=True, timeout=20, env=environment,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AssessmentError("Could not resolve the public repository commit through Git's read-only protocol.") from exc
    if resolved.returncode != 0:
        raise AssessmentError("GitHub's public repository ref could not be resolved. Check that the repository is public and the URL is correct.")
    branch_match = re.search(r"^ref: refs/heads/([^\t\r\n]+)\tHEAD$", resolved.stdout, re.MULTILINE)
    commit_match = re.search(r"^([0-9a-f]{40})\tHEAD$", resolved.stdout, re.MULTILINE)
    if not commit_match:
        raise AssessmentError("GitHub did not return an immutable commit for the repository's default branch (the repository may be empty).")
    commit = commit_match.group(1)
    branch = branch_match.group(1) if branch_match else "HEAD"

    archive_url = f"https://github.com/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(repo, safe='')}/archive/{commit}.zip"
    request = urllib.request.Request(
        archive_url,
        headers={"Accept": "application/zip", "User-Agent": "AION-VERITAS-local"},
    )
    try:
        tls = urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=certifi.where()))
        opener = urllib.request.build_opener(_ArchiveRedirect(), tls)
        with opener.open(request, timeout=30) as response:
            if urllib.parse.urlsplit(response.geturl()).hostname not in {"github.com", "codeload.github.com"}:
                raise AssessmentError("GitHub returned an archive from an unexpected host.")
            archive_bytes = response.read(MAX_ARCHIVE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise AssessmentError(f"GitHub's public source archive returned HTTP {exc.code}.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AssessmentError("Could not download the public GitHub source archive.") from exc
    if len(archive_bytes) > MAX_ARCHIVE_BYTES:
        raise AssessmentError("The public source archive exceeds AION's 60 MB download limit.")
    archive_sha = hashlib.sha256(archive_bytes).hexdigest()

    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
            infos = [info for info in archive.infolist() if not info.is_dir()]
            if not infos or len(infos) > MAX_ARCHIVE_FILES:
                raise AssessmentError("The public source archive is empty or has too many files for this bounded assessment.")
            total_uncompressed = sum(info.file_size for info in infos)
            if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED:
                raise AssessmentError("The public source archive expands beyond AION's 180 MB processing limit.")
            roots = {PurePosixPath(info.filename).parts[0] for info in infos if PurePosixPath(info.filename).parts}
            if len(roots) != 1:
                raise AssessmentError("The public source archive has an unexpected directory structure.")
            root_prefix = next(iter(roots))
            entries, seen_paths, path_bytes = [], set(), 0
            for info in infos:
                filename = info.filename
                if "\\" in filename or filename.startswith("/"):
                    raise AssessmentError("The public source archive contains an unsafe file path.")
                parts = PurePosixPath(filename).parts
                if not parts or parts[0] != root_prefix or any(part in {".", ".."} for part in parts):
                    raise AssessmentError("The public source archive contains an unsafe file path.")
                if len(parts) < 2:
                    continue
                relative_path = "/".join(parts[1:])
                if not relative_path or relative_path in seen_paths:
                    raise AssessmentError("The public source archive contains duplicate or invalid file paths.")
                seen_paths.add(relative_path)
                path_bytes += len(relative_path.encode("utf-8"))
                if path_bytes > MAX_TREE:
                    raise AssessmentError("The public repository file index is too large for this bounded assessment.")
                mode = (info.external_attr >> 16) & 0o170000
                if mode == stat.S_IFLNK:
                    continue
                entries.append({
                    "path": relative_path, "type": "blob", "size": info.file_size, "sha": "",
                    "archive_path": filename, "archive_bytes": archive_bytes,
                })
    except zipfile.BadZipFile as exc:
        raise AssessmentError("GitHub returned an invalid public source archive.") from exc

    meta = {"full_name": f"{owner}/{repo}", "private": False}
    tree = {"sha": "", "truncated": False, "tree": entries, "archive_sha256": archive_sha, "source_mode": "git_archive"}
    return archive_url, meta, branch, commit, tree


def _read_archive_entry(entry, limit):
    archive_bytes, archive_path = entry.get("archive_bytes"), entry.get("archive_path")
    if not isinstance(archive_bytes, bytes) or not isinstance(archive_path, str):
        raise AssessmentError("The source archive entry is invalid.")
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
            info = archive.getinfo(archive_path)
            if info.file_size > limit:
                raise AssessmentError(f"{entry.get('path', 'Source file')} exceeds the file size limit.")
            raw = archive.read(info)
    except (zipfile.BadZipFile, KeyError, OSError, RuntimeError) as exc:
        raise AssessmentError(f"Could not read {entry.get('path', 'source file')} from the public archive.") from exc
    if len(raw) != entry.get("size"):
        raise AssessmentError("Archive file size did not match the indexed repository snapshot.")
    actual_sha = _git_blob_sha(raw)
    expected_sha = entry.get("sha")
    if expected_sha and actual_sha != expected_sha:
        raise AssessmentError("Archive file content did not match its indexed Git object ID.")
    entry["sha"] = actual_sha
    return raw


def _is_manifest_name(name):
    lower = name.lower()
    return bool(
        re.fullmatch(r"requirements(?:[-_.][a-z0-9_.-]+)?\.txt", lower)
        or lower in {
            "package-lock.json",
            "package.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "pyproject.toml",
            "poetry.lock",
            "uv.lock",
            "pipfile.lock",
            "bom.json",
            "sbom.json",
            "cyclonedx.json",
            "spdx.json",
        }
        or lower.endswith((".spdx.json", ".cdx.json", "-sbom.json"))
    )


def _supported_manifests(tree):
    candidates, root_names = [], []
    excluded = {".git", "node_modules", "vendor", ".venv", "venv", "dist", "build", "target"}
    for item in tree.get("tree", []):
        path = item.get("path", "")
        if not isinstance(path, str) or item.get("type") != "blob":
            continue
        parts = PurePosixPath(path).parts
        if any(part.lower() in excluded for part in parts[:-1]):
            continue
        if len(parts) == 1:
            root_names.append(parts[0])
        if _is_manifest_name(parts[-1]):
            candidates.append(item)
    js_lock_dirs = {
        str(PurePosixPath(item["path"]).parent)
        for item in candidates
        if PurePosixPath(item["path"]).name.lower() in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}
    }
    py_lock_dirs = {
        str(PurePosixPath(item["path"]).parent)
        for item in candidates
        if PurePosixPath(item["path"]).name.lower() in {"poetry.lock", "uv.lock"}
    }
    manifests = []
    for item in candidates:
        p = PurePosixPath(item["path"])
        name_l = p.name.lower()
        parent = str(p.parent)
        if name_l == "package.json" and parent in js_lock_dirs:
            continue
        if name_l == "pyproject.toml" and parent in py_lock_dirs:
            continue
        manifests.append(item)
    manifests.sort(key=lambda row: (len(PurePosixPath(row["path"]).parts), row["path"].lower()))
    if len(manifests) > MAX_MANIFESTS:
        manifests = manifests[:MAX_MANIFESTS]
    return manifests, sorted(root_names, key=str.lower)


def _source_language(path):
    name = PurePosixPath(path).name.lower()
    if name.startswith("dockerfile"):
        return "Dockerfile"
    if name in {"makefile", "gnumakefile"}:
        return "Makefile"
    if name in {"go.mod", "go.sum"}:
        return "Go"
    if name in {"cargo.toml", "cargo.lock"}:
        return "Rust"
    if name in {"gemfile", "gemfile.lock", "rakefile"}:
        return "Ruby"
    if name in {"pom.xml", "build.gradle", "build.gradle.kts"}:
        return "Java build/config"
    if name in {"package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock"}:
        return "JavaScript build/config"
    if name in {"pyproject.toml", "pipfile", "pipfile.lock", "poetry.lock"}:
        return "Python build/config"
    if name in {"composer.json", "composer.lock"}:
        return "PHP build/config"
    if name in {"packages.lock.json", "packages.config"}:
        return ".NET build/config"
    if name == ".env" or name.startswith(".env."):
        return "Environment config"
    return _SOURCE_EXTENSIONS.get(PurePosixPath(name).suffix)


_LOW_PRIORITY_EXTS = {".md", ".html", ".htm", ".css", ".scss", ".less", ".ipynb"}
_HIGH_PRIORITY_DIRS = {"src", "app", "server", "api", "lib", "backend", "routes", "controllers", "auth", "core", "services", "cmd", "pkg", "internal"}


def _source_priority(path):
    p = PurePosixPath(path)
    parts_lower = [part.lower() for part in p.parts]
    name_lower = p.name.lower()
    suffix = p.suffix.lower()
    is_test = any("test" in part or "__tests__" in part or "spec" in part for part in parts_lower)
    if name_lower.startswith(("dockerfile", ".env")) or suffix in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".kt", ".rb", ".php", ".cs", ".tf", ".sol"}:
        if any(part in _HIGH_PRIORITY_DIRS for part in parts_lower[:-1]) and not is_test:
            return 0
        if not is_test:
            return 1
        return 3
    if suffix in _LOW_PRIORITY_EXTS or is_test:
        return 4
    return 2


def _source_candidates(tree, commit_sha):
    candidates, languages = [], {}
    for item in tree.get("tree", []):
        path = item.get("path", "")
        if not isinstance(path, str) or item.get("type") != "blob":
            continue
        parts = PurePosixPath(path).parts
        if not parts or any(part.lower() in _SOURCE_EXCLUDED_DIRS for part in parts[:-1]):
            continue
        language = _source_language(path)
        if not language or _is_manifest_name(parts[-1]):
            continue
        languages[language] = languages.get(language, 0) + 1
        candidates.append({**item, "language": language})
    candidates.sort(key=lambda row: (_source_priority(row["path"]), hashlib.sha256(f"{commit_sha}\0{row['path']}".encode()).digest()))
    return candidates, dict(sorted(languages.items(), key=lambda row: row[0].casefold()))


def _read_blob(base, entry):
    if "archive_bytes" in entry and "archive_path" in entry:
        return _read_archive_entry(entry, MAX_MANIFEST)
    size, sha = entry.get("size"), entry.get("sha", "")
    if type(size) is not int or not 0 <= size <= MAX_MANIFEST or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise AssessmentError(f"Manifest {entry.get('path', '')} exceeds the size limit or has an invalid Git object ID.")
    data = _request_json(base + "/git/blobs/" + sha, limit=MAX_MANIFEST * 2, headers={"X-GitHub-Api-Version": "2022-11-28"})
    if data.get("encoding") != "base64" or not isinstance(data.get("content"), str):
        raise AssessmentError(f"GitHub did not return readable contents for {entry['path']}.")
    try:
        raw = base64.b64decode(re.sub(r"\s+", "", data["content"]), validate=True)
    except (ValueError, TypeError) as exc:
        raise AssessmentError(f"GitHub returned invalid contents for {entry['path']}.") from exc
    if len(raw) > MAX_MANIFEST:
        raise AssessmentError(f"Manifest {entry['path']} exceeds the size limit.")
    return raw


def _read_source(owner, repo, commit_sha, entry):
    if "archive_bytes" in entry and "archive_path" in entry:
        return _read_archive_entry(entry, MAX_SOURCE_FILE_BYTES)
    size, expected_sha = entry.get("size"), entry.get("sha", "")
    if type(size) is not int or not 0 <= size <= MAX_SOURCE_FILE_BYTES or not re.fullmatch(r"[0-9a-f]{40}", expected_sha):
        raise AssessmentError("Source file is outside the per-file assessment limit.")
    path = urllib.parse.quote(entry["path"], safe="/")
    url = f"https://raw.githubusercontent.com/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(repo, safe='')}/{commit_sha}/{path}"
    request = urllib.request.Request(url, headers={"Accept": "application/octet-stream", "User-Agent": "AION-VERITAS-local"})
    try:
        tls = urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=certifi.where()))
        with urllib.request.build_opener(_NoRedirect, tls).open(request, timeout=12) as response:
            final_host = urllib.parse.urlsplit(response.geturl()).hostname
            if final_host != "raw.githubusercontent.com":
                raise AssessmentError("GitHub returned a source location outside the expected host.")
            raw = response.read(MAX_SOURCE_FILE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise AssessmentError(f"Source file returned HTTP {exc.code}.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AssessmentError("Could not read this source file.") from exc
    if len(raw) > MAX_SOURCE_FILE_BYTES:
        raise AssessmentError("Source file is outside the per-file assessment limit.")
    git_sha = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    if git_sha != expected_sha:
        raise AssessmentError("Source content did not match the repository commit snapshot.")
    return raw


def _inspect_source_file(entry, raw, signal_limit):
    try:
        content = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None, [], 0
    if "\0" in content:
        return None, [], 0
    path, language = entry["path"], entry["language"]
    file_id = _stable_id("source-file", entry["commit"] + "\0" + path + "\0" + hashlib.sha256(raw).hexdigest())
    metadata = {
        "id": file_id, "path": path, "language": language, "git_blob_sha": entry["sha"],
        "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw), "line_count": len(content.splitlines()),
    }
    signals, omitted = [], 0
    for line_number, line in enumerate(content.splitlines(), 1):
        for rule_id, title, rationale, pattern in _SOURCE_RULES:
            match = pattern.search(line)
            if not match:
                continue
            if rule_id == "hardcoded-credential":
                raw_val = match.group(1) if match.lastindex and match.group(1) is not None else (match.group(2) if match.lastindex and match.lastindex >= 2 else "")
                value = (raw_val or "").strip().casefold()
                if value and re.fullmatch(r"(?:change.?me|example|placeholder|dummy|test|your.?[^ ]+|<[^>]+>)(?:[-_0-9a-z]*)", value):
                    continue
            signal_id = _stable_id("source-signal", f"{entry['commit']}\0{path}\0{rule_id}\0{line_number}")
            signal = {
                "id": signal_id, "source_file_id": file_id, "path": path, "line_number": line_number,
                "rule_id": rule_id, "category": _SIGNAL_CATEGORIES.get(rule_id, "Review"),
                "title": title, "rationale": rationale, "severity": "REVIEW",
            }
            if len(signals) < signal_limit:
                signals.append(signal)
            else:
                omitted += 1
    return metadata, signals, omitted


def _manifest_format(path, doc=None):
    lower = path.lower()
    name = PurePosixPath(lower).name
    if lower.endswith(".txt"):
        return "requirements.txt"
    if name == "package-lock.json":
        return "package-lock.json"
    if name == "package.json":
        return "package.json"
    if name == "yarn.lock":
        return "yarn.lock"
    if name == "pnpm-lock.yaml":
        return "pnpm-lock.yaml"
    if name == "pyproject.toml":
        return "pyproject.toml"
    if name in {"poetry.lock", "uv.lock"}:
        return name
    if name == "pipfile.lock":
        return "Pipfile.lock"
    if isinstance(doc, dict) and doc.get("bomFormat") == "CycloneDX":
        return "cyclonedx-json"
    if isinstance(doc, dict) and (doc.get("spdxVersion") or "packages" in doc and "SPDXID" in doc):
        return "spdx-json"
    raise AssessmentError(f"{path} is named like a supported manifest but is not a recognized manifest, lockfile, SPDX, or CycloneDX document.")


def _stable_id(kind, value):
    return f"urn:aion:{kind}:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


_ALGORITHM_FIELDS = (
    "algorithmFamily", "primitive", "parameterSetIdentifier", "ellipticCurve", "mode",
    "padding", "cryptoFunctions", "classicalSecurityLevel", "nistQuantumSecurityLevel",
    "executionEnvironment", "implementationPlatform", "certificationLevel",
)
_PROTOCOL_FIELDS = (
    "type", "version", "cryptoFunctions", "cipherSuites", "ikev2TransformTypes",
    "ikev2TransformTypesDetailed", "securityRequirements",
)
_MATERIAL_FIELDS = ("type", "state", "size", "format", "creationDate", "activationDate", "expirationDate")
_CERTIFICATE_FIELDS = ("notValidBefore", "notValidAfter", "certificateFormat", "certificateExtension")
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._+:/()\-]{0,159}$")
_MATERIAL_LIKE = re.compile(r"(?:[A-Fa-f0-9]{64,}|[A-Za-z0-9+/]{64,}={0,2})\Z")


def _safe_metadata_string(value, *, limit=160):
    return (
        isinstance(value, str)
        and len(value) <= limit
        and bool(_SAFE_NAME.fullmatch(value))
        and not value.lstrip().startswith("-----BEGIN")
        and not _MATERIAL_LIKE.fullmatch(value)
    )


def _copy_safe_fields(source, names):
    if not isinstance(source, dict):
        return {}
    result = {}
    for name in names:
        value = source.get(name)
        if value is None or isinstance(value, (dict, bytes)):
            continue
        if isinstance(value, (str, int, float, bool)):
            if isinstance(value, str) and not _safe_metadata_string(value):
                continue
            result[name] = value
        elif isinstance(value, list):
            safe = [str(item) for item in value if isinstance(item, (str, int, float, bool)) and (not isinstance(item, str) or _safe_metadata_string(item))]
            if safe:
                result[name] = safe[:100]
    return result


def _crypto_inventory(doc, manifest_path, content_sha):
    """Return sanitized CBOM assets and a count of source fields intentionally omitted."""
    assets, ref_ids, redacted = [], {}, 0
    components = [row for row in doc.get("components") or [] if isinstance(row, dict)]
    components_by_ref = {
        str(row.get("bom-ref") or row.get("purl") or row.get("name") or ""): row
        for row in components
    }
    for index, component in enumerate(components):
        if component.get("type") != "cryptographic-asset":
            continue
        crypto = component.get("cryptoProperties")
        if not isinstance(crypto, dict):
            redacted += 1
            continue
        asset_type = str(crypto.get("assetType") or "unknown")
        if asset_type not in {"algorithm", "certificate", "protocol", "related-crypto-material"}:
            asset_type = "unknown"
            redacted += 1
        blocks = {
            "algorithm": ("algorithmProperties", _ALGORITHM_FIELDS),
            "protocol": ("protocolProperties", _PROTOCOL_FIELDS),
            "certificate": ("certificateProperties", _CERTIFICATE_FIELDS),
            "related-crypto-material": ("relatedCryptoMaterialProperties", _MATERIAL_FIELDS),
        }
        properties = {}
        block_name, allowed = blocks.get(asset_type, ("", ()))
        if block_name:
            properties = _copy_safe_fields(crypto.get(block_name), allowed)
            raw = crypto.get(block_name)
            if isinstance(raw, dict):
                redacted += max(0, len(raw) - len(properties))
        else:
            redacted += 1
        raw_ref = str(component.get("bom-ref") or f"{manifest_path}#{index}")
        ref_id = _stable_id("crypto-ref", content_sha + "\0" + raw_ref)
        ref_ids[raw_ref] = ref_id
        raw_name = component.get("name")
        name = raw_name if asset_type in {"algorithm", "protocol"} and _safe_metadata_string(raw_name) else asset_type.replace("-", " ").title()
        if isinstance(raw_name, str) and name != raw_name[:160]:
            redacted += 1
        # Never retain raw CBOM component fields, IDs, values, certificate subjects, or key bytes.
        assets.append({
            "id": ref_id,
            "label": name,
            "asset_type": asset_type,
            "properties": properties,
            "manifest": manifest_path,
            "bom_ref": raw_ref,
            "relationships": [],
        })
    # Keep links between sanitized crypto components without exposing their source identifiers.
    for asset in assets:
        ref = asset.pop("bom_ref")
        component = components_by_ref.get(ref)
        cp = component.get("cryptoProperties", {}) if isinstance(component, dict) else {}
        block = cp.get("relatedCryptoMaterialProperties", {}) if isinstance(cp, dict) else {}
        for rel in block.get("relatedCryptographicAssets", []) if isinstance(block, dict) else []:
            target = rel.get("ref") if isinstance(rel, dict) else None
            if isinstance(target, str) and target in ref_ids:
                asset["relationships"].append(ref_ids[target])
            redacted += 1
    return assets, redacted


def _exact_npm_version(spec):
    if not isinstance(spec, str):
        return None
    cleaned = spec.strip()
    match = re.fullmatch(r"(?:=\s*)?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)", cleaned)
    return match.group(1) if match else None


def _parse_package_json(content, *, repo_url, snapshot_id, locator):
    doc = json.loads(content)
    occurrences, warnings = [], []
    has_ranges = False
    for section, is_direct in (("dependencies", True), ("devDependencies", True), ("optionalDependencies", True), ("peerDependencies", False)):
        deps = doc.get(section)
        if not isinstance(deps, dict):
            continue
        for name, raw_spec in deps.items():
            if not isinstance(name, str) or not isinstance(raw_spec, str):
                continue
            exact = _exact_npm_version(raw_spec)
            try:
                pkg_p = package_purl("npm", name)
            except ValueError as err:
                occurrences.append(ParsedOccurrence(
                    occurrence_key=f"{locator}:{section}:{name}", raw_name=name, ecosystem="npm",
                    version_text=raw_spec, canonical_package_purl=None, canonical_version_purl=None,
                    is_direct=is_direct, resolution_status="UNSUPPORTED_ECOSYSTEM", unresolved_reason=str(err),
                    raw_line_or_key=f"{name}@{raw_spec}",
                ))
                continue
            if exact:
                try:
                    ver_p = version_purl(pkg_p, exact)
                    occurrences.append(ParsedOccurrence(
                        occurrence_key=f"{locator}:{section}:{name}", raw_name=name, ecosystem="npm",
                        version_text=exact, canonical_package_purl=pkg_p, canonical_version_purl=ver_p,
                        is_direct=is_direct, resolution_status="RESOLVED", unresolved_reason=None,
                        raw_line_or_key=f"{name}@{raw_spec}",
                    ))
                    continue
                except ValueError:
                    pass
            has_ranges = True
            occurrences.append(ParsedOccurrence(
                occurrence_key=f"{locator}:{section}:{name}", raw_name=name, ecosystem="npm",
                version_text=raw_spec, canonical_package_purl=pkg_p, canonical_version_purl=None,
                is_direct=is_direct, resolution_status="UNRESOLVED_VERSION",
                unresolved_reason="range_specifier_requires_lockfile",
                raw_line_or_key=f"{name}@{raw_spec}",
            ))
    if has_ranges:
        warnings.append("package.json contains version ranges; commit package-lock.json, yarn.lock, or pnpm-lock.yaml for exact OSV queries.")
    return ParsedRepositorySnapshot(
        repo_url=repo_url, snapshot_id=snapshot_id, manifest_format="package.json",
        locator=locator, raw_content=content,
        content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        occurrences=occurrences, warnings=warnings,
    )


def _parse_pyproject_toml(content, *, repo_url, snapshot_id, locator):
    try:
        doc = tomllib.loads(content)
    except tomllib.TOMLDecodeError as exc:
        raise AssessmentError(f"Could not parse {locator} as TOML.") from exc
    occurrences, warnings = [], []
    has_ranges = False

    def add_pep508(dep_str, key_prefix, is_direct):
        nonlocal has_ranges
        if not isinstance(dep_str, str) or not dep_str.strip():
            return
        try:
            req = Requirement(dep_str.strip())
        except InvalidRequirement:
            warnings.append(f"unparseable_requirement:{dep_str[:80]}")
            return
        exact_ver = None
        if req.marker is None and not req.url:
            for spec in req.specifier:
                if spec.operator in {"==", "==="} and "*" not in spec.version:
                    exact_ver = spec.version
                    break
        try:
            pkg_p = package_purl("PyPI", req.name)
        except ValueError as err:
            occurrences.append(ParsedOccurrence(
                occurrence_key=f"{locator}:{key_prefix}:{req.name}", raw_name=req.name, ecosystem="PyPI",
                version_text=str(req.specifier) or None, canonical_package_purl=None, canonical_version_purl=None,
                is_direct=is_direct, resolution_status="UNSUPPORTED_ECOSYSTEM", unresolved_reason=str(err),
                raw_line_or_key=dep_str.strip(),
            ))
            return
        if exact_ver:
            try:
                public_version(exact_ver)
                ver_p = version_purl(pkg_p, exact_ver)
                occurrences.append(ParsedOccurrence(
                    occurrence_key=f"{locator}:{key_prefix}:{req.name}", raw_name=req.name, ecosystem="PyPI",
                    version_text=exact_ver, canonical_package_purl=pkg_p, canonical_version_purl=ver_p,
                    is_direct=is_direct, resolution_status="RESOLVED", unresolved_reason=None,
                    raw_line_or_key=dep_str.strip(),
                ))
                return
            except ValueError:
                pass
        has_ranges = True
        occurrences.append(ParsedOccurrence(
            occurrence_key=f"{locator}:{key_prefix}:{req.name}", raw_name=req.name, ecosystem="PyPI",
            version_text=str(req.specifier) or None, canonical_package_purl=pkg_p, canonical_version_purl=None,
            is_direct=is_direct, resolution_status="UNRESOLVED_VERSION",
            unresolved_reason="environment_marker_requires_target_environment" if req.marker else "range_specifier_requires_exact_pin_or_lockfile",
            raw_line_or_key=dep_str.strip(),
        ))

    project = doc.get("project") if isinstance(doc.get("project"), dict) else {}
    for dep in project.get("dependencies") or []:
        add_pep508(dep, "project", True)
    for group_name, deps in (project.get("optional-dependencies") or {}).items():
        if isinstance(deps, list):
            for dep in deps:
                add_pep508(dep, f"optional-{group_name}", True)
    for group_name, deps in (doc.get("dependency-groups") or {}).items():
        if isinstance(deps, list):
            for dep in deps:
                if isinstance(dep, str):
                    add_pep508(dep, f"group-{group_name}", True)

    poetry = (doc.get("tool") or {}).get("poetry") if isinstance(doc.get("tool"), dict) else None
    if isinstance(poetry, dict):
        poetry_groups = [("main", poetry.get("dependencies")), ("dev", poetry.get("dev-dependencies"))]
        for gname, gdata in (poetry.get("group") or {}).items():
            if isinstance(gdata, dict):
                poetry_groups.append((f"group-{gname}", gdata.get("dependencies")))
        for gname, deps in poetry_groups:
            if not isinstance(deps, dict):
                continue
            for name, spec in deps.items():
                if not isinstance(name, str) or name.lower() == "python":
                    continue
                ver_spec = spec.get("version") if isinstance(spec, dict) else (spec if isinstance(spec, str) else "")
                exact_m = re.fullmatch(r"\s*(?:===?)?\s*([0-9][0-9A-Za-z._+-]*)\s*", str(ver_spec or ""))
                exact_ver = exact_m.group(1) if exact_m and "*" not in exact_m.group(1) else None
                if exact_ver:
                    add_pep508(f"{name}=={exact_ver}", f"poetry-{gname}", True)
                else:
                    has_ranges = True
                    try:
                        pkg_p = package_purl("PyPI", name)
                        st, reason = "UNRESOLVED_VERSION", "range_specifier_requires_exact_pin_or_lockfile"
                    except ValueError as err:
                        pkg_p, st, reason = None, "UNSUPPORTED_ECOSYSTEM", str(err)
                    occurrences.append(ParsedOccurrence(
                        occurrence_key=f"{locator}:poetry-{gname}:{name}", raw_name=name, ecosystem="PyPI",
                        version_text=str(ver_spec) if ver_spec else None, canonical_package_purl=pkg_p,
                        canonical_version_purl=None, is_direct=True, resolution_status=st,
                        unresolved_reason=reason, raw_line_or_key=f"{name}:{ver_spec}",
                    ))

    if has_ranges:
        warnings.append("pyproject.toml contains unpinned dependency ranges; exact == pins or a lockfile (poetry.lock / uv.lock) are needed for OSV queries.")
    return ParsedRepositorySnapshot(
        repo_url=repo_url, snapshot_id=snapshot_id, manifest_format="pyproject.toml",
        locator=locator, raw_content=content,
        content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        occurrences=occurrences, warnings=warnings,
    )


def _parse_poetry_or_uv_lock(content, fmt, *, repo_url, snapshot_id, locator):
    try:
        doc = tomllib.loads(content)
    except tomllib.TOMLDecodeError as exc:
        raise AssessmentError(f"Could not parse {locator} as TOML.") from exc
    occurrences, seen = [], set()
    for pkg in doc.get("package") or []:
        if not isinstance(pkg, dict):
            continue
        name, ver = pkg.get("name"), pkg.get("version")
        if not isinstance(name, str) or not isinstance(ver, str) or not ver.strip():
            continue
        source = pkg.get("source")
        if isinstance(source, dict) and ("virtual" in source or "editable" in source):
            continue
        occ_key = f"{locator}:{canonicalize_name(name)}@{ver}"
        if occ_key in seen:
            continue
        seen.add(occ_key)
        try:
            pkg_p = package_purl("PyPI", name)
            public_version(ver)
            ver_p = version_purl(pkg_p, ver)
            st, reason = "RESOLVED", None
        except ValueError as err:
            pkg_p = None
            ver_p = None
            st, reason = "UNRESOLVED_VERSION", str(err)
        is_direct = str(pkg.get("category") or "").lower() == "main" or "main" in (pkg.get("groups") or [])
        occurrences.append(ParsedOccurrence(
            occurrence_key=occ_key, raw_name=name, ecosystem="PyPI", version_text=ver,
            canonical_package_purl=pkg_p, canonical_version_purl=ver_p, is_direct=bool(is_direct),
            resolution_status=st, unresolved_reason=reason, raw_line_or_key=f"{name}=={ver}",
        ))
    return ParsedRepositorySnapshot(
        repo_url=repo_url, snapshot_id=snapshot_id, manifest_format=fmt,
        locator=locator, raw_content=content,
        content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        occurrences=occurrences, warnings=[],
    )


def _parse_pipfile_lock(content, *, repo_url, snapshot_id, locator):
    doc = json.loads(content)
    occurrences = []
    for section, is_direct in (("default", True), ("develop", True)):
        entries = doc.get(section)
        if not isinstance(entries, dict):
            continue
        for name, info in entries.items():
            if not isinstance(name, str) or not isinstance(info, dict):
                continue
            ver_raw = str(info.get("version") or "").lstrip("=").strip()
            try:
                pkg_p = package_purl("PyPI", name)
                if ver_raw:
                    public_version(ver_raw)
                    ver_p = version_purl(pkg_p, ver_raw)
                    st, reason = "RESOLVED", None
                else:
                    ver_p, st, reason = None, "UNRESOLVED_VERSION", "missing_version_in_lockfile"
            except ValueError as err:
                pkg_p, ver_p, st, reason = None, None, "UNRESOLVED_VERSION", str(err)
            occurrences.append(ParsedOccurrence(
                occurrence_key=f"{locator}:{section}:{name}", raw_name=name, ecosystem="PyPI",
                version_text=ver_raw or None, canonical_package_purl=pkg_p, canonical_version_purl=ver_p,
                is_direct=is_direct, resolution_status=st, unresolved_reason=reason,
                raw_line_or_key=f"{name}=={ver_raw}",
            ))
    return ParsedRepositorySnapshot(
        repo_url=repo_url, snapshot_id=snapshot_id, manifest_format="Pipfile.lock",
        locator=locator, raw_content=content,
        content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        occurrences=occurrences, warnings=[],
    )


def _parse_yarn_lock(content, *, repo_url, snapshot_id, locator):
    occurrences, seen = [], set()
    current_names = []
    for raw_line in content.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if not raw_line.startswith((" ", "\t")) and raw_line.rstrip().endswith(":"):
            header = raw_line.rstrip()[:-1].strip().strip('"').strip("'")
            if header in {"__metadata"}:
                current_names = []
                continue
            first_spec = header.split(",", 1)[0].strip().strip('"').strip("'")
            if "@" in first_spec[1:]:
                idx = first_spec.find("@", 1)
                pkg_name = first_spec[:idx]
            else:
                pkg_name = first_spec
            current_names = [pkg_name] if pkg_name else []
            continue
        if current_names:
            ver_m = re.match(r'^\s+version(?::\s*|\s+)"?([^"\s]+)"?', raw_line)
            if ver_m:
                ver = ver_m.group(1).strip()
                name = current_names[0]
                current_names = []
                key = f"{name}@{ver}"
                if key in seen:
                    continue
                seen.add(key)
                try:
                    pkg_p = package_purl("npm", name)
                    ver_p = version_purl(pkg_p, ver)
                    st, reason = "RESOLVED", None
                except ValueError as err:
                    pkg_p, ver_p, st, reason = None, None, "UNRESOLVED_VERSION", str(err)
                occurrences.append(ParsedOccurrence(
                    occurrence_key=f"{locator}:{key}", raw_name=name, ecosystem="npm",
                    version_text=ver, canonical_package_purl=pkg_p, canonical_version_purl=ver_p,
                    is_direct=False, resolution_status=st, unresolved_reason=reason,
                    raw_line_or_key=key,
                ))
    return ParsedRepositorySnapshot(
        repo_url=repo_url, snapshot_id=snapshot_id, manifest_format="yarn.lock",
        locator=locator, raw_content=content,
        content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        occurrences=occurrences, warnings=[],
    )


def _parse_pnpm_lock(content, *, repo_url, snapshot_id, locator):
    occurrences, seen = [], set()
    in_packages = False
    for raw_line in content.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if not raw_line.startswith((" ", "\t")):
            in_packages = raw_line.strip() == "packages:"
            continue
        if not in_packages:
            continue
        key_m = re.match(r"^  ['\"]?/?([^'\":\s][^'\":]*?)['\"]?:\s*(?:\{.*)?$", raw_line)
        if not key_m:
            continue
        token = key_m.group(1).split("(", 1)[0]
        if "@" in token[1:]:
            idx = token.rfind("@")
            name, ver = token[:idx], token[idx + 1:]
        elif "/" in token:
            parts = token.split("/")
            if token.startswith("@") and len(parts) >= 3:
                name, ver = "/".join(parts[:2]), parts[2]
            elif len(parts) >= 2:
                name, ver = parts[0], parts[1]
            else:
                continue
        else:
            continue
        if not name or not ver or ver.startswith(("link:", "file:")):
            continue
        pair = f"{name}@{ver}"
        if pair in seen:
            continue
        seen.add(pair)
        try:
            pkg_p = package_purl("npm", name)
            ver_p = version_purl(pkg_p, ver)
            st, reason = "RESOLVED", None
        except ValueError as err:
            pkg_p, ver_p, st, reason = None, None, "UNRESOLVED_VERSION", str(err)
        occurrences.append(ParsedOccurrence(
            occurrence_key=f"{locator}:{pair}", raw_name=name, ecosystem="npm",
            version_text=ver, canonical_package_purl=pkg_p, canonical_version_purl=ver_p,
            is_direct=False, resolution_status=st, unresolved_reason=reason,
            raw_line_or_key=pair,
        ))
    return ParsedRepositorySnapshot(
        repo_url=repo_url, snapshot_id=snapshot_id, manifest_format="pnpm-lock.yaml",
        locator=locator, raw_content=content,
        content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        occurrences=occurrences, warnings=[],
    )


def _parse_manifest(path, raw, repo_url, commit_sha):
    try:
        content = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise AssessmentError(f"{path} is not valid UTF-8 text.") from exc
    doc = None
    if path.lower().endswith(".json"):
        try:
            doc = json.loads(content)
        except json.JSONDecodeError as exc:
            raise AssessmentError(f"Could not parse {path} as JSON.") from exc
        if not isinstance(doc, dict):
            raise AssessmentError(f"{path} must contain a JSON object.")
    fmt = _manifest_format(path, doc)
    snapshot_id = commit_sha
    if fmt == "requirements.txt":
        snapshot = parse_requirements_txt(content, repo_url=repo_url, snapshot_id=snapshot_id, locator=path)
        # An environment marker means the lock is conditional and lacks a selected environment.
        for occurrence in snapshot.occurrences:
            if ";" in occurrence.raw_line_or_key:
                occurrence.version_text = None
                occurrence.canonical_version_purl = None
                occurrence.resolution_status = "UNRESOLVED_VERSION"
                occurrence.unresolved_reason = "environment_marker_requires_target_environment"
    elif fmt == "package-lock.json":
        snapshot = parse_package_lock_json(content, repo_url=repo_url, snapshot_id=snapshot_id, locator=path)
    elif fmt == "package.json":
        snapshot = _parse_package_json(content, repo_url=repo_url, snapshot_id=snapshot_id, locator=path)
    elif fmt == "yarn.lock":
        snapshot = _parse_yarn_lock(content, repo_url=repo_url, snapshot_id=snapshot_id, locator=path)
    elif fmt == "pnpm-lock.yaml":
        snapshot = _parse_pnpm_lock(content, repo_url=repo_url, snapshot_id=snapshot_id, locator=path)
    elif fmt == "pyproject.toml":
        snapshot = _parse_pyproject_toml(content, repo_url=repo_url, snapshot_id=snapshot_id, locator=path)
    elif fmt in {"poetry.lock", "uv.lock"}:
        snapshot = _parse_poetry_or_uv_lock(content, fmt, repo_url=repo_url, snapshot_id=snapshot_id, locator=path)
    elif fmt == "Pipfile.lock":
        snapshot = _parse_pipfile_lock(content, repo_url=repo_url, snapshot_id=snapshot_id, locator=path)
    elif fmt == "cyclonedx-json":
        snapshot = parse_cyclonedx_sbom(content, repo_url=repo_url, snapshot_id=snapshot_id, locator=path)
    else:
        snapshot = parse_spdx_sbom(content, repo_url=repo_url, snapshot_id=snapshot_id, locator=path)
    if len(snapshot.occurrences) > MAX_OCCURRENCES:
        snapshot.warnings.append(f"Manifest truncated to the first {MAX_OCCURRENCES} occurrences.")
        snapshot.occurrences = snapshot.occurrences[:MAX_OCCURRENCES]
    crypto_assets, redacted = _crypto_inventory(doc, path, hashlib.sha256(raw).hexdigest()) if fmt == "cyclonedx-json" else ([], 0)
    if fmt == "cyclonedx-json":
        snapshot.occurrences = [
            occurrence for occurrence in snapshot.occurrences
            if not any(
                isinstance(component, dict)
                and component.get("type") == "cryptographic-asset"
                and str(component.get("bom-ref") or component.get("purl") or component.get("name") or "") == occurrence.occurrence_key
                for component in doc.get("components", [])
            )
        ]
    return snapshot, fmt, crypto_assets, redacted


def _osv_query(dependency):
    payload = {"package": {"name": dependency["package"], "ecosystem": dependency["ecosystem"]}, "version": dependency["version"]}
    all_vulns, page_token = [], None
    for _ in range(10):
        query = dict(payload)
        if page_token:
            query["page_token"] = page_token
        result = _request_json(OSV_QUERY, payload=query, limit=2_000_000)
        vulns = result.get("vulns", [])
        if not isinstance(vulns, list):
            raise AssessmentError("OSV returned an invalid vulnerability list.")
        all_vulns.extend(vulns)
        page_token = result.get("next_page_token")
        if not page_token:
            break
    if page_token:
        raise AssessmentError("OSV results exceeded the supported page count.")
    return all_vulns


def _osv_query_batch(keys):
    """Query OSV batch endpoint in chunks of 200 for fast exact-version checks."""
    results_map = {}
    key_list = list(keys)
    for start in range(0, len(key_list), 200):
        chunk = key_list[start:start + 200]
        queries = [{"package": {"name": name, "ecosystem": eco}, "version": version} for eco, name, version in chunk]
        try:
            batch_res = _request_json(OSV_QUERY_BATCH, payload={"queries": queries}, limit=4_000_000, timeout=18)
            rows = batch_res.get("results")
            if not isinstance(rows, list) or len(rows) != len(chunk):
                raise AssessmentError("OSV batch response length mismatch.")
            for key, item in zip(chunk, rows):
                if not isinstance(item, dict):
                    raise AssessmentError("Invalid OSV batch item.")
                if item.get("next_page_token"):
                    eco, name, version = key
                    records = _osv_query({"ecosystem": eco, "package": name, "version": version})
                else:
                    records = item.get("vulns") or []
                if not isinstance(records, list):
                    records = []
                ids = sorted({row["id"] for row in records if isinstance(row, dict) and isinstance(row.get("id"), str) and row["id"]})
                results_map[key] = {
                    "status": "COMPLETE",
                    "ids": ids,
                    "response_sha256": hashlib.sha256(json.dumps(records, sort_keys=True).encode()).hexdigest(),
                }
        except (AssessmentError, urllib.error.URLError, TimeoutError, OSError, ValueError, TypeError):
            for key in chunk:
                eco, name, version = key
                try:
                    records = _osv_query({"ecosystem": eco, "package": name, "version": version})
                    ids = sorted({row["id"] for row in records if isinstance(row, dict) and isinstance(row.get("id"), str) and row["id"]})
                    results_map[key] = {
                        "status": "COMPLETE",
                        "ids": ids,
                        "response_sha256": hashlib.sha256(json.dumps(records, sort_keys=True).encode()).hexdigest(),
                    }
                except (AssessmentError, urllib.error.URLError, TimeoutError, OSError, ValueError, TypeError, RuntimeError) as inner_exc:
                    results_map[key] = {"status": "UNAVAILABLE", "ids": [], "error": str(inner_exc), "response_sha256": ""}
    return results_map


def _osv_fixed_versions(record, ecosystem, package):
    """Return fixed versions reported for this exact OSV package identity."""
    found = set()
    for affected in record.get("affected", []):
        identity = affected.get("package", {}) if isinstance(affected, dict) else {}
        if not isinstance(identity, dict):
            continue
        if str(identity.get("ecosystem", "")).casefold() != ecosystem.casefold():
            continue
        if str(identity.get("name", "")).casefold() != package.casefold():
            continue
        for version_range in affected.get("ranges", []):
            events = version_range.get("events", []) if isinstance(version_range, dict) else []
            for event in events:
                fixed = event.get("fixed") if isinstance(event, dict) else None
                if (
                    isinstance(fixed, str)
                    and _SAFE_OSV_VERSION.fullmatch(fixed)
                ):
                    found.add(fixed)
    return sorted(found)


def _advisory_summary(record, ecosystem=None, package=None):
    references = [
        row.get("url") for row in record.get("references", [])
        if isinstance(row, dict) and isinstance(row.get("url"), str) and row["url"].startswith("https://")
    ]
    affected_ranges = []
    for affected in record.get("affected", []):
        for row in affected.get("ranges", []):
            for event in row.get("events", []):
                for key, label in (("introduced", "introduced"), ("fixed", "fixed"), ("last_affected", "last affected")):
                    if key in event:
                        affected_ranges.append(f"{label} {event[key]}")
    return {
        "id": record.get("id", ""), "title": record.get("summary") or record.get("id", "Advisory"),
        "details": str(record.get("details", ""))[:12_000], "aliases": record.get("aliases", []),
        "modified": record.get("modified"), "published": record.get("published"),
        "affected_ranges": list(dict.fromkeys(affected_ranges)), "references": list(dict.fromkeys(references)),
        "fixed_versions": _osv_fixed_versions(record, ecosystem, package) if ecosystem and package else [],
        "record_url": OSV_RECORD + urllib.parse.quote(record.get("id", ""), safe=""), "source": "OSV",
    }


def _node(identifier, kind, label, **properties):
    props = {key: value for key, value in properties.items() if value is not None}
    return {"id": identifier, "type": kind, "label": label, "properties": props}


def _edge(source, target, relation, assessment_id):
    return {"source": source, "target": target, "relation": relation, "properties": {"assessment_id": assessment_id, "relation": relation}}


def _validate_graph_against_ontology(knowledge_graph, ontology_path):
    """Validate instance classes and edge domain/range against the declared RDF ontology."""
    ontology = Graph().parse(ontology_path, format="turtle")
    ns = Namespace("urn:aion:repository-assessment#")
    instance = Graph()
    by_id = {row["id"]: row for row in knowledge_graph["nodes"]}
    if len(by_id) != len(knowledge_graph["nodes"]):
        raise AssessmentError("The generated knowledge graph contains duplicate node IDs.")
    for row in by_id.values():
        class_uri = ns[row["type"]]
        if (class_uri, RDF.type, URIRef("http://www.w3.org/2002/07/owl#Class")) not in ontology:
            raise AssessmentError(f"The ontology does not declare graph node type {row['type']}.")
        instance.add((URIRef(row["id"]), RDF.type, class_uri))
    for edge in knowledge_graph["edges"]:
        source, target = by_id.get(edge["source"]), by_id.get(edge["target"])
        prop = ns[edge["relation"]]
        domains, ranges = list(ontology.objects(prop, URIRef("http://www.w3.org/2000/01/rdf-schema#domain"))), list(ontology.objects(prop, URIRef("http://www.w3.org/2000/01/rdf-schema#range")))
        if source is None or target is None or not domains or not ranges:
            raise AssessmentError(f"The ontology does not declare graph relationship {edge['relation']} or one endpoint is missing.")
        if ns[source["type"]] not in domains or ns[target["type"]] not in ranges:
            raise AssessmentError(f"Graph relationship {edge['relation']} violates its ontology domain or range.")
        instance.add((URIRef(edge["source"]), prop, URIRef(edge["target"])))
    return True


def _build_graph(repository, manifests, occurrences, releases, crypto_assets, query_info, advisory_records, source_files, source_signals, assessment_id, ontology_sha, analysis_status="COMPLETE"):
    nodes, edges = [], []
    repo_id = _stable_id("repository", repository["url"])
    assess_id = "urn:aion:assessment:" + assessment_id
    nodes.extend([
        _node(repo_id, "Repository", repository["full_name"], url=repository["url"], full_name=repository["full_name"], default_branch=repository["default_branch"], commit=repository["commit_sha"]),
        _node(assess_id, "Assessment", "Repository security assessment", assessment_id=assessment_id, assessed_at=repository["assessed_at"], source="GitHub manifest snapshot and live OSV queries", ontology_sha256=ontology_sha, analysis_status=analysis_status),
    ])
    edges.append(_edge(assess_id, repo_id, "assessesRepository", assessment_id))
    manifest_ids = {}
    for manifest in manifests:
        mid = _stable_id("manifest", repository["commit_sha"] + "\0" + manifest["path"] + "\0" + manifest["sha256"])
        manifest_ids[manifest["path"]] = mid
        nodes.append(_node(mid, "ManifestSnapshot", manifest["path"], path=manifest["path"], manifest_format=manifest["format"], content_sha256=manifest["sha256"], git_blob_sha=manifest["git_blob_sha"], bytes=manifest["bytes"], occurrence_count=manifest["occurrence_count"], crypto_asset_count=manifest["crypto_asset_count"], warnings=manifest["warnings"]))
        edges.extend([_edge(repo_id, mid, "containsManifest", assessment_id), _edge(assess_id, mid, "assessesManifest", assessment_id)])
    occurrence_ids = {}
    for occurrence in occurrences:
        mid = manifest_ids[occurrence["manifest"]]
        key = mid + "\0" + occurrence["occurrence_key"]
        oid = _stable_id("dependency-occurrence", key)
        occurrence_ids[(occurrence["manifest"], occurrence["occurrence_key"])] = oid
        label = occurrence["package"] + (" " + occurrence["version"] if occurrence.get("version") else " (version unresolved)")
        nodes.append(_node(oid, "DependencyOccurrence", label, manifest_path=occurrence["manifest"], occurrence_key_sha256=hashlib.sha256(occurrence["occurrence_key"].encode()).hexdigest(), package=occurrence["package"], ecosystem=occurrence["ecosystem"], version=occurrence.get("version"), direct=occurrence["direct"], resolution_status=occurrence["resolution_status"], unresolved_reason=occurrence.get("unresolved_reason")))
        edges.append(_edge(mid, oid, "identifiesOccurrence", assessment_id))
        if occurrence.get("release_key"):
            rid = releases[occurrence["release_key"]]["id"]
            edges.append(_edge(oid, rid, "resolvesTo", assessment_id))
    for occurrence in occurrences:
        for parent_key in occurrence.get("parent_occurrence_keys", []):
            source = occurrence_ids.get((occurrence["manifest"], parent_key))
            target = occurrence_ids.get((occurrence["manifest"], occurrence["occurrence_key"]))
            if source and target:
                edges.append(_edge(source, target, "dependsOnOccurrence", assessment_id))
    for release in releases.values():
        nodes.append(_node(release["id"], "Dependency", f"{release['package']} {release['version']}", ecosystem=release["ecosystem"], package=release["package"], version=release["version"], package_url=release["package_url"], assessment=release["assessment"], manifests=release["manifests"]))
        nodes.append(_node(release["query_id"], "AdvisoryQuery", f"OSV query for {release['package']}", source=OSV_QUERY if release["query_status"] == "COMPLETE" else "", queried_at=repository["assessed_at"] if release["query_status"] == "COMPLETE" else "", status=release["query_status"], response_sha256=release["response_sha256"], returned_advisories=[a["id"] for a in release["advisories"]]))
        edges.extend([_edge(repo_id, release["id"], "containsDependency", assessment_id), _edge(assess_id, release["id"], "assessesDependency", assessment_id), _edge(release["id"], release["query_id"], "evaluatedBy", assessment_id)])
        for advisory in release["advisories"]:
            aid = _stable_id("advisory", advisory["id"])
            revision_key = advisory.get("modified") or hashlib.sha256(json.dumps(advisory, sort_keys=True).encode()).hexdigest()
            revision_id = aid + ":revision:" + hashlib.sha256(str(revision_key).encode()).hexdigest()
            nodes.extend([
                _node(aid, "Advisory", advisory["id"], advisory_id=advisory["id"], source="OSV"),
                _node(revision_id, "AdvisoryRevision", advisory.get("title", advisory["id"]), advisory_id=advisory["id"], modified=advisory.get("modified") or "", published=advisory.get("published") or "", details_available=bool(advisory.get("details")), affected_ranges=advisory.get("affected_ranges", []), fixed_versions=advisory.get("fixed_versions", []), aliases=advisory.get("aliases", [])),
            ])
            edges.extend([_edge(release["query_id"], revision_id, "returnsAdvisory", assessment_id), _edge(revision_id, aid, "revisionOf", assessment_id)])
            for url in dict.fromkeys([advisory["record_url"], *advisory["references"]]):
                if not url.startswith("https://"):
                    continue
                eid = _stable_id("evidence", url)
                nodes.append(_node(eid, "Evidence", url, url=url, evidence_type="OSV advisory record or reference"))
                edges.append(_edge(revision_id, eid, "supportedBy", assessment_id))
    asset_ids = {}
    for asset in crypto_assets:
        asset_ids[asset["id"]] = asset
        nodes.append(_node(asset["id"], "CryptographicAsset", asset["label"], asset_type=asset["asset_type"], properties_json=json.dumps(asset["properties"], sort_keys=True), source_manifest=asset["manifest"]))
        edges.append(_edge(manifest_ids[asset["manifest"]], asset["id"], "inventoriesCryptographicAsset", assessment_id))
    for asset in crypto_assets:
        for target in asset["relationships"]:
            if target in asset_ids:
                edges.append(_edge(asset["id"], target, "usesCryptographicAsset", assessment_id))
    repo_id = _stable_id("repository", repository["url"])
    assess_id = "urn:aion:assessment:" + assessment_id
    source_file_ids = {row["id"] for row in source_files}
    for source_file in source_files:
        nodes.append(_node(
            source_file["id"], "SourceFileSnapshot", source_file["path"],
            path=source_file["path"], language=source_file["language"], git_blob_sha=source_file["git_blob_sha"],
            content_sha256=source_file["sha256"], bytes=source_file["bytes"], line_count=source_file["line_count"],
        ))
        edges.extend([
            _edge(repo_id, source_file["id"], "containsSourceFile", assessment_id),
            _edge(assess_id, source_file["id"], "assessesSourceFile", assessment_id),
        ])
    for signal in source_signals:
        if signal["source_file_id"] not in source_file_ids:
            continue
        nodes.append(_node(
            signal["id"], "SourceReviewSignal", signal["title"],
            rule_id=signal["rule_id"], category=signal.get("category", "Review"),
            line_number=signal["line_number"], severity=signal["severity"],
            rationale=signal["rationale"], source_path=signal["path"],
        ))
        edges.append(_edge(signal["source_file_id"], signal["id"], "flagsSourceSignal", assessment_id))
    unique_nodes = {row["id"]: row for row in nodes}
    unique_edges = {(row["source"], row["relation"], row["target"], assessment_id): row for row in edges}
    return {"schema": "aion.repository-assessment-graph.2", "ontology": "urn:aion:repository-assessment#", "ontology_sha256": ontology_sha, "backend": "Neo4j", "assessment_id": assessment_id, "nodes": list(unique_nodes.values()), "edges": list(unique_edges.values())}


def _ecosystem_for_osv(value):
    normalized = str(value or "").lower()
    return {"pypi": "PyPI", "npm": "npm"}.get(normalized)


def assess_repository(url, *, query=_osv_query, fetch_record=None, persist_graph=None, ontology_path=None, read_source=None):
    """Inventory a public GitHub repository, review source heuristics, query supported dependencies, and persist its graph."""
    owner, repo = _parse_github_url(url)
    try:
        base, meta, branch, commit, tree = _github_repository(owner, repo)
    except GitHubAPIUnavailable:
        base, meta, branch, commit, tree = _github_archive_repository(owner, repo)
    manifest_entries, root_names = _supported_manifests(tree)
    no_supported_manifests = not manifest_entries
    analysis_status = "PARTIAL_NO_SUPPORTED_DEPENDENCY_MANIFESTS" if no_supported_manifests else "COMPLETE"
    repo_url = f"https://github.com/{meta['full_name']}"
    manifests, occurrences, all_crypto, redacted_fields = [], [], [], 0
    package_occurrences = {}
    manifest_warnings = []
    for entry in manifest_entries:
        path = entry["path"]
        try:
            raw = _read_blob(base, entry)
            snapshot, fmt, crypto_assets, redacted = _parse_manifest(path, raw, repo_url, commit)
        except AssessmentError as exc:
            manifest_warnings.append(f"Skipped {path}: {exc}")
            continue
        redacted_fields += redacted
        for asset in crypto_assets:
            asset["source_manifest"] = asset["manifest"]
            asset["manifest"] = path
            all_crypto.append(asset)
        manifest = {
            "path": path, "git_blob_sha": entry["sha"], "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw), "format": fmt, "occurrence_count": len(snapshot.occurrences),
            "crypto_asset_count": len(crypto_assets), "warnings": snapshot.warnings,
        }
        manifests.append(manifest)
        for row in snapshot.occurrences:
            if len(occurrences) >= MAX_OCCURRENCES:
                manifest_warnings.append(f"Bounded occurrence cap ({MAX_OCCURRENCES}) reached; remaining dependency occurrences omitted.")
                break
            eco = str(row.ecosystem or "UNKNOWN")
            package = row.raw_name.strip()[:214] or "Unknown package"
            version = None
            if row.resolution_status == "RESOLVED" and row.canonical_version_purl:
                _, _, canonical_version = row.canonical_version_purl.rpartition("@")
                version = urllib.parse.unquote(canonical_version) if canonical_version else None
            osv_eco = _ecosystem_for_osv(eco)
            exact = bool(osv_eco and version and row.canonical_package_purl and row.canonical_version_purl)
            purl = row.canonical_package_purl or ""
            if purl.startswith("pkg:") and "/" in purl:
                package = urllib.parse.unquote(purl.split("/", 1)[1])
            occurrence = {
                "manifest": path, "occurrence_key": row.occurrence_key, "package": package,
                "ecosystem": osv_eco or eco, "version": version, "source_version": row.version_text, "direct": bool(row.is_direct),
                "package_url": row.canonical_package_purl,
                "parent_occurrence_keys": list(row.parent_occurrence_keys),
                "resolution_status": row.resolution_status if exact else ("UNSUPPORTED_ECOSYSTEM" if not osv_eco else row.resolution_status),
                "unresolved_reason": row.unresolved_reason if exact else (row.unresolved_reason or ("ecosystem_not_supported_by_OSV_adapter" if not osv_eco else "exact_version_not_available")),
            }
            if exact:
                key = (osv_eco, package, version)
                occurrence["release_key"] = key
                package_occurrences.setdefault(key, []).append(occurrence)
            occurrences.append(occurrence)
    if not manifests:
        no_supported_manifests = True
        analysis_status = "PARTIAL_NO_SUPPORTED_DEPENDENCY_MANIFESTS"

    releases_omitted = 0
    if len(package_occurrences) > MAX_UNIQUE_RELEASES:
        sorted_keys = sorted(
            package_occurrences.keys(),
            key=lambda k: (not any(o.get("direct") for o in package_occurrences[k]), k),
        )
        kept = set(sorted_keys[:MAX_UNIQUE_RELEASES])
        releases_omitted = len(package_occurrences) - len(kept)
        for dropped_key in sorted_keys[MAX_UNIQUE_RELEASES:]:
            for occ in package_occurrences.pop(dropped_key):
                occ.pop("release_key", None)
                occ["resolution_status"] = "BOUNDED_CAP_OMITTED"
                occ["unresolved_reason"] = f"exceeded_{MAX_UNIQUE_RELEASES}_unique_release_query_cap"
        manifest_warnings.append(f"Queried top {MAX_UNIQUE_RELEASES} unique releases (direct dependencies prioritized); {releases_omitted} additional release(s) omitted by bound.")

    query_info = {}
    if package_occurrences:
        if query is _osv_query:
            query_info = _osv_query_batch(package_occurrences.keys())
        else:
            with ThreadPoolExecutor(max_workers=8) as pool:
                jobs = {pool.submit(query, {"ecosystem": eco, "package": name, "version": version}): key for key in package_occurrences for eco, name, version in [key]}
                for future in as_completed(jobs):
                    key = jobs[future]
                    try:
                        records = future.result()
                        if not isinstance(records, list) or any(
                            not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"]
                            for row in records
                        ):
                            raise AssessmentError("OSV returned an invalid advisory list.")
                        ids = sorted({row["id"] for row in records})
                        query_info[key] = {"status": "COMPLETE", "ids": ids, "response_sha256": hashlib.sha256(json.dumps(records, sort_keys=True).encode()).hexdigest()}
                    except (AssessmentError, urllib.error.URLError, TimeoutError, OSError, ValueError, TypeError, RuntimeError) as exc:
                        query_info[key] = {"status": "UNAVAILABLE", "ids": [], "error": str(exc), "response_sha256": ""}

    id_to_key = {advisory_id: key for key, result in query_info.items() for advisory_id in result["ids"]}
    advisory_ids_to_fetch = list(id_to_key.keys())[:MAX_ADVISORIES]
    if len(id_to_key) > MAX_ADVISORIES:
        manifest_warnings.append(f"Fetched details for the first {MAX_ADVISORIES} of {len(id_to_key)} matched advisories.")
    advisory_records = {}
    if fetch_record is None:
        fetch_record = lambda advisory_id: _request_json(OSV_RECORD + urllib.parse.quote(advisory_id, safe=""), limit=2_000_000)
    advisory_detail_errors = []
    if advisory_ids_to_fetch:
        with ThreadPoolExecutor(max_workers=8) as pool:
            jobs = {pool.submit(fetch_record, advisory_id): advisory_id for advisory_id in advisory_ids_to_fetch}
            for future in as_completed(jobs):
                advisory_id = jobs[future]
                try:
                    value = future.result()
                    if isinstance(value, dict) and value.get("id") == advisory_id:
                        advisory_records[advisory_id] = value
                except (urllib.error.URLError, TimeoutError, OSError, ValueError, TypeError, RuntimeError):
                    # The exact-version query remains positive evidence; details are marked unavailable below.
                    advisory_detail_errors.append(advisory_id)

    assessed_at = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    repository = {"url": repo_url, "full_name": meta.get("full_name", f"{owner}/{repo}"), "default_branch": branch, "commit_sha": commit, "tree_sha": tree.get("sha", ""), "assessed_at": assessed_at}
    assessment_id = uuid4().hex
    source_candidates, detected_languages = _source_candidates(tree, commit)
    source_files, source_signals = [], []
    source_bytes_scanned, source_files_skipped, source_signals_omitted = 0, 0, 0
    selected_sources, estimated_bytes = [], 0
    for entry in source_candidates:
        if len(selected_sources) >= MAX_SOURCE_FILES:
            break
        size = entry.get("size")
        if type(size) is not int or size < 0 or size > MAX_SOURCE_FILE_BYTES or estimated_bytes + size > MAX_SOURCE_TOTAL_BYTES:
            source_files_skipped += 1
            continue
        selected_sources.append({**entry, "commit": commit})
        estimated_bytes += size
    fetched_sources = {}
    source_reader = read_source or _read_source
    with ThreadPoolExecutor(max_workers=8) as pool:
        jobs = {pool.submit(source_reader, owner, repo, commit, entry): entry for entry in selected_sources}
        for future in as_completed(jobs):
            entry = jobs[future]
            try:
                fetched_sources[entry["path"]] = future.result()
            except AssessmentError:
                fetched_sources[entry["path"]] = None
                source_files_skipped += 1
    for entry in selected_sources:
        raw = fetched_sources.get(entry["path"])
        if raw is None:
            continue
        source_bytes_scanned += len(raw)
        file_record, signals, omitted = _inspect_source_file(entry, raw, MAX_SOURCE_SIGNALS - len(source_signals))
        source_signals.extend(signals)
        source_signals_omitted += omitted
        if file_record:
            source_files.append(file_record)
        else:
            source_files_skipped += 1
    source_files_not_scanned = max(0, len(source_candidates) - len(source_files))
    source_review = {
        "ruleset": "aion-language-agnostic-source-review.1",
        "status": "REVIEWED_BOUNDED_SAMPLE" if source_files else "NO_TEXT_SOURCE_FILES_REVIEWED",
        "eligible_files_in_repository": len(source_candidates),
        "files_scanned": len(source_files),
        "files_not_scanned": source_files_not_scanned,
        "files_skipped_or_unreadable": source_files_skipped,
        "files_limit": MAX_SOURCE_FILES,
        "bytes_scanned": source_bytes_scanned,
        "detected_languages": detected_languages,
        "signals": source_signals,
        "signals_omitted_by_limit": source_signals_omitted,
        "signals_are_confirmed_vulnerabilities": False,
        "raw_source_retained": False,
        "coverage": (
            "Bounded, read-only language-agnostic review signals and repository language inventory. "
            "A signal requires human confirmation; an empty signal list is not a security verdict."
            if source_files else
            "No text source files could be reviewed. Dependency findings and source-level coverage must not be interpreted as a safety verdict."
        ),
        "files": source_files,
    }
    releases, findings = {}, []
    for key, source_occurrences in sorted(package_occurrences.items()):
        eco, name, version = key
        result = query_info.get(key, {"status": "UNAVAILABLE", "ids": [], "response_sha256": ""})
        advisories = []
        for advisory_id in result["ids"]:
            record = advisory_records.get(advisory_id)
            if record:
                advisories.append(_advisory_summary(record, eco, name))
            else:
                advisories.append({"id": advisory_id, "title": advisory_id, "details": "OSV matched this exact version, but the advisory detail record could not be retrieved.", "aliases": [], "modified": None, "published": None, "affected_ranges": [], "references": [], "fixed_versions": [], "record_url": OSV_RECORD + urllib.parse.quote(advisory_id, safe=""), "source": "OSV"})
        status = "Affected" if result["ids"] else "Needs review" if result["status"] != "COMPLETE" else "No matching advisory"
        why = "OSV returned an advisory for this exact package version." if result["ids"] else ("The live OSV query did not complete; this dependency remains unresolved." if status == "Needs review" else "The live OSV exact-version query returned no matching advisory at this time.")
        manifest_paths = sorted({row["manifest"] for row in source_occurrences})
        fixed_versions = sorted({version for advisory in advisories for version in advisory.get("fixed_versions", [])})
        if status == "Affected" and fixed_versions:
            recommendation = "Review OSV-reported fixed-version candidates " + ", ".join(fixed_versions) + "; check compatibility, update the dependency manifests and lockfiles, then rerun the scan and tests. No files were changed."
        elif status == "Affected":
            recommendation = "Review the linked OSV advisory and maintainer guidance; no fixed version was reported for this package. No files were changed."
        elif status == "Needs review":
            recommendation = "Retry the live OSV lookup or review this dependency manually; do not treat an incomplete lookup as safe."
        else:
            recommendation = "No package-specific change is supported by this exact-version query."
        release_id = _stable_id("dependency", f"{eco}:{name}@{version}")
        query_id = "urn:aion:advisory-query:" + assessment_id + ":" + assessment_id_token(repo_url, commit, eco, name, version)
        package_url = next((row.get("package_url") for row in source_occurrences if row.get("package_url")), "")
        release = {"id": release_id, "query_id": query_id, "ecosystem": eco, "package": name, "version": version, "package_url": package_url, "assessment": status, "query_status": result["status"], "response_sha256": result["response_sha256"], "manifests": manifest_paths, "advisories": advisories}
        releases[key] = release
        findings.append({"ecosystem": eco, "package": name, "version": version, "manifests": manifest_paths, "occurrence_count": len(source_occurrences), "assessment": status, "why": why, "advisories": advisories, "recommendation": recommendation, "query_source": OSV_QUERY, "query_status": result["status"]})
    for row in occurrences:
        if row.get("release_key"):
            row["assessment"] = releases[row["release_key"]]["assessment"]
        else:
            row["assessment"] = "Needs review"
    unresolved = [
        {"manifest": row["manifest"], "package": row["package"], "version": row.get("version"), "reason": row.get("unresolved_reason") or "exact_version_unavailable"}
        for row in occurrences if not row.get("release_key")
    ]
    counts = {state: sum(row["assessment"] == state for row in findings) for state in ("Affected", "Needs review", "No matching advisory")}
    ontology_path = ontology_path or __import__("pathlib").Path(__file__).resolve().parents[1] / "ontology/aion.ttl"
    ontology_sha = hashlib.sha256(ontology_path.read_bytes()).hexdigest()
    kg = _build_graph(repository, manifests, occurrences, releases, all_crypto, query_info, advisory_records, source_files, source_signals, assessment_id, ontology_sha, analysis_status)
    _validate_graph_against_ontology(kg, ontology_path)
    report = {
        "title": "Repository security and cryptography inventory",
        "assessment_id": assessment_id,
        "analysis_status": analysis_status,
        "repository": repository, "manifests": manifests, "root_manifests_seen": root_names,
        "root_files_seen": root_names[:100], "root_files_omitted": max(0, len(root_names) - 100),
        "dependencies_assessed": not no_supported_manifests,
        "dependencies_examined": None if no_supported_manifests else len(findings), "dependency_occurrences": len(occurrences),
        "findings_requiring_attention": None if no_supported_manifests else counts["Affected"] + counts["Needs review"],
        "counts": None if no_supported_manifests else counts,
        "findings": findings,
        "occurrences": [{key: row.get(key) for key in ("manifest", "package", "ecosystem", "version", "direct", "parent_occurrence_keys", "resolution_status", "assessment", "unresolved_reason")} for row in occurrences],
        "unresolved": unresolved,
        "advisory_details_unavailable": sorted(advisory_detail_errors),
        "warnings": manifest_warnings,
        "crypto_assets": [{key: value for key, value in asset.items() if key != "relationships"} for asset in all_crypto],
        "crypto_summary": {"assets_inventoried": None if no_supported_manifests else len(all_crypto), "sensitive_fields_omitted": redacted_fields, "risk_status": "NOT_ASSESSED_NO_SUPPORTED_MANIFESTS" if no_supported_manifests else "INVENTORY_ONLY", "message": "No supported SBOM/CBOM was available; cryptographic assets were not inventoried." if no_supported_manifests else "CBOM assets are inventoried as reported; this assessment does not declare cryptographic safety or compliance."},
        "source": {"name": "OSV", "endpoint": OSV_QUERY, "queried_at": None if no_supported_manifests else assessed_at, "mode": "not queried; no supported dependency manifest found" if no_supported_manifests else "live exact-version queries", "package_names_and_versions_sent": bool(package_occurrences)},
        "source_review": source_review,
        "coverage": (f"PARTIAL: no supported dependency manifest was found. A bounded source review covered {len(source_files)} of {len(source_candidates)} eligible text files; dependency and vulnerability exposure were not assessed. Supported dependency formats: {SUPPORTED}. Source signals are heuristics, not confirmed findings." if no_supported_manifests else "Exact supported PyPI/npm versions from parsed repository manifests were queried against OSV at assessment time. The bounded source review covers multiple languages and configuration formats; its signals require human confirmation. SPDX and CycloneDX dependency occurrences and edges are retained. CBOM entries are inventory only. No match is not proof that a dependency is secure."),
        "limitations": (["No supported dependency manifest was found. Dependency and vulnerability exposure were not assessed; a zero dependency-finding count is not a safety result."] if no_supported_manifests else []) + ["Only public GitHub repositories and bounded file/repository sizes are read; repository code is never cloned or executed.", "Source review uses a maximum of 80 files and 8 MB per run with generic static heuristics; it is not a full SAST scanner and can miss issues or produce false positives.", "OSV matching is implemented for exact PyPI and npm versions. Other ecosystems remain unassessed or unresolved even when inventoried in a supported SBOM.", "Manifest and OSV coverage does not prove that vulnerable code is reachable or exploitable.", "CBOM values, fingerprints, certificate subjects/issuers, and raw key material are intentionally omitted; cryptographic inventory is not policy-scored.", "The local model only explains software findings and does not set assessment statuses or modify the graph."],
        "knowledge_graph": kg,
    }
    if persist_graph is None:
        raise AssessmentError("Neo4j is required to save and display the repository knowledge graph. Configure the local graph using the project runbook.")
    report["knowledge_graph"] = persist_graph(kg)
    return report


def assessment_id_token(repo_url, commit, ecosystem, package, version):
    return hashlib.sha256(f"{repo_url}\0{commit}\0{ecosystem}\0{package}\0{version}".encode()).hexdigest()

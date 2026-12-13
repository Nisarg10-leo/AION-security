"""Local accounts, server-side sessions, GitHub linking, and per-user history."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

import certifi

SESSION_COOKIE = "aion_session"
SESSION_SECONDS = 60 * 60 * 24 * 7
STATE_SECONDS = 60 * 10
MAX_HISTORY = 50
_EMAIL = re.compile(r"^[^\s@]{1,128}@[^\s@]{1,190}\.[^\s@]{2,63}$")


class IdentityError(ValueError):
    """A safe error suitable for showing in the local account UI."""


def github_config():
    client_id = os.environ.get("AION_GITHUB_CLIENT_ID", "").strip()
    client_secret = os.environ.get("AION_GITHUB_CLIENT_SECRET", "").strip()
    callback = os.environ.get(
        "AION_GITHUB_CALLBACK_URL", "http://127.0.0.1:8765/auth/github/callback"
    ).strip()
    return {
        "configured": bool(client_id and client_secret),
        "client_id": client_id,
        "client_secret": client_secret,
        "callback_url": callback,
    }


def _now():
    return datetime.now(UTC).replace(microsecond=0)


def _db_time(value):
    return value.isoformat().replace("+00:00", "Z")


class IdentityStore:
    """SQLite store for local identities and bounded account-owned history."""

    def __init__(self, path=None):
        default = Path.home() / ".local/share/aion-veritas/identity.sqlite3"
        configured_path = path or os.environ.get("AION_DATABASE_PATH") or default
        self.path = Path(configured_path).expanduser()
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            self.path.parent.chmod(0o700)
        except OSError:
            pass
        self.initialize()

    def _connect(self):
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def initialize(self):
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    display_name TEXT NOT NULL,
                    password_salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
                    expires_at TEXT NOT NULL,
                    oauth_state_hash TEXT,
                    oauth_state_created TEXT
                );
                CREATE INDEX IF NOT EXISTS sessions_user_id ON sessions(user_id);
                CREATE TABLE IF NOT EXISTS github_accounts (
                    user_id TEXT PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
                    github_id INTEGER NOT NULL,
                    login TEXT NOT NULL,
                    avatar_url TEXT,
                    connected_at TEXT NOT NULL,
                    refreshed_at TEXT NOT NULL,
                    public_repositories TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS repository_assessments (
                    assessment_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
                    repository_url TEXT NOT NULL,
                    repository_name TEXT NOT NULL,
                    commit_sha TEXT NOT NULL,
                    analyzed_at TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS assessments_user_time
                    ON repository_assessments(user_id, analyzed_at DESC);
                """
            )
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    @staticmethod
    def _password(password):
        salt = secrets.token_bytes(16)
        derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
        return salt, derived

    @staticmethod
    def _validate_profile(display_name, email):
        if not isinstance(display_name, str) or not 1 <= len(display_name.strip()) <= 80:
            raise IdentityError("Enter a name between 1 and 80 characters.")
        if not isinstance(email, str) or len(email.strip()) > 320 or not _EMAIL.fullmatch(email.strip()):
            raise IdentityError("Enter a valid email address.")
        return display_name.strip(), email.strip().casefold()

    @staticmethod
    def _validate_password(password):
        if not isinstance(password, str) or not 12 <= len(password) <= 256:
            raise IdentityError("Use a password between 12 and 256 characters.")

    def create_account(self, display_name, email, password):
        display_name, email = self._validate_profile(display_name, email)
        self._validate_password(password)
        salt, digest = self._password(password)
        user_id = secrets.token_hex(16)
        try:
            with self._connect() as connection:
                connection.execute(
                    "INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)",
                    (user_id, email, display_name, salt, digest, _db_time(_now())),
                )
        except sqlite3.IntegrityError as exc:
            raise IdentityError("An account already uses that email address.") from exc
        return user_id

    def authenticate(self, email, password):
        if not isinstance(email, str) or not isinstance(password, str):
            raise IdentityError("Email or password is incorrect.")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT user_id, password_salt, password_hash FROM users WHERE email=? COLLATE NOCASE",
                (email.strip().casefold(),),
            ).fetchone()
        if row is None:
            # Keep the failure path close to the password-hash path.
            hashlib.scrypt(password[:256].encode("utf-8"), salt=b"AION-dummy-salt!", n=2**14, r=8, p=1)
            raise IdentityError("Email or password is incorrect.")
        try:
            candidate = hashlib.scrypt(password.encode("utf-8"), salt=row["password_salt"], n=2**14, r=8, p=1)
        except (ValueError, UnicodeError) as exc:
            raise IdentityError("Email or password is incorrect.") from exc
        if not hmac.compare_digest(candidate, row["password_hash"]):
            raise IdentityError("Email or password is incorrect.")
        return row["user_id"]

    def create_session(self, user_id):
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        expires = _db_time(_now() + timedelta(seconds=SESSION_SECONDS))
        with self._connect() as connection:
            connection.execute(
                "DELETE FROM sessions WHERE expires_at < ?", (_db_time(_now()),)
            )
            connection.execute(
                "INSERT INTO sessions (token_hash,user_id,expires_at) VALUES (?,?,?)",
                (token_hash, user_id, expires),
            )
        return token

    @staticmethod
    def _token_hash(token):
        if not isinstance(token, str) or len(token) < 40 or len(token) > 100:
            return None
        return hashlib.sha256(token.encode()).hexdigest()

    def user_for_session(self, token):
        token_hash = self._token_hash(token)
        if token_hash is None:
            return None
        with self._connect() as connection:
            row = connection.execute(
                "SELECT u.user_id FROM sessions s JOIN users u USING(user_id) "
                "WHERE s.token_hash=? AND s.expires_at > ?",
                (token_hash, _db_time(_now())),
            ).fetchone()
        return row["user_id"] if row else None

    def delete_session(self, token):
        token_hash = self._token_hash(token)
        if token_hash:
            with self._connect() as connection:
                connection.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))

    def profile(self, user_id):
        with self._connect() as connection:
            user = connection.execute(
                "SELECT user_id,email,display_name,created_at FROM users WHERE user_id=?",
                (user_id,),
            ).fetchone()
            github = connection.execute(
                "SELECT github_id,login,avatar_url,connected_at,refreshed_at,public_repositories "
                "FROM github_accounts WHERE user_id=?", (user_id,),
            ).fetchone()
        if user is None:
            return None
        linked = None
        if github:
            linked = {
                "id": github["github_id"],
                "login": github["login"],
                "avatar_url": github["avatar_url"],
                "connected_at": github["connected_at"],
                "refreshed_at": github["refreshed_at"],
                "public_repository_count": len(json.loads(github["public_repositories"])),
            }
        return {
            "id": user["user_id"],
            "email": user["email"],
            "display_name": user["display_name"],
            "created_at": user["created_at"],
            "github": linked,
        }

    def update_profile(self, user_id, display_name, email, current_password=None, new_password=None):
        display_name, email = self._validate_profile(display_name, email)
        if new_password is not None:
            self._validate_password(new_password)
            self._validate_password(current_password)
        try:
            with self._connect() as connection:
                user = connection.execute(
                    "SELECT password_salt,password_hash FROM users WHERE user_id=?", (user_id,)
                ).fetchone()
                if user is None:
                    raise IdentityError("This account is no longer available.")
                if new_password is not None:
                    candidate = hashlib.scrypt(current_password.encode(), salt=user["password_salt"], n=2**14, r=8, p=1)
                    if not hmac.compare_digest(candidate, user["password_hash"]):
                        raise IdentityError("Current password is incorrect.")
                    salt, digest = self._password(new_password)
                    connection.execute(
                        "UPDATE users SET display_name=?,email=?,password_salt=?,password_hash=? WHERE user_id=?",
                        (display_name, email, salt, digest, user_id),
                    )
                else:
                    connection.execute(
                        "UPDATE users SET display_name=?,email=? WHERE user_id=?",
                        (display_name, email, user_id),
                    )
        except sqlite3.IntegrityError as exc:
            raise IdentityError("That email address belongs to another AION account.") from exc
        return self.profile(user_id)

    def start_oauth(self, token, state):
        token_hash = self._token_hash(token)
        if not token_hash:
            raise IdentityError("Sign in again before connecting GitHub.")
        with self._connect() as connection:
            cursor = connection.execute(
                "UPDATE sessions SET oauth_state_hash=?,oauth_state_created=? "
                "WHERE token_hash=? AND expires_at > ?",
                (
                    hashlib.sha256(state.encode()).hexdigest(),
                    _db_time(_now()),
                    token_hash,
                    _db_time(_now()),
                ),
            )
            if cursor.rowcount != 1:
                raise IdentityError("Your local session expired. Sign in again.")

    def consume_oauth_state(self, token, state):
        token_hash = self._token_hash(token)
        if not token_hash or not isinstance(state, str) or not state:
            return None
        with self._connect() as connection:
            row = connection.execute(
                "SELECT user_id,oauth_state_hash,oauth_state_created FROM sessions "
                "WHERE token_hash=? AND expires_at > ?",
                (token_hash, _db_time(_now())),
            ).fetchone()
            if not row or not row["oauth_state_hash"] or not row["oauth_state_created"]:
                return None
            age = (_now() - datetime.fromisoformat(row["oauth_state_created"])).total_seconds()
            expected = hashlib.sha256(state.encode()).hexdigest()
            if age > STATE_SECONDS or not hmac.compare_digest(expected, row["oauth_state_hash"]):
                connection.execute(
                    "UPDATE sessions SET oauth_state_hash=NULL,oauth_state_created=NULL WHERE token_hash=?",
                    (token_hash,),
                )
                return None
            connection.execute(
                "UPDATE sessions SET oauth_state_hash=NULL,oauth_state_created=NULL WHERE token_hash=?",
                (token_hash,),
            )
            return row["user_id"]

    def save_github(self, user_id, github_user, repositories):
        now = _db_time(_now())
        encoded = json.dumps(repositories, ensure_ascii=False, separators=(",", ":"))
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO github_accounts (user_id,github_id,login,avatar_url,connected_at,refreshed_at,public_repositories) "
                "VALUES (?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET "
                "github_id=excluded.github_id,login=excluded.login,avatar_url=excluded.avatar_url,"
                "refreshed_at=excluded.refreshed_at,public_repositories=excluded.public_repositories",
                (user_id, github_user["id"], github_user["login"], github_user.get("avatar_url"), now, now, encoded),
            )

    def github_repositories(self, user_id):
        with self._connect() as connection:
            row = connection.execute(
                "SELECT login,refreshed_at,public_repositories FROM github_accounts WHERE user_id=?",
                (user_id,),
            ).fetchone()
        if not row:
            return None
        return {
            "login": row["login"],
            "refreshed_at": row["refreshed_at"],
            "repositories": json.loads(row["public_repositories"]),
        }

    def disconnect_github(self, user_id):
        with self._connect() as connection:
            connection.execute("DELETE FROM github_accounts WHERE user_id=?", (user_id,))

    def save_assessment(self, user_id, report):
        repository = report["repository"]
        assessment_id = report["assessment_id"]
        summary = {
            "title": report.get("title", "Repository assessment"),
            "counts": report.get("counts", {}),
            "dependencies_examined": report.get("dependencies_examined", 0),
            "dependency_occurrences": report.get("dependency_occurrences", 0),
            "crypto_assets": report.get("crypto_summary", {}).get("assets_inventoried", 0),
            "source_files_reviewed": report.get("source_review", {}).get("files_scanned", 0),
            "source_review_signals": len(report.get("source_review", {}).get("signals", [])),
            "status": report.get("analysis_status", "COMPLETE"),
        }
        payload = json.dumps(report, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        with self._connect() as connection:
            connection.execute(
                "INSERT OR REPLACE INTO repository_assessments "
                "(assessment_id,user_id,repository_url,repository_name,commit_sha,analyzed_at,summary_json,payload_json) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (
                    assessment_id,
                    user_id,
                    repository["url"],
                    repository["full_name"],
                    repository["commit_sha"],
                    repository["assessed_at"],
                    json.dumps(summary, separators=(",", ":")),
                    payload,
                ),
            )
            expired = connection.execute(
                "SELECT assessment_id FROM repository_assessments WHERE user_id=? "
                "ORDER BY analyzed_at DESC LIMIT -1 OFFSET ?",
                (user_id, MAX_HISTORY),
            ).fetchall()
            if expired:
                connection.executemany(
                    "DELETE FROM repository_assessments WHERE user_id=? AND assessment_id=?",
                    [(user_id, row["assessment_id"]) for row in expired],
                )

    def list_assessments(self, user_id):
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT assessment_id,repository_url,repository_name,commit_sha,analyzed_at,summary_json "
                "FROM repository_assessments WHERE user_id=? ORDER BY analyzed_at DESC LIMIT ?",
                (user_id, MAX_HISTORY),
            ).fetchall()
        return [
            {
                "assessment_id": row["assessment_id"],
                "repository_url": row["repository_url"],
                "repository_name": row["repository_name"],
                "commit_sha": row["commit_sha"],
                "analyzed_at": row["analyzed_at"],
                **json.loads(row["summary_json"]),
            }
            for row in rows
        ]

    def assessment(self, user_id, assessment_id):
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload_json FROM repository_assessments WHERE user_id=? AND assessment_id=?",
                (user_id, assessment_id),
            ).fetchone()
        return json.loads(row["payload_json"]) if row else None


def _request_github(url, *, method="GET", payload=None, token=None, limit=2_000_000, accept="application/vnd.github+json"):
    headers = {
        "Accept": accept,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "AION-local-security-assessment",
    }
    body = None
    if payload is not None:
        body = urllib.parse.urlencode(payload).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        handler = urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=certifi.where()))
        with urllib.request.build_opener(handler).open(request, timeout=20) as response:
            raw = response.read(limit + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            raise IdentityError("GitHub denied the request or its API limit was reached. Reconnect or try again later.") from exc
        if exc.code in {401, 404}:
            raise IdentityError("GitHub did not authorize this connection. Connect again and retry.") from exc
        raise IdentityError(f"GitHub returned HTTP {exc.code}. Try again later.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise IdentityError("Could not reach GitHub. Check the network and retry.") from exc
    if len(raw) > limit:
        raise IdentityError("GitHub returned more data than this local flow accepts.")
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise IdentityError("GitHub returned an unreadable response.") from exc


def exchange_github_code(code, state):
    config = github_config()
    if not config["configured"]:
        raise IdentityError("GitHub connection is not configured. Set AION_GITHUB_CLIENT_ID and AION_GITHUB_CLIENT_SECRET, then restart AION.")
    token_result = _request_github(
        "https://github.com/login/oauth/access_token",
        method="POST",
        payload={
            "client_id": config["client_id"],
            "client_secret": config["client_secret"],
            "code": code,
            "redirect_uri": config["callback_url"],
            "state": state,
        },
        limit=100_000,
        accept="application/json",
    )
    token = token_result.get("access_token") if isinstance(token_result, dict) else None
    if not isinstance(token, str) or not token:
        raise IdentityError("GitHub authorization did not return an access token. Reconnect and retry.")
    # The token exists only in this request; it is never written to the database.
    github_user = _request_github("https://api.github.com/user", token=token, limit=250_000)
    if not isinstance(github_user, dict) or type(github_user.get("id")) is not int or not isinstance(github_user.get("login"), str):
        raise IdentityError("GitHub did not return a valid account identity.")
    repositories = []
    for page in range(1, 51):
        query = urllib.parse.urlencode(
            {"visibility": "public", "affiliation": "owner", "sort": "updated", "per_page": 100, "page": page}
        )
        rows = _request_github(
            "https://api.github.com/user/repos?" + query,
            token=token,
            limit=4_000_000,
        )
        if not isinstance(rows, list):
            raise IdentityError("GitHub returned an invalid public repository list.")
        for row in rows:
            if not isinstance(row, dict) or row.get("private") is not False:
                continue
            owner = row.get("owner") or {}
            if not isinstance(owner, dict) or owner.get("login", "").casefold() != github_user["login"].casefold():
                continue
            name = row.get("full_name")
            url = row.get("html_url")
            if not isinstance(name, str) or not isinstance(url, str) or not url.startswith("https://github.com/"):
                continue
            repositories.append(
                {
                    "id": row.get("id"),
                    "full_name": name,
                    "html_url": url,
                    "description": row.get("description") if isinstance(row.get("description"), str) else "",
                    "default_branch": row.get("default_branch") if isinstance(row.get("default_branch"), str) else "",
                    "language": row.get("language") if isinstance(row.get("language"), str) else None,
                    "updated_at": row.get("updated_at") if isinstance(row.get("updated_at"), str) else None,
                }
            )
        if len(rows) < 100:
            break
    github_user = {
        "id": github_user["id"],
        "login": github_user["login"],
        "avatar_url": github_user.get("avatar_url") if isinstance(github_user.get("avatar_url"), str) else None,
    }
    return github_user, repositories

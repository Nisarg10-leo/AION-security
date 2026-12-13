"""Serve the loopback-only AION Command Center."""

import argparse
import json
import logging
import secrets
import urllib.parse
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import graph
from .identity import (
    SESSION_COOKIE,
    IdentityError,
    IdentityStore,
    exchange_github_code,
    github_config,
)
from .repository_assessment import AssessmentError
from .service import ROOT, START, Application, error, load
from .verify_data import verify_data

LOG = logging.getLogger(__name__)
STATIC = {
    "/": ("index.html", "text/html"),
    "/app.js": ("app.js", "text/javascript"),
    "/reference.css": ("reference.css", "text/css"),
    "/app.css": ("app.css", "text/css"),
    "/aion-mark.svg": ("aion-mark.svg", "image/svg+xml"),
    "/offline": ("offline.html", "text/html"),
}


class Handler(BaseHTTPRequestHandler):
    def send_data(self, data, mime="application/json", status=200, headers=None):
        if isinstance(data, dict):
            data = json.dumps(data, default=str, ensure_ascii=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        if self.path != "/offline":
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'",
            )
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

    def cookie_token(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
            return cookie[SESSION_COOKIE].value if SESSION_COOKIE in cookie else None
        except (KeyError, ValueError):
            return None

    def current_user(self):
        user_id = self.server.identity.user_for_session(self.cookie_token())
        return self.server.identity.profile(user_id) if user_id else None

    def require_user(self):
        user = self.current_user()
        if user is None:
            self.send_data({"error": "SIGN_IN_REQUIRED", "message": "Sign in to use this workspace."}, status=401)
            return None
        return user

    def read_json(self, maximum=8192):
        size = int(self.headers.get("Content-Length", "0"))
        if self.headers.get_content_type() != "application/json" or not 0 < size <= maximum:
            raise ValueError("Provide a bounded application/json request.")
        payload = json.loads(self.rfile.read(size))
        if not isinstance(payload, dict):
            raise TypeError("Provide a JSON object.")
        return payload

    @staticmethod
    def session_cookie(token):
        return f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800"

    @staticmethod
    def expired_cookie():
        return f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"

    def local_origin(self):
        port = self.server.server_port
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        host = self.headers.get("Host")
        origin = self.headers.get("Origin")
        if host not in hosts or (origin is not None and origin != f"http://{host}"):
            self.send_data(
                error("FORBIDDEN", "Use this Command Center's loopback origin."),
                status=403,
            )
            return False
        return True

    def do_GET(self):
        if not self.local_origin():
            return
        if self.path == "/auth/github/start":
            token = self.cookie_token()
            if not self.server.identity.user_for_session(token):
                self.redirect("/?auth=required")
                return
            config = github_config()
            if not config["configured"]:
                self.redirect("/?github=not-configured#profile")
                return
            state = secrets.token_urlsafe(32)
            try:
                self.server.identity.start_oauth(token, state)
            except IdentityError:
                self.redirect("/?auth=required")
                return
            query = urllib.parse.urlencode({
                "client_id": config["client_id"],
                "redirect_uri": config["callback_url"],
                "state": state,
            })
            self.redirect("https://github.com/login/oauth/authorize?" + query)
            return
        if urllib.parse.urlsplit(self.path).path == "/auth/github/callback":
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            state = query.get("state", [""])[0]
            user_id = self.server.identity.consume_oauth_state(self.cookie_token(), state)
            if not user_id:
                self.redirect("/?github=state-failed#profile")
                return
            if query.get("error"):
                self.redirect("/?github=denied#profile")
                return
            code = query.get("code", [""])[0]
            if not code or len(code) > 2000:
                self.redirect("/?github=failed#profile")
                return
            try:
                github_user, repositories = exchange_github_code(code, state)
                self.server.identity.save_github(user_id, github_user, repositories)
            except IdentityError:
                LOG.warning("GitHub account connection failed")
                self.redirect("/?github=failed#profile")
                return
            self.redirect("/?github=connected#repository")
            return
        if self.path in STATIC:
            file, mime = STATIC[self.path]
            self.send_data((ROOT / "web" / file).read_bytes(), mime)
        elif self.path == "/api/catalogue":
            if not self.require_user():
                return
            self.send_data(self.server.app.catalogue())
        elif self.path == "/api/engineering":
            if not self.require_user():
                return
            self.send_data(
                {
                    "p2": self.server.data_report,
                    "verification": load(ROOT / "VALIDATION.json")
                    if (ROOT / "VALIDATION.json").exists()
                    else {},
                    "benchmark": load(ROOT / "verification/latencies.json")
                    if (ROOT / "verification/latencies.json").exists()
                    else {},
                }
            )
        elif self.path == "/api/llm-status":
            self.send_data(self.server.app.local_llm_status())
        elif self.path == "/api/auth/me":
            user = self.current_user()
            self.send_data({"authenticated": user is not None, "user": user})
        elif self.path == "/api/github/status":
            user = self.require_user()
            if user is None:
                return
            config = github_config()
            self.send_data({
                "configured": config["configured"],
                "connected": user["github"] is not None,
                "github": user["github"],
            })
        elif self.path == "/api/github/repos":
            user = self.require_user()
            if user is None:
                return
            snapshot = self.server.identity.github_repositories(user["id"])
            if snapshot is None:
                self.send_data({"error": "GITHUB_NOT_CONNECTED", "message": "Connect GitHub to load your public repositories."}, status=409)
            else:
                self.send_data(snapshot)
        elif self.path == "/api/history":
            user = self.require_user()
            if user is None:
                return
            self.send_data({"assessments": self.server.identity.list_assessments(user["id"])})
        elif self.path.startswith("/api/history/"):
            user = self.require_user()
            if user is None:
                return
            assessment_id = self.path.removeprefix("/api/history/")
            if not assessment_id or "/" in assessment_id or len(assessment_id) > 100:
                self.send_data({"error": "NOT_FOUND", "message": "This assessment is unavailable."}, status=404)
                return
            report = self.server.identity.assessment(user["id"], assessment_id)
            if report is None:
                self.send_data({"error": "NOT_FOUND", "message": "This assessment is unavailable."}, status=404)
            else:
                self.send_data(report)
        else:
            self.send_data(error("NOT_FOUND", "This route is unavailable."), status=404)

    def do_POST(self):
        if not self.local_origin():
            return
        try:
            if self.path in {
                "/api/auth/register", "/api/auth/login", "/api/auth/logout",
                "/api/auth/profile", "/api/github/disconnect",
            }:
                payload = self.read_json()
                identity = self.server.identity
                if self.path == "/api/auth/register":
                    if payload.keys() - {"display_name", "email", "password"}:
                        raise ValueError("Unknown account input.")
                    user_id = identity.create_account(
                        payload.get("display_name"), payload.get("email"), payload.get("password")
                    )
                    token = identity.create_session(user_id)
                    self.send_data(
                        {"authenticated": True, "user": identity.profile(user_id)},
                        headers={"Set-Cookie": self.session_cookie(token)},
                    )
                    return
                if self.path == "/api/auth/login":
                    if payload.keys() - {"email", "password"}:
                        raise ValueError("Unknown sign-in input.")
                    user_id = identity.authenticate(payload.get("email"), payload.get("password"))
                    token = identity.create_session(user_id)
                    self.send_data(
                        {"authenticated": True, "user": identity.profile(user_id)},
                        headers={"Set-Cookie": self.session_cookie(token)},
                    )
                    return
                if self.path == "/api/auth/logout":
                    if payload:
                        raise ValueError("Sign-out does not accept additional fields.")
                    identity.delete_session(self.cookie_token())
                    self.send_data({"signed_out": True}, headers={"Set-Cookie": self.expired_cookie()})
                    return
                user = self.require_user()
                if user is None:
                    return
                if self.path == "/api/auth/profile":
                    if payload.keys() - {"display_name", "email", "current_password", "new_password"}:
                        raise ValueError("Unknown profile input.")
                    updated = identity.update_profile(
                        user["id"], payload.get("display_name"), payload.get("email"),
                        payload.get("current_password"), payload.get("new_password"),
                    )
                    self.send_data({"user": updated})
                    return
                if payload:
                    raise ValueError("Disconnect does not accept additional fields.")
                identity.disconnect_github(user["id"])
                self.send_data({"disconnected": True})
                return
        except IdentityError as exc:
            self.send_data({"error": "ACCOUNT_ACTION_FAILED", "message": str(exc)}, status=400)
            return
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            self.send_data({"error": "INVALID_REQUEST", "message": str(exc)}, status=400)
            return
        if self.path != "/api/run":
            self.send_data(error("NOT_FOUND", "This route is unavailable."), status=404)
            return
        try:
            user = self.require_user()
            if user is None:
                return
            payload = self.read_json()
            valid = {
                "action",
                "cutoff",
                "key",
                "max_cost",
                "max_minutes",
                "scenario",
                "question",
                "repository_url",
            }
            if payload.keys() - valid:
                raise ValueError("Unknown application input.")
            action, cutoff, key = (
                payload.get(name) for name in ("action", "cutoff", "key")
            )
            if (
                not isinstance(action, str)
                or type(cutoff) is not int
                or (key is not None and (not isinstance(key, str) or len(key) > 200))
            ):
                raise ValueError("Provide an operation and exact integer cutoff.")
            app = self.server.app
            if action == "repository_assessment":
                response = app.repository_assessment(payload.get("repository_url"))
                self.server.identity.save_assessment(user["id"], response)
            elif action == "analyst":
                response = app.analyst(
                    payload.get("question"), payload.get("scenario"), cutoff
                )
            elif action == "graph":
                label = next(
                    (
                        name
                        for name, seq in app.manifest["cutoffs"].items()
                        if seq == cutoff
                    ),
                    "",
                )
                response = graph.inspect(label, runtime=app.runtime, record=key)
            elif action == "nexus-graph":
                if not 3 <= cutoff <= 13:
                    response = error(
                        "UNAVAILABLE_SCOPE",
                        "Select a D004-B NEXUS cutoff from 3 to 13.",
                    )
                else:
                    try:
                        observed = graph.legacy_nexus(
                            ROOT / "contributions/p3/integration/exports",
                            "synthetic:veritas:nexus-combined-main",
                            cutoff,
                        )
                        response = {"graph_status": "LIVE_NEO4J_D004B", **observed}
                    except graph.ERRORS:
                        response = {
                            "graph_status": "GRAPH_UNAVAILABLE",
                            "message": "D004-B projection is unavailable.",
                        }
            elif action == "admissions":
                response = app.admissions(cutoff)
            elif action == "reset":
                response = app.execute("combined", START)
            else:
                response = app.execute(
                    action,
                    cutoff,
                    key=key,
                    max_cost=payload.get("max_cost"),
                    max_minutes=payload.get("max_minutes"),
                )
        except AssessmentError as exc:
            self.send_data(
                error("ASSESSMENT_UNAVAILABLE", str(exc)),
                status=422,
            )
            return
        except IdentityError as exc:
            self.send_data(error("HISTORY_UNAVAILABLE", str(exc)), status=503)
            return
        except (TypeError, ValueError, OSError, RecursionError):
            self.send_data(
                error("INVALID_REQUEST", "The request or local fixture is invalid."),
                status=400,
            )
            return
        except Exception:
            LOG.exception("Runtime operation failed")
            self.send_data(
                error(
                    "ENGINE_UNAVAILABLE", "The runtime could not complete this read."
                ),
                status=503,
            )
            return
        self.send_data(response)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--refresh-projection", action="store_true")
    parser.add_argument("--validate-p2", action="store_true")
    args = parser.parse_args()
    if args.validate_p2:
        print(json.dumps(verify_data(), indent=2, sort_keys=True))
        return
    app = Application()
    if args.refresh_projection:
        print(json.dumps(graph.refresh(app.runtime), indent=2, sort_keys=True))
        return
    _ = app.runtime
    stored = ROOT / "verification/p2-replay.json"
    data = load(stored) if stored.is_file() else verify_data()
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        server.app, server.data_report = app, data
        server.identity = IdentityStore()
        print(
            f"AION Command Center  http://127.0.0.1:{server.server_port}/", flush=True
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()

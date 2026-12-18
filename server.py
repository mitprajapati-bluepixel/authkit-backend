#!/usr/bin/env python3
"""
AuthKit Cloud Backend Server (Zero-dependency Python 3 + SQLite + HMAC-SHA256 JWT).

Run:
    python3 server.py --port 8080
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

JWT_SECRET = os.environ.get("AUTHKIT_JWT_SECRET", "authkit_dev_secret_change_in_prod").encode("utf-8")
ACCESS_TOKEN_TTL_SECONDS = 900       # 15 minutes
REFRESH_TOKEN_TTL_SECONDS = 2592000  # 30 days
OTP_TTL_SECONDS = 300                # 5 minutes
FREE_PLAN_MAX_USERS = 50


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def sign_jwt(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    h_b64 = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(JWT_SECRET, signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{b64url_encode(sig)}"


def verify_jwt(token: str) -> dict | None:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        expected_sig = hmac.new(JWT_SECRET, signing_input, hashlib.sha256).digest()
        actual_sig = b64url_decode(parts[2])
        if not hmac.compare_digest(expected_sig, actual_sig):
            return None
        payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
        if payload.get("exp", 0) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    used_salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), used_salt.encode("utf-8"), 100_000)
    return dk.hex(), used_salt


class AuthKitDatabase:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self):
        with self.lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS developers (
                    id TEXT PRIMARY KEY,
                    email TEXT UNIQUE NOT NULL,
                    name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS projects (
                    id TEXT PRIMARY KEY,
                    developer_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    package_name TEXT NOT NULL,
                    plan TEXT NOT NULL,
                    api_key TEXT UNIQUE NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS end_users (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    identifier TEXT NOT NULL,
                    display_name TEXT,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    verified INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    UNIQUE(project_id, identifier)
                );
                CREATE TABLE IF NOT EXISTS otp_codes (
                    project_id TEXT NOT NULL,
                    identifier TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    code TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    PRIMARY KEY (project_id, identifier, purpose)
                );
                CREATE TABLE IF NOT EXISTS refresh_tokens (
                    token TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                );
                """
            )


class AuthKitHandler(BaseHTTPRequestHandler):
    db: AuthKitDatabase  # injected on class

    def log_message(self, format, *args):
        # Quiet clean logging
        pass

    def _send_cors_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-AuthKit-Key")

    def _send_json(self, status: int, body: dict):
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self._send_cors_headers()
        self.end_headers()
        self.wfile.write(payload)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw) if raw.strip() else {}

    def _bearer_token(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:].strip()
        return None

    def _require_developer(self) -> dict | None:
        token = self._bearer_token()
        if not token:
            self._send_json(401, {"message": "Missing Authorization header"})
            return None
        payload = verify_jwt(token)
        if not payload or payload.get("scope") != "portal":
            self._send_json(401, {"message": "Invalid or expired portal token"})
            return None
        return payload

    def _require_project(self) -> sqlite3.Row | None:
        api_key = self.headers.get("X-AuthKit-Key", "").strip()
        if not api_key:
            self._send_json(401, {"message": "Missing X-AuthKit-Key header"})
            return None
        with self.db.lock, self.db._connect() as conn:
            row = conn.execute("SELECT * FROM projects WHERE api_key = ?", (api_key,)).fetchone()
        if not row:
            self._send_json(403, {"message": "Invalid AuthKit project key"})
            return None
        return row

    def do_OPTIONS(self):
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/health":
            self._send_json(200, {"status": "ok", "service": "authkit-cloud"})
        elif path == "/portal/projects":
            self._handle_list_projects()
        elif path == "/portal/projects/users":
            self._handle_list_project_users(parse_qs(parsed.query))
        elif path == "/auth/verify-token":
            self._handle_verify_access_token()
        else:
            self._send_json(404, {"message": "Endpoint not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            data = self._read_json()
        except Exception:
            self._send_json(400, {"message": "Invalid JSON payload"})
            return

        routes = {
            "/portal/signup": self._handle_portal_signup,
            "/portal/login": self._handle_portal_login,
            "/portal/projects": self._handle_create_project,
            "/portal/projects/rotate-key": self._handle_rotate_key,
            "/auth/signup": self._handle_auth_signup,
            "/auth/login": self._handle_auth_login,
            "/auth/otp/verify": self._handle_auth_verify_otp,
            "/auth/otp/resend": self._handle_auth_resend_otp,
            "/auth/forgot-password": self._handle_auth_forgot,
            "/auth/reset-password": self._handle_auth_reset_password,
            "/auth/refresh": self._handle_auth_refresh,
            "/auth/logout": self._handle_auth_logout,
        }
        handler = routes.get(path)
        if handler:
            handler(data)
        else:
            self._send_json(404, {"message": "Endpoint not found"})

    # ---------------- Developer Portal Handlers ----------------

    def _handle_portal_signup(self, data: dict):
        email = str(data.get("email", "")).strip().lower()
        name = str(data.get("name", "")).strip() or email.split("@")[0]
        password = str(data.get("password", ""))
        if not email or len(password) < 6:
            self._send_json(400, {"message": "Valid email and password (min 6 chars) required"})
            return
        pw_hash, salt = hash_password(password)
        dev_id = f"dev_{secrets.token_hex(6)}"
        now = int(time.time())
        try:
            with self.db.lock, self.db._connect() as conn:
                conn.execute(
                    "INSERT INTO developers (id, email, name, password_hash, salt, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (dev_id, email, name, pw_hash, salt, now),
                )
        except sqlite3.IntegrityError:
            self._send_json(409, {"message": "Developer account already exists"})
            return
        token = sign_jwt({"sub": dev_id, "email": email, "name": name, "scope": "portal", "exp": now + 86400})
        self._send_json(201, {"token": token, "developer": {"id": dev_id, "email": email, "name": name}})

    def _handle_portal_login(self, data: dict):
        email = str(data.get("email", "")).strip().lower()
        password = str(data.get("password", ""))
        with self.db.lock, self.db._connect() as conn:
            dev = conn.execute("SELECT * FROM developers WHERE email = ?", (email,)).fetchone()
        if not dev:
            self._send_json(401, {"message": "Invalid email or password"})
            return
        pw_hash, _ = hash_password(password, dev["salt"])
        if not hmac.compare_digest(pw_hash, dev["password_hash"]):
            self._send_json(401, {"message": "Invalid email or password"})
            return
        now = int(time.time())
        token = sign_jwt({"sub": dev["id"], "email": dev["email"], "name": dev["name"], "scope": "portal", "exp": now + 86400})
        self._send_json(200, {"token": token, "developer": {"id": dev["id"], "email": dev["email"], "name": dev["name"]}})

    def _handle_list_projects(self):
        dev = self._require_developer()
        if not dev:
            return
        with self.db.lock, self.db._connect() as conn:
            rows = conn.execute(
                """
                SELECT p.*, (SELECT COUNT(*) FROM end_users u WHERE u.project_id = p.id) AS user_count
                FROM projects p WHERE p.developer_id = ? ORDER BY p.created_at DESC
                """,
                (dev["sub"],),
            ).fetchall()
        projects = [dict(r) for r in rows]
        self._send_json(200, {"projects": projects})

    def _handle_create_project(self, data: dict):
        dev = self._require_developer()
        if not dev:
            return
        name = str(data.get("name", "")).strip()
        package_name = str(data.get("packageName", "")).strip()
        plan = str(data.get("plan", "free")).strip().lower()
        if plan not in ("free", "premium"):
            self._send_json(400, {"message": "Plan must be 'free' or 'premium'"})
            return
        if not name or not package_name:
            self._send_json(400, {"message": "Project name and Android packageName are required"})
            return
        project_id = f"proj_{secrets.token_hex(6)}"
        prefix = "ak_pro_" if plan == "premium" else "ak_free_"
        api_key = prefix + secrets.token_hex(16)
        now = int(time.time())
        with self.db.lock, self.db._connect() as conn:
            conn.execute(
                "INSERT INTO projects (id, developer_id, name, package_name, plan, api_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (project_id, dev["sub"], name, package_name, plan, api_key, now),
            )
        self._send_json(
            201,
            {
                "project": {
                    "id": project_id,
                    "name": name,
                    "package_name": package_name,
                    "plan": plan,
                    "api_key": api_key,
                    "created_at": now,
                    "user_count": 0,
                }
            },
        )

    def _handle_rotate_key(self, data: dict):
        dev = self._require_developer()
        if not dev:
            return
        project_id = str(data.get("projectId", "")).strip()
        with self.db.lock, self.db._connect() as conn:
            proj = conn.execute(
                "SELECT * FROM projects WHERE id = ? AND developer_id = ?",
                (project_id, dev["sub"]),
            ).fetchone()
            if not proj:
                self._send_json(404, {"message": "Project not found"})
                return
            prefix = "ak_pro_" if proj["plan"] == "premium" else "ak_free_"
            new_key = prefix + secrets.token_hex(16)
            conn.execute("UPDATE projects SET api_key = ? WHERE id = ?", (new_key, project_id))
        self._send_json(200, {"api_key": new_key})

    def _handle_list_project_users(self, query: dict):
        dev = self._require_developer()
        if not dev:
            return
        project_id = (query.get("projectId") or [""])[0]
        with self.db.lock, self.db._connect() as conn:
            proj = conn.execute(
                "SELECT id FROM projects WHERE id = ? AND developer_id = ?",
                (project_id, dev["sub"]),
            ).fetchone()
            if not proj:
                self._send_json(404, {"message": "Project not found"})
                return
            users = conn.execute(
                "SELECT id, identifier, display_name, verified, created_at FROM end_users WHERE project_id = ? ORDER BY created_at DESC",
                (project_id,),
            ).fetchall()
        self._send_json(200, {"users": [dict(u) for u in users]})

    # ---------------- End-User SDK Auth Handlers ----------------

    def _issue_session(self, conn: sqlite3.Connection, user: sqlite3.Row, project: sqlite3.Row) -> dict:
        now = int(time.time())
        access_token = sign_jwt(
            {
                "sub": user["id"],
                "identifier": user["identifier"],
                "projectId": project["id"],
                "plan": project["plan"],
                "scope": "user",
                "exp": now + ACCESS_TOKEN_TTL_SECONDS,
            }
        )
        refresh_token = "rt_" + secrets.token_hex(24)
        conn.execute(
            "INSERT INTO refresh_tokens (token, user_id, project_id, expires_at, revoked) VALUES (?, ?, ?, ?, 0)",
            (refresh_token, user["id"], project["id"], now + REFRESH_TOKEN_TTL_SECONDS),
        )
        return {
            "accessToken": access_token,
            "refreshToken": refresh_token,
            "expiresInSeconds": ACCESS_TOKEN_TTL_SECONDS,
            "user": {
                "id": user["id"],
                "identifier": user["identifier"],
                "displayName": user["display_name"],
            },
        }

    def _handle_auth_signup(self, data: dict):
        project = self._require_project()
        if not project:
            return
        identifier = str(data.get("identifier", "")).strip()
        password = str(data.get("password", ""))
        full_name = data.get("fullName")
        channel = str(data.get("channel", "email")).lower()

        if channel == "phone" and project["plan"] != "premium":
            self._send_json(403, {"message": "Phone/SMS authentication requires a Premium AuthKit key."})
            return
        if not identifier or not password:
            self._send_json(400, {"message": "Identifier and password are required"})
            return

        pw_hash, salt = hash_password(password)
        user_id = f"usr_{secrets.token_hex(6)}"
        now = int(time.time())
        otp = f"{secrets.randbelow(900000) + 100000}"

        with self.db.lock, self.db._connect() as conn:
            if project["plan"] == "free":
                count = conn.execute("SELECT COUNT(*) FROM end_users WHERE project_id = ?", (project["id"],)).fetchone()[0]
                if count >= FREE_PLAN_MAX_USERS:
                    self._send_json(402, {"message": "Free tier user limit reached. Upgrade to Premium."})
                    return
            try:
                conn.execute(
                    "INSERT INTO end_users (id, project_id, identifier, display_name, password_hash, salt, verified, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
                    (user_id, project["id"], identifier, full_name, pw_hash, salt, now),
                )
            except sqlite3.IntegrityError:
                self._send_json(409, {"message": "An account with this identifier already exists."})
                return

            conn.execute(
                "INSERT OR REPLACE INTO otp_codes (project_id, identifier, purpose, code, expires_at) VALUES (?, ?, 'signup', ?, ?)",
                (project["id"], identifier, otp, now + OTP_TTL_SECONDS),
            )

        self._send_json(201, {"status": "otp_required", "debugOtp": otp})

    def _handle_auth_login(self, data: dict):
        project = self._require_project()
        if not project:
            return
        identifier = str(data.get("identifier", "")).strip()
        password = str(data.get("password", ""))
        with self.db.lock, self.db._connect() as conn:
            user = conn.execute(
                "SELECT * FROM end_users WHERE project_id = ? AND identifier = ?",
                (project["id"], identifier),
            ).fetchone()
            if not user:
                self._send_json(401, {"message": "Invalid credentials"})
                return
            pw_hash, _ = hash_password(password, user["salt"])
            if not hmac.compare_digest(pw_hash, user["password_hash"]):
                self._send_json(401, {"message": "Invalid credentials"})
                return
            session = self._issue_session(conn, user, project)
        self._send_json(200, session)

    def _handle_auth_verify_otp(self, data: dict):
        project = self._require_project()
        if not project:
            return
        identifier = str(data.get("identifier", "")).strip()
        otp = str(data.get("otp", "")).strip()
        purpose = str(data.get("purpose", "signup")).lower()
        now = int(time.time())

        with self.db.lock, self.db._connect() as conn:
            row = conn.execute(
                "SELECT * FROM otp_codes WHERE project_id = ? AND identifier = ? AND purpose = ?",
                (project["id"], identifier, purpose),
            ).fetchone()
            if not row or row["expires_at"] < now or not hmac.compare_digest(row["code"], otp):
                self._send_json(400, {"message": "Invalid or expired verification code"})
                return

            conn.execute(
                "DELETE FROM otp_codes WHERE project_id = ? AND identifier = ? AND purpose = ?",
                (project["id"], identifier, purpose),
            )

            if purpose == "signup":
                conn.execute(
                    "UPDATE end_users SET verified = 1 WHERE project_id = ? AND identifier = ?",
                    (project["id"], identifier),
                )
                user = conn.execute(
                    "SELECT * FROM end_users WHERE project_id = ? AND identifier = ?",
                    (project["id"], identifier),
                ).fetchone()
                session = self._issue_session(conn, user, project)
                self._send_json(200, session)
                return

        self._send_json(200, {"verified": True})

    def _handle_auth_resend_otp(self, data: dict):
        project = self._require_project()
        if not project:
            return
        identifier = str(data.get("identifier", "")).strip()
        purpose = str(data.get("purpose", "signup")).lower()
        now = int(time.time())
        otp = f"{secrets.randbelow(900000) + 100000}"
        with self.db.lock, self.db._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO otp_codes (project_id, identifier, purpose, code, expires_at) VALUES (?, ?, ?, ?, ?)",
                (project["id"], identifier, purpose, otp, now + OTP_TTL_SECONDS),
            )
        self._send_json(200, {"sent": True, "debugOtp": otp})

    def _handle_auth_forgot(self, data: dict):
        project = self._require_project()
        if not project:
            return
        identifier = str(data.get("identifier", "")).strip()
        now = int(time.time())
        otp = f"{secrets.randbelow(900000) + 100000}"
        with self.db.lock, self.db._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO otp_codes (project_id, identifier, purpose, code, expires_at) VALUES (?, ?, 'forgotpassword', ?, ?)",
                (project["id"], identifier, otp, now + OTP_TTL_SECONDS),
            )
        self._send_json(200, {"sent": True, "debugOtp": otp})

    def _handle_auth_reset_password(self, data: dict):
        project = self._require_project()
        if not project:
            return
        identifier = str(data.get("identifier", "")).strip()
        new_password = str(data.get("newPassword", ""))
        if not identifier or not new_password:
            self._send_json(400, {"message": "Identifier and newPassword are required"})
            return
        pw_hash, salt = hash_password(new_password)
        with self.db.lock, self.db._connect() as conn:
            cur = conn.execute(
                "UPDATE end_users SET password_hash = ?, salt = ? WHERE project_id = ? AND identifier = ?",
                (pw_hash, salt, project["id"], identifier),
            )
            if cur.rowcount == 0:
                self._send_json(404, {"message": "Account not found"})
                return
        self._send_json(200, {"reset": True})

    def _handle_auth_refresh(self, data: dict):
        project = self._require_project()
        if not project:
            return
        refresh_token = str(data.get("refreshToken", "")).strip()
        now = int(time.time())
        with self.db.lock, self.db._connect() as conn:
            rt = conn.execute(
                "SELECT * FROM refresh_tokens WHERE token = ? AND project_id = ? AND revoked = 0",
                (refresh_token, project["id"]),
            ).fetchone()
            if not rt or rt["expires_at"] < now:
                self._send_json(401, {"message": "Invalid or expired refresh token"})
                return
            user = conn.execute("SELECT * FROM end_users WHERE id = ?", (rt["user_id"],)).fetchone()
            if not user:
                self._send_json(401, {"message": "User not found"})
                return
            conn.execute("UPDATE refresh_tokens SET revoked = 1 WHERE token = ?", (refresh_token,))
            session = self._issue_session(conn, user, project)
        self._send_json(200, session)

    def _handle_auth_logout(self, data: dict):
        project = self._require_project()
        if not project:
            return
        token = self._bearer_token()
        if token:
            payload = verify_jwt(token)
            if payload:
                with self.db.lock, self.db._connect() as conn:
                    conn.execute(
                        "UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ? AND project_id = ?",
                        (payload["sub"], project["id"]),
                    )
        self._send_json(200, {"loggedOut": True})

    def _handle_verify_access_token(self):
        token = self._bearer_token()
        if not token:
            self._send_json(401, {"valid": False, "message": "Missing Bearer token"})
            return
        payload = verify_jwt(token)
        if not payload or payload.get("scope") != "user":
            self._send_json(401, {"valid": False, "message": "Invalid or expired token"})
            return
        self._send_json(200, {"valid": True, "claims": payload})


def create_server(host: str, port: int, db_path: str) -> ThreadingHTTPServer:
    db = AuthKitDatabase(db_path)

    class BoundHandler(AuthKitHandler):
        pass

    BoundHandler.db = db
    return ThreadingHTTPServer((host, port), BoundHandler)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AuthKit Cloud Backend Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--db", default="authkit_cloud.db")
    args = parser.parse_args()

    server = create_server(args.host, args.port, args.db)
    print(f"AuthKit Cloud Backend listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()

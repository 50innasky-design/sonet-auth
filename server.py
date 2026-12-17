"""
!SONET auth server - KeyAuth-style licensing over plain HTTP.

Endpoints
  POST /api/register   {username,password,key,hwid}
  POST /api/login      {username,password,hwid}
  POST /api/validate   {username,hwid,session}
  POST /api/logout     {session}
  GET  /api/health

Admin (header  X-Admin-Key: <ADMIN_KEY>)
  POST /api/admin/key      {days,note}          -> mint a license key
  POST /api/admin/keys                          -> list keys
  POST /api/admin/revoke   {key}                -> kill a key
  POST /api/admin/users                         -> list accounts
  POST /api/admin/reset_hwid {username}         -> unbind a machine
  POST /api/admin/ban      {username,ban:true}  -> ban / unban
"""
import json
import os
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB_PATH = os.environ.get("DB_PATH", "").strip()
if not DB_PATH:
    DB_PATH = "/data/sonet_auth.db" if os.path.isdir("/data") else "sonet_auth.db"
ADMIN_KEY = os.environ.get("ADMIN_KEY", "").strip()
if not ADMIN_KEY:
    # No key configured: generate one and persist it beside the database so the
    # deploy works with zero setup. It is printed to the Railway logs.
    _keyfile = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)) or ".", "admin_key.txt")
    try:
        if os.path.exists(_keyfile):
            ADMIN_KEY = open(_keyfile, "r", encoding="utf-8").read().strip()
        if not ADMIN_KEY:
            ADMIN_KEY = secrets.token_urlsafe(32)
            with open(_keyfile, "w", encoding="utf-8") as fh:
                fh.write(ADMIN_KEY)
    except Exception:
        ADMIN_KEY = secrets.token_urlsafe(32)
SESSION_HOURS = int(os.environ.get("SESSION_HOURS", "72"))
PORT = int(os.environ.get("PORT", "8080"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  username   TEXT PRIMARY KEY,
  pw_hash    TEXT NOT NULL,
  pw_salt    TEXT NOT NULL,
  hwid       TEXT,
  key_used   TEXT,
  expires_at INTEGER NOT NULL,
  banned     INTEGER NOT NULL DEFAULT 0,
  role       TEXT NOT NULL DEFAULT 'member',
  created_at INTEGER NOT NULL,
  last_seen  INTEGER
);
CREATE TABLE IF NOT EXISTS keys (
  key        TEXT PRIMARY KEY,
  days       INTEGER NOT NULL,
  note       TEXT,
  used_by    TEXT,
  used_at    INTEGER,
  revoked    INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token      TEXT PRIMARY KEY,
  username   TEXT NOT NULL,
  hwid       TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(username);
"""


# ---------------------------------------------------------------- helpers
def now():
    return int(time.time())


def db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db() as c:
        c.executescript(SCHEMA)


def hash_pw(pw, salt=None):
    import hashlib
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt.encode("utf-8"), 120000)
    return h.hex(), salt


def check_pw(pw, stored, salt):
    h, _ = hash_pw(pw, salt)
    return secrets.compare_digest(h, stored)


def mint_key(days, note=""):
    raw = secrets.token_hex(4).upper()
    return "SONET-%s-%s-%s-%s" % (raw[:4], raw[4:8], secrets.token_hex(2).upper(), secrets.token_hex(2).upper())


def iso(ts):
    if not ts:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


# ---------------------------------------------------------------- core
def api_register(body):
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    key = (body.get("key") or "").strip().upper()
    hwid = (body.get("hwid") or "").strip()

    if len(username) < 3 or len(username) > 32:
        return 400, {"success": False, "message": "username must be 3-32 characters"}
    if len(password) < 3:
        return 400, {"success": False, "message": "password too short"}
    if not hwid:
        return 400, {"success": False, "message": "missing hwid"}
    if not key:
        return 400, {"success": False, "message": "license key required"}

    with db() as c:
        row = c.execute("SELECT * FROM keys WHERE key=?", (key,)).fetchone()
        if not row:
            return 404, {"success": False, "message": "invalid license key"}
        if row["revoked"]:
            return 403, {"success": False, "message": "license key revoked"}
        if row["used_by"]:
            return 409, {"success": False, "message": "license key already used"}

        if c.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            return 409, {"success": False, "message": "username taken"}

        pw_hash, salt = hash_pw(password)
        expires = now() + row["days"] * 86400
        c.execute(
            "INSERT INTO users(username,pw_hash,pw_salt,hwid,key_used,expires_at,banned,role,created_at,last_seen)"
            " VALUES(?,?,?,?,?,?,0,'member',?,?)",
            (username, pw_hash, salt, hwid, key, expires, now(), now()),
        )
        c.execute("UPDATE keys SET used_by=?, used_at=? WHERE key=?", (username, now(), key))

    return 200, {
        "success": True,
        "message": "account created",
        "username": username,
        "role": "member",
        "expires_at": iso(expires),
        "expires_unix": expires,
    }


def _issue_session(c, username, hwid):
    token = secrets.token_urlsafe(32)
    exp = now() + SESSION_HOURS * 3600
    c.execute(
        "INSERT INTO sessions(token,username,hwid,created_at,expires_at) VALUES(?,?,?,?,?)",
        (token, username, hwid, now(), exp),
    )
    return token, exp


def api_login(body):
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    hwid = (body.get("hwid") or "").strip()

    with db() as c:
        row = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not row or not check_pw(password, row["pw_hash"], row["pw_salt"]):
            return 401, {"success": False, "message": "invalid credentials"}
        if row["banned"]:
            return 403, {"success": False, "message": "account banned"}
        if row["expires_at"] < now():
            return 403, {"success": False, "message": "subscription expired"}
        if row["hwid"] and hwid and row["hwid"] != hwid:
            return 403, {"success": False, "message": "hwid mismatch - this account is bound to another machine"}

        if not row["hwid"] and hwid:
            c.execute("UPDATE users SET hwid=? WHERE username=?", (hwid, username))

        token, exp = _issue_session(c, username, hwid or row["hwid"] or "")
        c.execute("UPDATE users SET last_seen=? WHERE username=?", (now(), username))

        return 200, {
            "success": True,
            "message": "ok",
            "username": username,
            "role": row["role"],
            "session": token,
            "expires_at": iso(row["expires_at"]),
            "expires_unix": row["expires_at"],
            "hwid": row["hwid"] or hwid,
        }


def api_validate(body):
    token = body.get("session") or ""
    hwid = (body.get("hwid") or "").strip()
    with db() as c:
        row = c.execute("SELECT * FROM sessions WHERE token=?", (token,)).fetchone()
        if not row:
            return 401, {"success": False, "message": "invalid session"}
        if row["expires_at"] < now():
            c.execute("DELETE FROM sessions WHERE token=?", (token,))
            return 401, {"success": False, "message": "session expired"}
        if hwid and row["hwid"] and row["hwid"] != hwid:
            return 403, {"success": False, "message": "hwid mismatch"}

        user = c.execute("SELECT * FROM users WHERE username=?", (row["username"],)).fetchone()
        if not user or user["banned"]:
            return 403, {"success": False, "message": "account banned"}
        if user["expires_at"] < now():
            return 403, {"success": False, "message": "subscription expired"}

        return 200, {
            "success": True,
            "username": user["username"],
            "role": user["role"],
            "expires_at": iso(user["expires_at"]),
            "expires_unix": user["expires_at"],
            "session_expires": iso(row["expires_at"]),
        }


def api_logout(body):
    with db() as c:
        c.execute("DELETE FROM sessions WHERE token=?", (body.get("session") or "",))
    return 200, {"success": True}


# ---------------------------------------------------------------- admin
def admin_key(body):
    days = int(body.get("days") or 30)
    note = (body.get("note") or "")[:120]
    k = mint_key(days, note)
    with db() as c:
        c.execute("INSERT INTO keys(key,days,note,revoked,created_at) VALUES(?,?,?,0,?)", (k, days, note, now()))
    return 200, {"success": True, "key": k, "days": days}


def admin_keys(_body):
    with db() as c:
        rows = c.execute("SELECT * FROM keys ORDER BY created_at DESC LIMIT 500").fetchall()
    return 200, {"success": True, "keys": [
        {"key": r["key"], "days": r["days"], "note": r["note"], "used_by": r["used_by"],
         "revoked": bool(r["revoked"]), "created_at": iso(r["created_at"])} for r in rows
    ]}


def admin_revoke(body):
    with db() as c:
        c.execute("UPDATE keys SET revoked=1 WHERE key=?", ((body.get("key") or "").upper(),))
    return 200, {"success": True}


def admin_users(_body):
    with db() as c:
        rows = c.execute("SELECT * FROM users ORDER BY created_at DESC LIMIT 500").fetchall()
    return 200, {"success": True, "users": [
        {"username": r["username"], "role": r["role"], "hwid": r["hwid"],
         "banned": bool(r["banned"]), "expires_at": iso(r["expires_at"]),
         "last_seen": iso(r["last_seen"]), "key_used": r["key_used"]} for r in rows
    ]}


def admin_reset_hwid(body):
    with db() as c:
        c.execute("UPDATE users SET hwid=NULL WHERE username=?", (body.get("username") or "",))
    return 200, {"success": True}


def admin_ban(body):
    with db() as c:
        c.execute("UPDATE users SET banned=? WHERE username=?",
                  (1 if body.get("ban") else 0, body.get("username") or ""))
    return 200, {"success": True}


ADMIN_ROUTES = {
    "/api/admin/key": admin_key,
    "/api/admin/keys": admin_keys,
    "/api/admin/revoke": admin_revoke,
    "/api/admin/users": admin_users,
    "/api/admin/reset_hwid": admin_reset_hwid,
    "/api/admin/ban": admin_ban,
}

ROUTES = {
    "/api/register": api_register,
    "/api/login": api_login,
    "/api/validate": api_validate,
    "/api/logout": api_logout,
}


# ---------------------------------------------------------------- http
class Handler(BaseHTTPRequestHandler):
    server_version = "SONETAuth/1.0"

    def _send(self, code, payload):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Admin-Key")
        self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self):
        self._send(204, {})

    def do_GET(self):
        if self.path.split("?")[0] in ("/", "/api/health"):
            self._send(200, {"success": True, "service": "!SONET auth", "time": iso(now())})
        else:
            self._send(404, {"success": False, "message": "not found"})

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return self._send(400, {"success": False, "message": "bad json"})

        path = self.path.split("?")[0]

        if path in ADMIN_ROUTES:
            if not ADMIN_KEY or self.headers.get("X-Admin-Key") != ADMIN_KEY:
                return self._send(401, {"success": False, "message": "admin key required"})
            code, payload = ADMIN_ROUTES[path](body)
            return self._send(code, payload)

        fn = ROUTES.get(path)
        if not fn:
            return self._send(404, {"success": False, "message": "not found"})
        code, payload = fn(body)
        return self._send(code, payload)

    def log_message(self, fmt, *args):
        print("[%s] %s" % (self.log_date_time_string(), fmt % args), flush=True)


def main():
    init_db()
    print("=" * 62, flush=True)
    print(" ADMIN KEY (use this to mint license keys):", flush=True)
    print("   " + ADMIN_KEY, flush=True)
    print("=" * 62, flush=True)
    print("!SONET auth listening on 0.0.0.0:%d (db=%s)" % (PORT, DB_PATH), flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()

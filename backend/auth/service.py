"""
PhantomGuard - passwordless authentication (email + one-time code).

Design notes, because auth is the part that is easy to get subtly wrong:

  * No passwords are stored, so there is nothing to leak or reuse.
  * One-time codes are stored as a salted SHA-256 hash, never in plaintext, so a
    stolen database does not hand an attacker a working login code.
  * Codes expire in 10 minutes, are single-use, and allow 5 wrong attempts
    before being burned.
  * Requests are rate-limited per email and per IP, so the endpoint cannot be
    used to spam someone's inbox or to brute-force codes.
  * Verification compares with hmac.compare_digest, which is constant-time.
  * Sessions are opaque 256-bit random tokens; only their hash is stored, so the
    database never holds anything that can be replayed as a session.

Everything lives in the same local SQLite file as the rest of the system.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
import uuid
from typing import Any

from learning import store

CODE_TTL = int(os.environ.get("PG_OTP_TTL", "600"))            # 10 minutes
SESSION_TTL = int(os.environ.get("PG_SESSION_TTL", str(30 * 86400)))
MAX_ATTEMPTS = 5
RESEND_COOLDOWN = 45          # seconds between codes for one address
MAX_PER_HOUR_EMAIL = 6
MAX_PER_HOUR_IP = 20

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s.]+\.[^@\s]{2,}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    display_name  TEXT,
    created_at    REAL NOT NULL,
    last_login_at REAL,
    is_owner      INTEGER DEFAULT 0,
    consent       TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email);

CREATE TABLE IF NOT EXISTS otp_codes (
    id          TEXT PRIMARY KEY,
    email       TEXT NOT NULL,
    code_hash   TEXT NOT NULL,
    salt        TEXT NOT NULL,
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    attempts    INTEGER DEFAULT 0,
    consumed    INTEGER DEFAULT 0,
    request_ip  TEXT
);
CREATE INDEX IF NOT EXISTS idx_otp_email ON otp_codes(email, created_at DESC);

CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT PRIMARY KEY,
    token_hash  TEXT NOT NULL UNIQUE,
    user_id     TEXT NOT NULL,
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    last_seen   REAL,
    user_agent  TEXT,
    FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_user  ON sessions(user_id);
"""

_ready = False


class AuthError(Exception):
    """Raised with a message safe to show the user."""

    def __init__(self, message: str, status: int = 400, retry_after: int | None = None):
        super().__init__(message)
        self.message = message
        self.status = status
        self.retry_after = retry_after


def conn() -> sqlite3.Connection:
    global _ready
    c = store.connect()
    if not _ready:
        c.executescript(SCHEMA)
        c.commit()
        _ready = True
    return c


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def normalise_email(email: str) -> str:
    email = (email or "").strip().lower()
    if not EMAIL_RE.match(email) or len(email) > 254:
        raise AuthError("That does not look like a valid email address.")
    return email


def _hash(value: str, salt: str) -> str:
    return hashlib.sha256((salt + value).encode("utf-8")).hexdigest()


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _generate_code() -> str:
    """A 6-digit code from a cryptographically secure source."""
    return f"{secrets.randbelow(1_000_000):06d}"


# --------------------------------------------------------------------------
# users
# --------------------------------------------------------------------------
def get_user_by_email(email: str) -> dict | None:
    row = conn().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    return _user(row) if row else None


def get_user(user_id: str) -> dict | None:
    row = conn().execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    return _user(row) if row else None


def _user(row: sqlite3.Row) -> dict:
    import json
    d = dict(row)
    try:
        d["consent"] = json.loads(d.get("consent") or "null")
    except Exception:
        d["consent"] = None
    d["is_owner"] = bool(d.get("is_owner"))
    return d


def ensure_user(email: str) -> dict:
    c = conn()
    existing = get_user_by_email(email)
    if existing:
        return existing
    # the first account created on a machine is its owner
    first = c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    uid = uuid.uuid4().hex[:16]
    c.execute(
        "INSERT INTO users (id, email, display_name, created_at, is_owner) "
        "VALUES (?,?,?,?,?)",
        (uid, email, email.split("@")[0], time.time(), 1 if first else 0),
    )
    c.commit()
    store.record_event("auth", f"New account created for {email}", severity="info")
    return get_user_by_email(email)   # type: ignore[return-value]


def set_display_name(user_id: str, name: str) -> None:
    conn().execute("UPDATE users SET display_name=? WHERE id=?",
                   ((name or "").strip()[:80], user_id))
    conn().commit()


def list_users() -> list[dict]:
    return [_user(r) for r in conn().execute(
        "SELECT * FROM users ORDER BY created_at ASC").fetchall()]


# --------------------------------------------------------------------------
# consent
# --------------------------------------------------------------------------
def set_consent(user_id: str, grants: dict[str, bool], version: str = "1") -> dict:
    """Record exactly what the user agreed to, and when."""
    import json
    record = {
        "granted_at": time.time(),
        "version": version,
        "monitoring": bool(grants.get("monitoring")),
        "clipboard": bool(grants.get("clipboard")),
        "folders": bool(grants.get("folders")),
        "inbox": bool(grants.get("inbox")),
        "learning": bool(grants.get("learning", True)),
    }
    conn().execute("UPDATE users SET consent=? WHERE id=?",
                   (json.dumps(record), user_id))
    conn().commit()
    granted = [k for k, v in record.items() if v is True]
    store.record_event("consent", f"Monitoring permission updated: {', '.join(granted) or 'none'}",
                       severity="info", data={"user_id": user_id, **record})
    return record


def revoke_consent(user_id: str) -> None:
    conn().execute("UPDATE users SET consent=NULL WHERE id=?", (user_id,))
    conn().commit()
    store.record_event("consent", "Monitoring permission revoked", severity="warning",
                       data={"user_id": user_id})


def consent_owner() -> dict | None:
    """The account that currently authorises the device-level agent."""
    for u in list_users():
        if (u.get("consent") or {}).get("monitoring"):
            return u
    return None


# --------------------------------------------------------------------------
# one-time codes
# --------------------------------------------------------------------------
def request_code(email: str, ip: str | None = None) -> tuple[str, dict]:
    """Create a one-time code. Returns (code, info). The caller emails the code —
    it is never persisted in plaintext and never returned to the browser in
    production mode."""
    email = normalise_email(email)
    c = conn()
    now = time.time()

    last = c.execute(
        "SELECT created_at FROM otp_codes WHERE email=? ORDER BY created_at DESC LIMIT 1",
        (email,),
    ).fetchone()
    if last and now - last["created_at"] < RESEND_COOLDOWN:
        wait = int(RESEND_COOLDOWN - (now - last["created_at"]))
        raise AuthError(f"A code was just sent. Try again in {wait} seconds.",
                        status=429, retry_after=wait)

    hour_ago = now - 3600
    n_email = c.execute(
        "SELECT COUNT(*) FROM otp_codes WHERE email=? AND created_at>?",
        (email, hour_ago)).fetchone()[0]
    if n_email >= MAX_PER_HOUR_EMAIL:
        raise AuthError("Too many codes requested for this address. Try again later.",
                        status=429, retry_after=900)
    if ip:
        n_ip = c.execute(
            "SELECT COUNT(*) FROM otp_codes WHERE request_ip=? AND created_at>?",
            (ip, hour_ago)).fetchone()[0]
        if n_ip >= MAX_PER_HOUR_IP:
            raise AuthError("Too many sign-in attempts from this device. Try again later.",
                            status=429, retry_after=900)

    # invalidate anything still outstanding for this address
    c.execute("UPDATE otp_codes SET consumed=1 WHERE email=? AND consumed=0", (email,))

    code = _generate_code()
    salt = secrets.token_hex(16)
    c.execute(
        "INSERT INTO otp_codes (id, email, code_hash, salt, created_at, expires_at, request_ip) "
        "VALUES (?,?,?,?,?,?,?)",
        (uuid.uuid4().hex[:16], email, _hash(code, salt), salt, now, now + CODE_TTL, ip),
    )
    c.commit()
    return code, {"email": email, "expires_in": CODE_TTL, "resend_after": RESEND_COOLDOWN}


def verify_code(email: str, code: str, user_agent: str | None = None) -> dict:
    """Check a code and, on success, create a session. Returns
    {token, expires_at, user}."""
    email = normalise_email(email)
    code = (code or "").strip().replace(" ", "").replace("-", "")
    if not code.isdigit() or len(code) != 6:
        raise AuthError("Enter the 6-digit code from your email.")

    c = conn()
    row = c.execute(
        "SELECT * FROM otp_codes WHERE email=? AND consumed=0 "
        "ORDER BY created_at DESC LIMIT 1", (email,),
    ).fetchone()
    if row is None:
        raise AuthError("No active code for this address. Request a new one.")
    if time.time() > row["expires_at"]:
        c.execute("UPDATE otp_codes SET consumed=1 WHERE id=?", (row["id"],))
        c.commit()
        raise AuthError("That code has expired. Request a new one.")
    if row["attempts"] >= MAX_ATTEMPTS:
        c.execute("UPDATE otp_codes SET consumed=1 WHERE id=?", (row["id"],))
        c.commit()
        raise AuthError("Too many incorrect attempts. Request a new code.", status=429)

    if not hmac.compare_digest(_hash(code, row["salt"]), row["code_hash"]):
        c.execute("UPDATE otp_codes SET attempts=attempts+1 WHERE id=?", (row["id"],))
        c.commit()
        left = MAX_ATTEMPTS - (row["attempts"] + 1)
        raise AuthError(
            f"That code is not correct. {left} attempt{'s' if left != 1 else ''} left."
            if left > 0 else "Too many incorrect attempts. Request a new code."
        )

    c.execute("UPDATE otp_codes SET consumed=1 WHERE id=?", (row["id"],))
    c.commit()

    user = ensure_user(email)
    c.execute("UPDATE users SET last_login_at=? WHERE id=?", (time.time(), user["id"]))
    c.commit()
    session = create_session(user["id"], user_agent)
    store.record_event("auth", f"{email} signed in", severity="info",
                       data={"user_id": user["id"]})
    return {**session, "user": public_user(get_user(user["id"]) or user)}


# --------------------------------------------------------------------------
# sessions
# --------------------------------------------------------------------------
def create_session(user_id: str, user_agent: str | None = None) -> dict:
    token = secrets.token_urlsafe(32)
    now = time.time()
    expires = now + SESSION_TTL
    conn().execute(
        "INSERT INTO sessions (id, token_hash, user_id, created_at, expires_at, "
        "last_seen, user_agent) VALUES (?,?,?,?,?,?,?)",
        (uuid.uuid4().hex[:16], _token_hash(token), user_id, now, expires, now,
         (user_agent or "")[:200]),
    )
    conn().commit()
    return {"token": token, "expires_at": expires}


def user_for_token(token: str | None) -> dict | None:
    if not token:
        return None
    c = conn()
    row = c.execute(
        "SELECT * FROM sessions WHERE token_hash=?", (_token_hash(token),)
    ).fetchone()
    if row is None:
        return None
    if time.time() > row["expires_at"]:
        c.execute("DELETE FROM sessions WHERE id=?", (row["id"],))
        c.commit()
        return None
    c.execute("UPDATE sessions SET last_seen=? WHERE id=?", (time.time(), row["id"]))
    c.commit()
    return get_user(row["user_id"])


def revoke_token(token: str) -> None:
    conn().execute("DELETE FROM sessions WHERE token_hash=?", (_token_hash(token),))
    conn().commit()


def revoke_all_sessions(user_id: str) -> int:
    c = conn()
    n = c.execute("SELECT COUNT(*) FROM sessions WHERE user_id=?", (user_id,)).fetchone()[0]
    c.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    c.commit()
    return int(n)


def list_sessions(user_id: str) -> list[dict]:
    return [dict(r) for r in conn().execute(
        "SELECT id, created_at, expires_at, last_seen, user_agent FROM sessions "
        "WHERE user_id=? ORDER BY last_seen DESC", (user_id,)).fetchall()]


def cleanup() -> None:
    """Drop expired sessions and stale codes. Cheap; called at startup."""
    c = conn()
    now = time.time()
    c.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
    c.execute("DELETE FROM otp_codes WHERE expires_at < ?", (now - 86400,))
    c.commit()


# --------------------------------------------------------------------------
def public_user(user: dict) -> dict[str, Any]:
    """The shape the browser is allowed to see."""
    return {
        "id": user["id"],
        "email": user["email"],
        "display_name": user.get("display_name"),
        "created_at": user.get("created_at"),
        "last_login_at": user.get("last_login_at"),
        "is_owner": bool(user.get("is_owner")),
        "consent": user.get("consent"),
    }

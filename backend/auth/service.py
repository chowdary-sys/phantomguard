"""
PhantomGuard authentication (email/password, optional email/SMS OTP, and
security-question sign-in).

Design notes, because auth is the part that is easy to get subtly wrong:

  * Passwords use salted PBKDF2 hashes; plaintext is never stored.
  * One-time codes are stored as a salted SHA-256 hash, never in plaintext, so a
    stolen database does not hand an attacker a working login code.
  * Codes expire in 10 minutes, are single-use, and allow 5 wrong attempts
    before being burned.
  * Requests are rate-limited per email and per IP, so the endpoint cannot be
    used to spam someone's inbox or to brute-force codes.
  * Verification compares with hmac.compare_digest, which is constant-time.
  * Optional security answers are salted PBKDF2 hashes and are rate-limited.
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
import unicodedata
import uuid
from typing import Any

from learning import store

CODE_TTL = int(os.environ.get("PG_OTP_TTL", "600"))            # 10 minutes
SESSION_TTL = int(os.environ.get("PG_SESSION_TTL", str(30 * 86400)))
MAX_ATTEMPTS = 5
RESEND_COOLDOWN = 45          # seconds between codes for one address
MAX_PER_HOUR_EMAIL = 6
MAX_PER_HOUR_IP = 20
SECURITY_LOGIN_MAX_ATTEMPTS = 5
SECURITY_LOGIN_MAX_IP_ATTEMPTS = 25
SECURITY_LOGIN_WINDOW = 15 * 60
SECURITY_ANSWER_MIN_LENGTH = 8
SECURITY_ANSWER_MAX_LENGTH = 256
SECURITY_ANSWER_KDF_ITERATIONS = 600_000
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 256
PASSWORD_KDF_ITERATIONS = 600_000
MAX_REGISTRATIONS_PER_HOUR_IP = 10
PASSWORD_LOGIN_ERROR = "Email or password is incorrect."
SECURITY_LOGIN_ERROR = (
    "Sign-in details could not be verified. Use password sign-in if this "
    "method has not been set up, or wait before trying again."
)
SECURITY_QUESTIONS = {
    "first_school": "What was the name of your first school?",
    "first_pet": "What was the name of your first pet?",
    "birth_city": "What city were you born in?",
    "childhood_nickname": "What was your childhood nickname?",
    "private_phrase": "What private phrase did you choose for PhantomGuard?",
}


def dev_code_echo_enabled(env: dict[str, str] | None = None) -> bool:
    """Allow explicit local OTP echo, but never expose codes from Render."""
    settings = os.environ if env is None else env
    if settings.get("RENDER", "").strip().lower() == "true":
        return False
    return settings.get("PG_DEV_SHOW_CODE", "0").strip() == "1"


EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s.]+\.[^@\s]{2,}$")
# E.164: a leading +, a non-zero country code, 8 to 15 digits in total.
PHONE_RE = re.compile(r"^\+[1-9]\d{7,14}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    email         TEXT UNIQUE,
    phone         TEXT UNIQUE,
    display_name  TEXT,
    created_at    REAL NOT NULL,
    last_login_at REAL,
    is_owner      INTEGER DEFAULT 0,
    consent       TEXT,
    security_question_id TEXT,
    security_answer_salt TEXT,
    security_answer_hash TEXT,
    password_salt TEXT,
    password_hash TEXT,
    CHECK (email IS NOT NULL OR phone IS NOT NULL)
);
-- email and phone are already indexed by their UNIQUE constraints.

CREATE TABLE IF NOT EXISTS otp_codes (
    id          TEXT PRIMARY KEY,
    destination TEXT NOT NULL,              -- email address or E.164 phone
    channel     TEXT NOT NULL DEFAULT 'email',   -- email | sms
    code_hash   TEXT NOT NULL,
    salt        TEXT NOT NULL,
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    attempts    INTEGER DEFAULT 0,
    consumed    INTEGER DEFAULT 0,
    request_ip  TEXT
);
CREATE INDEX IF NOT EXISTS idx_otp_dest ON otp_codes(destination, created_at DESC);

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

CREATE TABLE IF NOT EXISTS security_login_attempts (
    bucket_key   TEXT PRIMARY KEY,
    attempts     INTEGER NOT NULL,
    window_start REAL NOT NULL,
    locked_until REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS account_registration_attempts (
    ip_hash    TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_registration_ip_time
    ON account_registration_attempts(ip_hash, created_at);
"""

_ready = False


class AuthError(Exception):
    """Raised with a message safe to show the user."""

    def __init__(self, message: str, status: int = 400, retry_after: int | None = None):
        super().__init__(message)
        self.message = message
        self.status = status
        self.retry_after = retry_after


def _migrate(c: sqlite3.Connection) -> None:
    """Bring existing account tables up to the current identity model.

    Idempotent: both steps check for the new column first, so starting the
    server repeatedly is harmless.
    """
    tables = {r["name"] for r in c.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}

    if "users" in tables:
        cols = {r["name"] for r in c.execute("PRAGMA table_info(users)")}
        if "phone" not in cols:
            # email was declared NOT NULL, which a phone-only account cannot
            # satisfy, and SQLite cannot drop NOT NULL in place. So rebuild the
            # table and copy every existing account across unchanged.
            c.execute("PRAGMA foreign_keys=OFF")     # must be outside a txn
            try:
                c.execute("BEGIN")
                c.execute("""
                    CREATE TABLE users_new (
                        id            TEXT PRIMARY KEY,
                        email         TEXT UNIQUE,
                        phone         TEXT UNIQUE,
                        display_name  TEXT,
                        created_at    REAL NOT NULL,
                        last_login_at REAL,
                        is_owner      INTEGER DEFAULT 0,
                        consent       TEXT,
                        security_question_id TEXT,
                        security_answer_salt TEXT,
                        security_answer_hash TEXT,
                        password_salt TEXT,
                        password_hash TEXT,
                        CHECK (email IS NOT NULL OR phone IS NOT NULL)
                    )""")
                c.execute("""
                    INSERT INTO users_new (id, email, display_name, created_at,
                                           last_login_at, is_owner, consent)
                    SELECT id, email, display_name, created_at, last_login_at,
                           is_owner, consent FROM users""")
                moved = c.execute("SELECT COUNT(*) FROM users_new").fetchone()[0]
                c.execute("DROP TABLE users")
                c.execute("ALTER TABLE users_new RENAME TO users")
                c.execute("COMMIT")
                print(f"[auth] users table migrated, {moved} account(s) kept; "
                      f"phone sign-in enabled", flush=True)
            except Exception:
                c.execute("ROLLBACK")
                raise
            finally:
                c.execute("PRAGMA foreign_keys=ON")

        cols = {r["name"] for r in c.execute("PRAGMA table_info(users)")}
        for column in ("security_question_id", "security_answer_salt",
                       "security_answer_hash", "password_salt", "password_hash"):
            if column not in cols:
                c.execute(f"ALTER TABLE users ADD COLUMN {column} TEXT")

    if "otp_codes" in tables:
        cols = {r["name"] for r in c.execute("PRAGMA table_info(otp_codes)")}
        if "destination" not in cols:
            # A code lives ten minutes, so there is nothing worth carrying
            # over. Anyone mid-sign-in simply asks for another.
            c.execute("DROP TABLE otp_codes")
            print("[auth] otp_codes rebuilt for two-channel sign-in", flush=True)


def conn() -> sqlite3.Connection:
    global _ready
    c = store.connect()
    if not _ready:
        _migrate(c)
        c.executescript(SCHEMA)
        c.commit()
        _ready = True
    return c


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def normalise_email(email: str) -> str:
    if not isinstance(email, str):
        raise AuthError("That does not look like a valid email address.")
    email = email.strip().lower()
    if not EMAIL_RE.match(email) or len(email) > 254:
        raise AuthError("That does not look like a valid email address.")
    return email


def default_country_code() -> str:
    """Read at call time so .env loading order and tests both work."""
    cc = (os.environ.get("PG_DEFAULT_COUNTRY_CODE") or "+91").strip()
    return cc if cc.startswith("+") else "+" + cc


def normalise_phone(phone: str) -> str:
    """To E.164, so the same handset always maps to the same account.

    '98765 43210', '098765-43210' and '+91 98765 43210' are one number, and
    storing them as written would let a single person create three accounts
    and see none of their own history.
    """
    cleaned = re.sub(r"[\s\-().]", "", (phone or "").strip())
    if cleaned.startswith("00"):                 # international access prefix
        cleaned = "+" + cleaned[2:]
    if not cleaned.startswith("+"):
        cleaned = default_country_code() + cleaned.lstrip("0")   # trunk prefix
    if not PHONE_RE.match(cleaned):
        raise AuthError("That does not look like a valid phone number. Include "
                        "the country code, for example +91 98765 43210.")
    return cleaned


def normalise_destination(value: str, channel: str | None = None) -> tuple[str, str]:
    """Returns (destination, channel), detecting the channel when not told."""
    value = (value or "").strip()
    if not value:
        raise AuthError("Enter your email address or phone number.")
    if channel not in (None, "", "email", "sms"):
        raise AuthError("Unknown sign-in channel.")
    if not channel:
        channel = "email" if "@" in value else "sms"
    if channel == "email":
        return normalise_email(value), "email"
    return normalise_phone(value), "sms"


def mask_destination(destination: str, channel: str) -> str:
    """For display and logs: enough to recognise, not enough to harvest."""
    if channel == "email":
        name, _, domain = destination.partition("@")
        head = name[:2] if len(name) > 3 else name[:1]
        return f"{head}{'*' * max(3, len(name) - len(head))}@{domain}"
    return f"{destination[:3]}{'*' * max(3, len(destination) - 6)}{destination[-3:]}"


def _hash(value: str, salt: str) -> str:
    return hashlib.sha256((salt + value).encode("utf-8")).hexdigest()


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _password_hash(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt),
        PASSWORD_KDF_ITERATIONS,
    ).hex()


def _validate_password(password: str) -> str:
    if not isinstance(password, str) or not (
        PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH
    ):
        raise AuthError(
            f"Use a password between {PASSWORD_MIN_LENGTH} and "
            f"{PASSWORD_MAX_LENGTH} characters."
        )
    return password


def _generate_code() -> str:
    """A 6-digit code from a cryptographically secure source."""
    return f"{secrets.randbelow(1_000_000):06d}"


# --------------------------------------------------------------------------
# users
# --------------------------------------------------------------------------
def get_user_by_email(email: str) -> dict | None:
    row = conn().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    return _user(row) if row else None


def get_user_by_phone(phone: str) -> dict | None:
    row = conn().execute("SELECT * FROM users WHERE phone=?", (phone,)).fetchone()
    return _user(row) if row else None


def get_user_by_destination(destination: str, channel: str) -> dict | None:
    return (get_user_by_email(destination) if channel == "email"
            else get_user_by_phone(destination))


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


def ensure_user(destination: str, channel: str = "email") -> dict:
    c = conn()
    existing = get_user_by_destination(destination, channel)
    if existing:
        return existing
    # the first account created on a machine is its owner
    first = c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    uid = uuid.uuid4().hex[:16]
    # Two explicit statements rather than interpolating a column name into SQL;
    # this is an auth path and should read as obviously safe.
    if channel == "email":
        c.execute(
            "INSERT INTO users (id, email, display_name, created_at, is_owner) "
            "VALUES (?,?,?,?,?)",
            (uid, destination, destination.split("@")[0], time.time(),
             1 if first else 0),
        )
    else:
        c.execute(
            "INSERT INTO users (id, phone, display_name, created_at, is_owner) "
            "VALUES (?,?,?,?,?)",
            (uid, destination, destination, time.time(), 1 if first else 0),
        )
    c.commit()
    store.record_event("auth", "New account created for "
                       + mask_destination(destination, channel), severity="info")
    return get_user_by_destination(destination, channel)   # type: ignore[return-value]


def _password_attempt_key(kind: str, value: str) -> str:
    digest = hashlib.sha256(
        f"phantomguard-password-login:{kind}:{value}".encode("utf-8")
    ).hexdigest()
    return f"{kind}:{digest}"


def register_password_account(email: str, password: str,
                              user_agent: str | None = None,
                              ip: str | None = None) -> dict:
    email = normalise_email(email)
    password = _validate_password(password)
    c = conn()
    now = time.time()
    uid = uuid.uuid4().hex[:16]
    token = secrets.token_urlsafe(32)
    expires = now + SESSION_TTL
    ip_hash = hashlib.sha256((ip or "unknown").encode("utf-8")).hexdigest()
    c.execute("BEGIN IMMEDIATE")
    try:
        c.execute(
            "DELETE FROM account_registration_attempts WHERE created_at<=?",
            (now - 3600,),
        )
        attempts = c.execute(
            "SELECT COUNT(*) FROM account_registration_attempts "
            "WHERE ip_hash=? AND created_at>?",
            (ip_hash, now - 3600),
        ).fetchone()[0]
        if attempts >= MAX_REGISTRATIONS_PER_HOUR_IP:
            raise AuthError("Too many accounts created from this network. Try again later.",
                            status=429, retry_after=3600)
        if c.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            raise AuthError("An account with that email already exists. Sign in instead.",
                            status=409)
        first = c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
        salt = secrets.token_hex(16)
        password_digest = _password_hash(password, salt)
        c.execute(
            "INSERT INTO users (id, email, display_name, created_at, is_owner, "
            "password_salt, password_hash) VALUES (?,?,?,?,?,?,?)",
            (uid, email, email.split("@", 1)[0][:80], now, int(first),
             salt, password_digest),
        )
        c.execute(
            "INSERT INTO sessions (id, token_hash, user_id, created_at, expires_at, "
            "last_seen, user_agent) VALUES (?,?,?,?,?,?,?)",
            (uuid.uuid4().hex[:16], _token_hash(token), uid, now, expires, now,
             (user_agent or "")[:200]),
        )
        c.execute(
            "INSERT INTO account_registration_attempts (ip_hash, created_at) "
            "VALUES (?,?)", (ip_hash, now),
        )
        c.commit()
    except sqlite3.IntegrityError as exc:
        if c.in_transaction:
            c.rollback()
        if get_user_by_email(email):
            raise AuthError(
                "An account with that email already exists. Sign in instead.",
                status=409,
            ) from exc
        raise
    except Exception:
        if c.in_transaction:
            c.rollback()
        raise

    store.record_event("auth", "New password account created for "
                       + mask_destination(email, "email"), severity="info")
    return {"token": token, "expires_at": expires,
            "user": public_user(get_user(uid) or {})}


def login_with_password(email: str, password: str, ip: str | None = None,
                        user_agent: str | None = None) -> dict:
    email = normalise_email(email)
    supplied = password if isinstance(password, str) else ""
    password_length_valid = PASSWORD_MIN_LENGTH <= len(supplied) <= PASSWORD_MAX_LENGTH
    candidate = supplied[:PASSWORD_MAX_LENGTH]
    ip_value = ip or "unknown"
    destination_key = _password_attempt_key(
        "destination_ip", email + "\0" + ip_value
    )
    ip_key = _password_attempt_key("ip", ip_value)
    keys = [destination_key, ip_key]
    now = time.time()
    c = conn()
    c.execute("BEGIN IMMEDIATE")
    try:
        _check_security_attempt_limit(c, keys, now)
        row = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        user = _user(row) if row else None
        salt = (user or {}).get("password_salt") or ("00" * 16)
        expected = (user or {}).get("password_hash") or ("00" * 32)
        actual = _password_hash(candidate, salt)
        matches = hmac.compare_digest(actual, expected)
        if not (user and user.get("password_hash") and matches
                and password_length_valid):
            _record_security_failure(c, keys, now)
            c.commit()
            raise AuthError(PASSWORD_LOGIN_ERROR, status=401)

        c.execute("DELETE FROM security_login_attempts WHERE bucket_key=?",
                  (destination_key,))
        c.execute("UPDATE users SET last_login_at=? WHERE id=?",
                  (now, user["id"]))
        token = secrets.token_urlsafe(32)
        expires = now + SESSION_TTL
        c.execute(
            "INSERT INTO sessions (id, token_hash, user_id, created_at, expires_at, "
            "last_seen, user_agent) VALUES (?,?,?,?,?,?,?)",
            (uuid.uuid4().hex[:16], _token_hash(token), user["id"], now, expires,
             now, (user_agent or "")[:200]),
        )
        c.commit()
    except Exception:
        if c.in_transaction:
            c.rollback()
        raise

    store.record_event("auth", f"{mask_destination(email, 'email')} signed in "
                       "with a password", severity="info",
                       data={"user_id": user["id"]})
    return {"token": token, "expires_at": expires,
            "user": public_user(get_user(user["id"]) or user)}


def set_password(user_id: str, current_password: str,
                 new_password: str) -> dict:
    new_password = _validate_password(new_password)
    user = get_user(user_id)
    if not user:
        raise AuthError("Account not found.", status=404)
    if user.get("password_hash"):
        current = current_password if isinstance(current_password, str) else ""
        salt = user.get("password_salt") or ("00" * 16)
        actual = _password_hash(current[:PASSWORD_MAX_LENGTH], salt)
        if not hmac.compare_digest(actual, user["password_hash"]):
            raise AuthError("Current password is incorrect.", status=401)

    salt = secrets.token_hex(16)
    digest = _password_hash(new_password, salt)
    conn().execute(
        "UPDATE users SET password_salt=?, password_hash=? WHERE id=?",
        (salt, digest, user_id),
    )
    conn().commit()
    store.record_event("auth", "Account password updated", severity="info",
                       data={"user_id": user_id})
    return get_user(user_id) or {}


def link_identifier(user_id: str, destination: str, channel: str) -> dict:
    """Add the other identifier to an existing account.

    Signing in by phone and later by email would otherwise produce two
    unconnected accounts with separate history.
    """
    taken = get_user_by_destination(destination, channel)
    if taken and taken["id"] != user_id:
        raise AuthError("That is already linked to another account.")
    c = conn()
    if channel == "email":
        c.execute("UPDATE users SET email=? WHERE id=?", (destination, user_id))
    else:
        c.execute("UPDATE users SET phone=? WHERE id=?", (destination, user_id))
    c.commit()
    store.record_event("auth", f"{channel} identifier linked to an account",
                       severity="info", data={"user_id": user_id})
    return get_user(user_id) or {}


def set_display_name(user_id: str, name: str) -> None:
    conn().execute("UPDATE users SET display_name=? WHERE id=?",
                   ((name or "").strip()[:80], user_id))
    conn().commit()


def _normalise_security_answer(answer: str) -> str:
    folded = unicodedata.normalize("NFKC", answer)
    return " ".join(folded.split()).casefold()


def _security_answer_hash(answer: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", answer.encode("utf-8"), bytes.fromhex(salt),
        SECURITY_ANSWER_KDF_ITERATIONS,
    ).hex()


def set_security_question(user_id: str, question_id: str, answer: str) -> dict:
    if not isinstance(question_id, str) or not isinstance(answer, str):
        raise AuthError("Enter a security question and answer.")
    question_id = (question_id or "").strip()
    if len(answer) > SECURITY_ANSWER_MAX_LENGTH:
        raise AuthError(
            f"Use a security answer between {SECURITY_ANSWER_MIN_LENGTH} and "
            f"{SECURITY_ANSWER_MAX_LENGTH} characters."
        )
    normalised = _normalise_security_answer(answer or "")
    if question_id not in SECURITY_QUESTIONS:
        raise AuthError("Choose a supported security question.")
    if not SECURITY_ANSWER_MIN_LENGTH <= len(normalised) <= SECURITY_ANSWER_MAX_LENGTH:
        raise AuthError(
            f"Use a security answer between {SECURITY_ANSWER_MIN_LENGTH} and "
            f"{SECURITY_ANSWER_MAX_LENGTH} characters."
        )
    salt = secrets.token_hex(16)
    answer_hash = _security_answer_hash(normalised, salt)
    c = conn()
    changed = c.execute(
        "UPDATE users SET security_question_id=?, security_answer_salt=?, "
        "security_answer_hash=? WHERE id=?",
        (question_id, salt, answer_hash, user_id),
    ).rowcount
    if not changed:
        raise AuthError("Account not found.", status=404)
    c.commit()
    store.record_event("auth", "Security-question sign-in was updated",
                       severity="info", data={"user_id": user_id})
    return get_user(user_id) or {}


def _security_attempt_key(kind: str, value: str) -> str:
    digest = hashlib.sha256(
        f"phantomguard-security-login:{kind}:{value}".encode("utf-8")
    ).hexdigest()
    return f"{kind}:{digest}"


def _check_security_attempt_limit(c: sqlite3.Connection, keys: list[str],
                                  now: float) -> None:
    c.execute(
        "DELETE FROM security_login_attempts WHERE window_start < ?",
        (now - SECURITY_LOGIN_WINDOW,),
    )
    for key in keys:
        row = c.execute(
            "SELECT attempts, window_start, locked_until "
            "FROM security_login_attempts WHERE bucket_key=?", (key,)
        ).fetchone()
        if not row:
            continue
        if row["locked_until"] > now:
            wait = max(1, int(row["locked_until"] - now))
            raise AuthError("Too many sign-in attempts. Try again later.",
                            status=429, retry_after=wait)
        if now - row["window_start"] >= SECURITY_LOGIN_WINDOW:
            c.execute("DELETE FROM security_login_attempts WHERE bucket_key=?",
                      (key,))


def _record_security_failure(c: sqlite3.Connection, keys: list[str],
                             now: float) -> None:
    for key in keys:
        row = c.execute(
            "SELECT attempts, window_start FROM security_login_attempts "
            "WHERE bucket_key=?", (key,)
        ).fetchone()
        if row and now - row["window_start"] < SECURITY_LOGIN_WINDOW:
            attempts = row["attempts"] + 1
            window_start = row["window_start"]
        else:
            attempts = 1
            window_start = now
        limit = (SECURITY_LOGIN_MAX_IP_ATTEMPTS if key.startswith("ip:")
                 else SECURITY_LOGIN_MAX_ATTEMPTS)
        locked_until = now + SECURITY_LOGIN_WINDOW if attempts >= limit else 0
        c.execute(
            "INSERT OR REPLACE INTO security_login_attempts "
            "(bucket_key, attempts, window_start, locked_until) VALUES (?,?,?,?)",
            (key, attempts, window_start, locked_until),
        )


def verify_security_answer(destination: str, channel: str | None,
                           question_id: str, answer: str, ip: str | None = None,
                           user_agent: str | None = None) -> dict:
    destination, channel = normalise_destination(destination, channel)
    question_id = question_id.strip() if isinstance(question_id, str) else ""
    answer = answer if isinstance(answer, str) else ""
    answer_length_valid = len(answer) <= SECURITY_ANSWER_MAX_LENGTH
    normalised = _normalise_security_answer(answer[:SECURITY_ANSWER_MAX_LENGTH])
    now = time.time()
    ip_value = ip or "unknown"
    destination_key = _security_attempt_key(
        "destination_ip", destination + "\0" + ip_value
    )
    ip_key = _security_attempt_key("ip", ip_value)
    keys = [destination_key, ip_key]
    c = conn()
    c.execute("BEGIN IMMEDIATE")
    try:
        _check_security_attempt_limit(c, keys, now)
        user = get_user_by_destination(destination, channel)
        salt = (user or {}).get("security_answer_salt") or ("00" * 16)
        stored_hash = (user or {}).get("security_answer_hash") or ("0" * 64)
        candidate_hash = _security_answer_hash(normalised, salt)
        answer_matches = hmac.compare_digest(candidate_hash, stored_hash)
        question_matches = bool(
            user and user.get("security_question_id") == question_id
        )
        if not (user and user.get("security_answer_hash") and question_matches
                and answer_matches and answer_length_valid
                and SECURITY_ANSWER_MIN_LENGTH <= len(normalised)
                <= SECURITY_ANSWER_MAX_LENGTH):
            _record_security_failure(c, keys, now)
            c.commit()
            raise AuthError(SECURITY_LOGIN_ERROR, status=401)

        c.execute("DELETE FROM security_login_attempts WHERE bucket_key=?",
                  (destination_key,))
        c.execute("UPDATE users SET last_login_at=? WHERE id=?",
                  (now, user["id"]))
        c.commit()
    except Exception:
        if c.in_transaction:
            c.rollback()
        raise
    session = create_session(user["id"], user_agent)
    store.record_event(
        "auth", f"{mask_destination(destination, channel)} signed in by "
                "security question",
        severity="info", data={"user_id": user["id"], "channel": channel})
    return {**session, "channel": "security_question",
            "user": public_user(get_user(user["id"]) or user)}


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
def request_code(destination: str, ip: str | None = None,
                 channel: str | None = None) -> tuple[str, dict]:
    """Create a one-time code for an email address or a phone number.

    Returns (code, info). The caller delivers the code; it is never persisted
    in plaintext and never returned to the browser in production mode.
    """
    destination, channel = normalise_destination(destination, channel)
    c = conn()
    now = time.time()

    last = c.execute(
        "SELECT created_at FROM otp_codes WHERE destination=? "
        "ORDER BY created_at DESC LIMIT 1", (destination,),
    ).fetchone()
    if last and now - last["created_at"] < RESEND_COOLDOWN:
        wait = int(RESEND_COOLDOWN - (now - last["created_at"]))
        raise AuthError(f"A code was just sent. Try again in {wait} seconds.",
                        status=429, retry_after=wait)

    hour_ago = now - 3600
    n_dest = c.execute(
        "SELECT COUNT(*) FROM otp_codes WHERE destination=? AND created_at>?",
        (destination, hour_ago)).fetchone()[0]
    if n_dest >= MAX_PER_HOUR_EMAIL:
        raise AuthError("Too many codes requested for this "
                        + ("address" if channel == "email" else "number")
                        + ". Try again later.", status=429, retry_after=900)
    if ip:
        n_ip = c.execute(
            "SELECT COUNT(*) FROM otp_codes WHERE request_ip=? AND created_at>?",
            (ip, hour_ago)).fetchone()[0]
        if n_ip >= MAX_PER_HOUR_IP:
            raise AuthError("Too many sign-in attempts from this device. Try again later.",
                            status=429, retry_after=900)

    # invalidate anything still outstanding for this destination
    c.execute("UPDATE otp_codes SET consumed=1 WHERE destination=? AND consumed=0",
              (destination,))

    code = _generate_code()
    salt = secrets.token_hex(16)
    c.execute(
        "INSERT INTO otp_codes (id, destination, channel, code_hash, salt, "
        "created_at, expires_at, request_ip) VALUES (?,?,?,?,?,?,?,?)",
        (uuid.uuid4().hex[:16], destination, channel, _hash(code, salt), salt,
         now, now + CODE_TTL, ip),
    )
    c.commit()
    return code, {"destination": destination, "channel": channel,
                  "masked": mask_destination(destination, channel),
                  # kept for callers written against the email-only API
                  "email": destination if channel == "email" else None,
                  "expires_in": CODE_TTL, "resend_after": RESEND_COOLDOWN}


def consume_code(destination: str, code: str,
                 channel: str | None = None) -> tuple[str, str]:
    """Check a one-time code and burn it. Returns (destination, channel).

    Separate from verify_code so that linking a second identifier runs exactly
    the same expiry, attempt-counting and constant-time comparison rather than
    a second, weaker copy of them.
    """
    destination, channel = normalise_destination(destination, channel)
    code = (code or "").strip().replace(" ", "").replace("-", "")
    if not code.isdigit() or len(code) != 6:
        raise AuthError("Enter the 6-digit code we sent you.")

    c = conn()
    row = c.execute(
        "SELECT * FROM otp_codes WHERE destination=? AND consumed=0 "
        "ORDER BY created_at DESC LIMIT 1", (destination,),
    ).fetchone()
    if row is None:
        raise AuthError("No active code for this "
                        + ("address" if channel == "email" else "number")
                        + ". Request a new one.")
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
    return destination, channel


def verify_code(destination: str, code: str, user_agent: str | None = None,
                channel: str | None = None) -> dict:
    """Check a code and, on success, create a session. Returns
    {token, expires_at, user}."""
    destination, channel = consume_code(destination, code, channel)
    c = conn()
    user = ensure_user(destination, channel)
    c.execute("UPDATE users SET last_login_at=? WHERE id=?", (time.time(), user["id"]))
    c.commit()
    session = create_session(user["id"], user_agent)
    store.record_event(
        "auth", f"{mask_destination(destination, channel)} signed in by "
                f"{'email' if channel == 'email' else 'text message'}",
        severity="info", data={"user_id": user["id"], "channel": channel})
    return {**session, "channel": channel,
            "user": public_user(get_user(user["id"]) or user)}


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
    c.execute("DELETE FROM security_login_attempts WHERE window_start < ?",
              (now - SECURITY_LOGIN_WINDOW,))
    c.execute("DELETE FROM account_registration_attempts WHERE created_at<=?",
              (now - 3600,))
    c.commit()


# --------------------------------------------------------------------------
def public_user(user: dict) -> dict[str, Any]:
    """The shape the browser is allowed to see."""
    return {
        "id": user["id"],
        "email": user.get("email"),
        "phone": user.get("phone"),
        "identifier": user.get("email") or user.get("phone"),
        "display_name": user.get("display_name"),
        "created_at": user.get("created_at"),
        "last_login_at": user.get("last_login_at"),
        "is_owner": bool(user.get("is_owner")),
        "consent": user.get("consent"),
        "security_question_id": user.get("security_question_id"),
        "has_security_question": bool(user.get("security_answer_hash")),
        "has_password": bool(user.get("password_hash")),
    }

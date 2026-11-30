"""
PhantomGuard - encrypted secret storage.

Holds the user's own LLM API keys and the IMAP password. These are the only
genuinely sensitive values PhantomGuard stores, so they do not sit in the
database in plaintext:

  * Encrypted with Fernet (AES-128-CBC + HMAC-SHA256) using a key held in
    storage/.pg_secret, which is created on first use with 0600 permissions.
  * Only the last four characters are kept in the clear, so the interface can
    show "sk-…a91f" without ever reading the secret back out to the browser.
  * A key is decrypted only at the moment a request is made to that provider.

If `cryptography` is not installed the vault refuses to store a secret rather
than silently writing it in plaintext. That is the honest failure: an API key
written unencrypted to disk is worse than a feature that asks you to install
one package.
"""
from __future__ import annotations

import os
import stat
import time
import uuid

from learning import store

SECRET_PATH = os.path.join(os.path.dirname(store.DB_PATH), ".pg_secret")

SCHEMA = """
CREATE TABLE IF NOT EXISTS secrets (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL,
    kind        TEXT NOT NULL,          -- api_key | imap_password
    provider    TEXT,                   -- openai | anthropic | ...
    label       TEXT,
    model       TEXT,
    ciphertext  BLOB NOT NULL,
    hint        TEXT,                   -- last 4 characters, for display only
    is_default  INTEGER DEFAULT 0,
    created_at  REAL NOT NULL,
    last_used_at REAL,
    last_error  TEXT
);
CREATE INDEX IF NOT EXISTS idx_secrets_user ON secrets(user_id, kind);
"""

_ready = False


class VaultError(Exception):
    pass


def conn():
    global _ready
    c = store.connect()
    if not _ready:
        c.executescript(SCHEMA)
        _ready = True
    return c


# --------------------------------------------------------------------------
# crypto
# --------------------------------------------------------------------------
def _fernet():
    try:
        from cryptography.fernet import Fernet
    except ImportError as exc:
        raise VaultError(
            "Storing API keys needs the 'cryptography' package so they are not "
            "written to disk in plaintext. Install it with: pip install cryptography"
        ) from exc

    if not os.path.exists(SECRET_PATH):
        os.makedirs(os.path.dirname(SECRET_PATH), exist_ok=True)
        key = Fernet.generate_key()
        # write with 0600 from the start, never world-readable even briefly
        fd = os.open(SECRET_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(key)
    else:
        try:
            os.chmod(SECRET_PATH, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
    with open(SECRET_PATH, "rb") as fh:
        return Fernet(fh.read().strip())


def available() -> bool:
    try:
        _fernet()
        return True
    except VaultError:
        return False


def encrypt(value: str) -> bytes:
    return _fernet().encrypt(value.encode("utf-8"))


def decrypt(blob: bytes) -> str:
    return _fernet().decrypt(bytes(blob)).decode("utf-8")


def hint_of(value: str) -> str:
    v = (value or "").strip()
    return ("…" + v[-4:]) if len(v) > 6 else "…"


# --------------------------------------------------------------------------
# api keys
# --------------------------------------------------------------------------
def save_key(user_id: str, provider: str, secret: str, *, label: str | None = None,
             model: str | None = None, make_default: bool = True) -> dict:
    secret = (secret or "").strip()
    if not secret:
        raise VaultError("The key is empty.")
    if len(secret) > 500:
        raise VaultError("That does not look like an API key.")

    c = conn()
    blob = encrypt(secret)          # raises before any write if crypto is missing
    kid = uuid.uuid4().hex[:16]
    # one row per provider per user - re-saving replaces the old key
    c.execute("DELETE FROM secrets WHERE user_id=? AND kind='api_key' AND provider=?",
              (user_id, provider))
    c.execute(
        """INSERT INTO secrets (id, user_id, kind, provider, label, model,
                                ciphertext, hint, is_default, created_at)
           VALUES (?,?,'api_key',?,?,?,?,?,?,?)""",
        (kid, user_id, provider, label or provider, model, blob,
         hint_of(secret), 1 if make_default else 0, time.time()),
    )
    if make_default:
        c.execute("UPDATE secrets SET is_default=0 WHERE user_id=? AND kind='api_key' "
                  "AND id<>?", (user_id, kid))
    store.record_event("vault", f"API key saved for {provider}", severity="info",
                       data={"user_id": user_id, "provider": provider})
    return public_key(get_key_row(kid))


def get_key_row(key_id: str) -> dict | None:
    row = conn().execute("SELECT * FROM secrets WHERE id=?", (key_id,)).fetchone()
    return dict(row) if row else None


def list_keys(user_id: str) -> list[dict]:
    rows = conn().execute(
        "SELECT * FROM secrets WHERE user_id=? AND kind='api_key' ORDER BY created_at",
        (user_id,)).fetchall()
    return [public_key(dict(r)) for r in rows]


def default_key(user_id: str) -> dict | None:
    c = conn()
    row = c.execute(
        "SELECT * FROM secrets WHERE user_id=? AND kind='api_key' AND is_default=1 "
        "LIMIT 1", (user_id,)).fetchone()
    if row is None:
        row = c.execute(
            "SELECT * FROM secrets WHERE user_id=? AND kind='api_key' "
            "ORDER BY created_at LIMIT 1", (user_id,)).fetchone()
    return dict(row) if row else None


def key_for(user_id: str, provider: str | None = None) -> dict | None:
    if provider:
        row = conn().execute(
            "SELECT * FROM secrets WHERE user_id=? AND kind='api_key' AND provider=? "
            "LIMIT 1", (user_id, provider)).fetchone()
        return dict(row) if row else None
    return default_key(user_id)


def key_rows(user_id: str, preferred_provider: str | None = None) -> list[dict]:
    """Stored API-key rows in request order: requested/default first, then all
    remaining providers. Keeps each provider's model with its own key."""
    rows = conn().execute(
        "SELECT * FROM secrets WHERE user_id=? AND kind='api_key' "
        "ORDER BY is_default DESC, created_at DESC",
        (user_id,),
    ).fetchall()
    result = [dict(r) for r in rows]
    if preferred_provider:
        result.sort(key=lambda r: (
            r["provider"] != preferred_provider,
            not r["is_default"],
            r["created_at"],
        ))
    return result


def reveal(row: dict) -> str:
    """Decrypt a key for one outbound request. Never returned to the browser."""
    return decrypt(row["ciphertext"])


def set_default(user_id: str, key_id: str) -> None:
    c = conn()
    c.execute("UPDATE secrets SET is_default=0 WHERE user_id=? AND kind='api_key'",
              (user_id,))
    c.execute("UPDATE secrets SET is_default=1 WHERE id=? AND user_id=?",
              (key_id, user_id))


def set_model(user_id: str, key_id: str, model: str) -> None:
    conn().execute("UPDATE secrets SET model=? WHERE id=? AND user_id=?",
                   ((model or "").strip()[:120], key_id, user_id))


def touch(key_id: str, error: str | None = None) -> None:
    conn().execute("UPDATE secrets SET last_used_at=?, last_error=? WHERE id=?",
                   (time.time(), (error or "")[:200] or None, key_id))


def delete_key(user_id: str, key_id: str) -> bool:
    c = conn()
    row = c.execute("SELECT provider FROM secrets WHERE id=? AND user_id=?",
                    (key_id, user_id)).fetchone()
    if row is None:
        return False
    c.execute("DELETE FROM secrets WHERE id=? AND user_id=?", (key_id, user_id))
    store.record_event("vault", f"API key removed for {row['provider']}",
                       severity="info", data={"user_id": user_id})
    return True


def public_key(row: dict | None) -> dict:
    """The shape the browser may see - never the secret itself."""
    if not row:
        return {}
    return {
        "id": row["id"],
        "provider": row["provider"],
        "label": row["label"],
        "model": row["model"],
        "hint": row["hint"],
        "is_default": bool(row["is_default"]),
        "created_at": row["created_at"],
        "last_used_at": row["last_used_at"],
        "last_error": row["last_error"],
    }


# --------------------------------------------------------------------------
# imap password (same protection, different kind)
# --------------------------------------------------------------------------
def save_imap_password(user_id: str, password: str) -> None:
    c = conn()
    blob = encrypt(password)
    c.execute("DELETE FROM secrets WHERE user_id=? AND kind='imap_password'", (user_id,))
    c.execute(
        """INSERT INTO secrets (id, user_id, kind, ciphertext, hint, created_at)
           VALUES (?,?,'imap_password',?,?,?)""",
        (uuid.uuid4().hex[:16], user_id, blob, hint_of(password), time.time()),
    )


def imap_password(user_id: str) -> str | None:
    row = conn().execute(
        "SELECT ciphertext FROM secrets WHERE user_id=? AND kind='imap_password' LIMIT 1",
        (user_id,)).fetchone()
    if row is None:
        return None
    try:
        return decrypt(row["ciphertext"])
    except Exception:
        return None


def any_imap_password() -> str | None:
    """The agent runs device-wide, so it takes whichever mailbox password exists."""
    row = conn().execute(
        "SELECT ciphertext FROM secrets WHERE kind='imap_password' "
        "ORDER BY created_at DESC LIMIT 1").fetchone()
    if row is None:
        return None
    try:
        return decrypt(row["ciphertext"])
    except Exception:
        return None

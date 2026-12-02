"""
PhantomGuard - local storage layer.

Everything PhantomGuard learns lives in one SQLite file on the device. Nothing
is uploaded anywhere: the continuous-learning loop trains on the user's own
confirmed outcomes, locally.

Tables
  scans          every analysis performed (manual or by the monitor agent)
  feedback       user verdicts on those scans - the training signal
  events         monitor agent activity log
  training_runs  history of retrains, with before/after metrics
  settings       key/value config edited from the dashboard
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from typing import Any

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.environ.get("PG_DB", os.path.join(HERE, "..", "storage", "phantomguard.db"))
DB_PATH = os.path.abspath(DB_PATH)
HISTORY_RETENTION_SECONDS = 3 * 24 * 60 * 60


def history_cutoff(now: float | None = None) -> float:
    return (time.time() if now is None else now) - HISTORY_RETENTION_SECONDS


def retained_history_since(since: float | None = None,
                           now: float | None = None) -> float:
    cutoff = history_cutoff(now)
    return max(cutoff, cutoff if since is None else since)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id           TEXT PRIMARY KEY,
    user_id      TEXT,
    created_at   REAL NOT NULL,
    source       TEXT NOT NULL,              -- manual | clipboard | folder | email
    modality     TEXT NOT NULL,              -- text | voice | video | multi
    seps         REAL,
    level        TEXT,
    confidence   REAL,
    text_score   REAL,
    voice_score  REAL,
    video_score  REAL,
    title        TEXT,
    excerpt      TEXT,
    file_path    TEXT,
    payload      TEXT NOT NULL,              -- full result JSON
    indicators   TEXT,                       -- indicator keys, comma separated
    reviewed     INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS feedback (
    id          TEXT PRIMARY KEY,
    scan_id     TEXT NOT NULL,
    user_id     TEXT,
    created_at  REAL NOT NULL,
    verdict     TEXT NOT NULL,               -- scam | safe
    note        TEXT,
    used_in_run TEXT,
    FOREIGN KEY(scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS events (
    id          TEXT PRIMARY KEY,
    created_at  REAL NOT NULL,
    kind        TEXT NOT NULL,
    watcher     TEXT,
    severity    TEXT,
    message     TEXT,
    data        TEXT
);

CREATE TABLE IF NOT EXISTS training_runs (
    id          TEXT PRIMARY KEY,
    created_at  REAL NOT NULL,
    kind        TEXT NOT NULL,               -- text | fusion | thresholds
    samples     INTEGER,
    metrics     TEXT,
    notes       TEXT
);

CREATE TABLE IF NOT EXISTS settings (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  REAL NOT NULL
);
"""

# Indexes are applied AFTER _migrate(), because an index on a column added by a
# later version cannot be created on a database that predates that column.
INDEXES = """
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_level   ON scans(level);
CREATE INDEX IF NOT EXISTS idx_scans_user    ON scans(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_feedback_scan ON feedback(scan_id);
CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at DESC);
"""

_local = threading.local()
_init_lock = threading.Lock()
_initialised = False


def connect() -> sqlite3.Connection:
    global _initialised
    conn = getattr(_local, "conn", None)
    if conn is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        # isolation_level=None puts the connection in autocommit mode. This is
        # not a style preference: the API serves requests from a thread pool and
        # each thread gets its own connection, so in the default deferred-
        # transaction mode a connection can sit on a stale read snapshot and
        # fail to see rows another thread has already committed. That showed up
        # as sign-ins randomly returning 401 — the session row existed, but the
        # thread handling the next request could not see it yet.
        conn = sqlite3.connect(DB_PATH, timeout=30, check_same_thread=False,
                               isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA foreign_keys=ON")
        _local.conn = conn
    if not _initialised:
        with _init_lock:
            if not _initialised:
                conn.executescript(SCHEMA)
                _migrate(conn)
                conn.executescript(INDEXES)
                _initialised = True
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    """Add columns introduced after a database was first created."""
    for table, column, ddl in (
        ("scans", "user_id", "ALTER TABLE scans ADD COLUMN user_id TEXT"),
        ("feedback", "user_id", "ALTER TABLE feedback ADD COLUMN user_id TEXT"),
    ):
        cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
        if column not in cols:
            conn.execute(ddl)


# --------------------------------------------------------------------------
# scans
# --------------------------------------------------------------------------
def record_scan(
    *,
    modality: str,
    payload: dict,
    source: str = "manual",
    title: str | None = None,
    excerpt: str | None = None,
    file_path: str | None = None,
    user_id: str | None = None,
) -> str:
    conn = connect()
    scan_id = uuid.uuid4().hex[:16]
    fusion = payload.get("fusion") or {}
    mods = fusion.get("modalities") or {}
    inds = payload.get("indicator_keys") or []
    conn.execute(
        """INSERT INTO scans (id, user_id, created_at, source, modality, seps, level,
                              confidence, text_score, voice_score, video_score, title,
                              excerpt, file_path, payload, indicators)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            scan_id, user_id, time.time(), source, modality,
            fusion.get("seps"), fusion.get("level"), fusion.get("confidence"),
            mods.get("text"), mods.get("voice"), mods.get("video"),
            title, (excerpt or "")[:400], file_path,
            json.dumps(payload, default=str), ",".join(inds),
        ),
    )
    conn.commit()
    return scan_id


def get_scan(scan_id: str) -> dict | None:
    row = connect().execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    return _scan_row(row) if row else None


def list_scans(limit: int = 50, offset: int = 0, level: str | None = None,
               source: str | None = None, user_id: str | None = None,
               since: float | None = None) -> list[dict]:
    """List scans, optionally scoped by owner and creation time."""
    q = "SELECT * FROM scans"
    where, args = [], []
    if user_id:
        where.append("user_id=?")
        args.append(user_id)
    if since is not None:
        where.append("created_at >= ?")
        args.append(since)
    if level:
        where.append("level=?")
        args.append(level)
    if source:
        where.append("source=?")
        args.append(source)
    if where:
        q += " WHERE " + " AND ".join(where)
    q += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
    args += [limit, offset]
    return [_scan_row(r) for r in connect().execute(q, args).fetchall()]


def _scan_row(row: sqlite3.Row) -> dict:
    d = dict(row)
    try:
        d["payload"] = json.loads(d["payload"])
    except Exception:
        d["payload"] = {}
    d["indicators"] = [i for i in (d.get("indicators") or "").split(",") if i]
    fb = connect().execute(
        "SELECT verdict, note, created_at FROM feedback WHERE scan_id=? "
        "ORDER BY created_at DESC LIMIT 1", (d["id"],)
    ).fetchone()
    d["feedback"] = dict(fb) if fb else None
    return d


# --------------------------------------------------------------------------
# feedback
# --------------------------------------------------------------------------
def record_feedback(scan_id: str, verdict: str, note: str | None = None,
                    user_id: str | None = None) -> str:
    if verdict not in ("scam", "safe"):
        raise ValueError("verdict must be 'scam' or 'safe'")
    conn = connect()
    fid = uuid.uuid4().hex[:16]
    conn.execute(
        "INSERT INTO feedback (id, scan_id, user_id, created_at, verdict, note) "
        "VALUES (?,?,?,?,?,?)",
        (fid, scan_id, user_id, time.time(), verdict, note),
    )
    conn.execute("UPDATE scans SET reviewed=1 WHERE id=?", (scan_id,))
    conn.commit()
    return fid


def feedback_training_set(only_unused: bool = False) -> list[dict]:
    """Confirmed non-test outcomes joined to their scan for local learning."""
    q = """SELECT f.id AS fid, f.verdict, f.used_in_run, s.id AS scan_id, s.modality,
                  s.text_score, s.voice_score, s.video_score, s.seps, s.payload,
                  s.excerpt
           FROM feedback f JOIN scans s ON s.id = f.scan_id
           WHERE s.source != 'test'"""
    if only_unused:
        q += " AND f.used_in_run IS NULL"
    q += " ORDER BY f.created_at ASC"
    out = []
    for r in connect().execute(q).fetchall():
        d = dict(r)
        try:
            d["payload"] = json.loads(d["payload"])
        except Exception:
            d["payload"] = {}
        out.append(d)
    return out


def mark_feedback_used(fids: list[str], run_id: str) -> None:
    if not fids:
        return
    conn = connect()
    conn.executemany("UPDATE feedback SET used_in_run=? WHERE id=?",
                     [(run_id, f) for f in fids])
    conn.commit()


# --------------------------------------------------------------------------
# events
# --------------------------------------------------------------------------
def record_event(kind: str, message: str, *, watcher: str | None = None,
                 severity: str = "info", data: dict | None = None) -> str:
    conn = connect()
    eid = uuid.uuid4().hex[:16]
    conn.execute(
        "INSERT INTO events (id, created_at, kind, watcher, severity, message, data) "
        "VALUES (?,?,?,?,?,?,?)",
        (eid, time.time(), kind, watcher, severity, message,
         json.dumps(data or {}, default=str)),
    )
    conn.commit()
    return eid


def list_events(limit: int = 100, since: float | None = None) -> list[dict]:
    q, args = "SELECT * FROM events", []
    if since is not None:
        q += " WHERE created_at >= ?"
        args.append(since)
    q += " ORDER BY created_at DESC LIMIT ?"
    args.append(limit)
    out = []
    for r in connect().execute(q, args).fetchall():
        d = dict(r)
        try:
            d["data"] = json.loads(d["data"] or "{}")
        except Exception:
            d["data"] = {}
        out.append(d)
    return out


# --------------------------------------------------------------------------
# training runs
# --------------------------------------------------------------------------
def record_training_run(kind: str, samples: int, metrics: dict,
                        notes: str = "") -> str:
    conn = connect()
    rid = uuid.uuid4().hex[:16]
    conn.execute(
        "INSERT INTO training_runs (id, created_at, kind, samples, metrics, notes) "
        "VALUES (?,?,?,?,?,?)",
        (rid, time.time(), kind, samples, json.dumps(metrics, default=str), notes),
    )
    conn.commit()
    return rid


def list_training_runs(limit: int = 30) -> list[dict]:
    out = []
    for r in connect().execute(
        "SELECT * FROM training_runs ORDER BY created_at DESC LIMIT ?", (limit,)
    ).fetchall():
        d = dict(r)
        try:
            d["metrics"] = json.loads(d["metrics"] or "{}")
        except Exception:
            d["metrics"] = {}
        out.append(d)
    return out


# --------------------------------------------------------------------------
# settings
# --------------------------------------------------------------------------
def get_setting(key: str, default: Any = None) -> Any:
    row = connect().execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    if row is None:
        return default
    try:
        return json.loads(row["value"])
    except Exception:
        return row["value"]


def set_setting(key: str, value: Any) -> None:
    conn = connect()
    conn.execute(
        "INSERT INTO settings (key, value, updated_at) VALUES (?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        (key, json.dumps(value, default=str), time.time()),
    )
    conn.commit()


def all_settings() -> dict:
    out = {}
    for r in connect().execute("SELECT key, value FROM settings").fetchall():
        try:
            out[r["key"]] = json.loads(r["value"])
        except Exception:
            out[r["key"]] = r["value"]
    return out


# --------------------------------------------------------------------------
# stats
# --------------------------------------------------------------------------
def stats(user_id: str | None = None) -> dict:
    """Device-wide totals, or one account's totals when user_id is given."""
    conn = connect()
    now = time.time()
    # every scan query below is filtered through this clause, so a signed-in
    # user's dashboard can never count another account's scans
    scope = " AND user_id=?" if user_id else ""
    scope_where = " WHERE user_id=?" if user_id else ""
    uarg: tuple = (user_id,) if user_id else ()

    def scalar(sql: str, args: tuple = ()) -> int:
        r = conn.execute(sql, args).fetchone()
        return int(r[0] or 0)

    total = scalar(f"SELECT COUNT(*) FROM scans WHERE 1=1{scope}", uarg)
    day = scalar(f"SELECT COUNT(*) FROM scans WHERE created_at > ?{scope}",
                 (now - 86400, *uarg))
    week = scalar(f"SELECT COUNT(*) FROM scans WHERE created_at > ?{scope}",
                  (now - 604800, *uarg))
    high = scalar(f"SELECT COUNT(*) FROM scans WHERE level='high'{scope}", uarg)
    med = scalar(f"SELECT COUNT(*) FROM scans WHERE level='medium'{scope}", uarg)
    low = scalar(f"SELECT COUNT(*) FROM scans WHERE level='low'{scope}", uarg)
    blocked = scalar(
        f"SELECT COUNT(*) FROM scans WHERE level='high' AND created_at > ?{scope}",
        (now - 604800, *uarg))

    fb_scope = " AND f.user_id=?" if user_id else ""
    fb_from = (" FROM feedback f JOIN scans s ON s.id=f.scan_id "
               "WHERE s.source != 'test'")
    fb_total = scalar(f"SELECT COUNT(*){fb_from}{fb_scope}", uarg)
    fb_scam = scalar(
        f"SELECT COUNT(*){fb_from} AND f.verdict='scam'{fb_scope}", uarg)
    fb_new = scalar(
        f"SELECT COUNT(*){fb_from} AND f.used_in_run IS NULL{fb_scope}", uarg)

    by_modality = {
        r["modality"]: r["n"] for r in conn.execute(
            f"SELECT modality, COUNT(*) n FROM scans{scope_where} GROUP BY modality",
            uarg).fetchall()
    }
    by_source = {
        r["source"]: r["n"] for r in conn.execute(
            f"SELECT source, COUNT(*) n FROM scans{scope_where} GROUP BY source",
            uarg).fetchall()
    }

    daily = []
    for i in range(13, -1, -1):
        lo, hi = now - (i + 1) * 86400, now - i * 86400
        daily.append({
            "day": time.strftime("%Y-%m-%d", time.localtime(lo)),
            "total": scalar(
                f"SELECT COUNT(*) FROM scans WHERE created_at>=? AND created_at<?{scope}",
                (lo, hi, *uarg)),
            "high": scalar(
                "SELECT COUNT(*) FROM scans WHERE level='high' AND created_at>=? "
                f"AND created_at<?{scope}", (lo, hi, *uarg)),
        })

    top = [
        {"key": k, "count": v}
        for k, v in sorted(
            _indicator_counts(conn, user_id).items(), key=lambda kv: kv[1], reverse=True
        )[:10]
    ]

    # This is feedback agreement with coarse risk bands, not benchmark accuracy.
    reviewed = scalar(
        """SELECT COUNT(*) FROM feedback f JOIN scans s ON s.id=f.scan_id
           WHERE s.source != 'test'""" + fb_scope, uarg
    )
    agree = conn.execute(
        """SELECT COUNT(*) FROM feedback f JOIN scans s ON s.id=f.scan_id
           WHERE s.source != 'test'
             AND ((f.verdict='scam' AND s.level IN ('high','medium'))
              OR (f.verdict='safe' AND s.level='low'))""" +
        fb_scope, uarg
    ).fetchone()[0]
    agreement = (agree / reviewed) if reviewed else None

    return {
        "scans": {"total": total, "last_24h": day, "last_7d": week},
        "levels": {"high": high, "medium": med, "low": low},
        "threats_blocked_7d": blocked,
        "by_modality": by_modality,
        "by_source": by_source,
        "daily": daily,
        "top_indicators": top,
        "feedback": {"total": fb_total, "scam": fb_scam, "safe": fb_total - fb_scam,
                     "pending_training": fb_new},
        "feedback_agreement": round(agreement, 4) if agreement is not None else None,
        "feedback_reviewed": reviewed,
    }


def _indicator_counts(conn: sqlite3.Connection,
                      user_id: str | None = None) -> dict[str, int]:
    counts: dict[str, int] = {}
    q = "SELECT indicators FROM scans WHERE indicators != ''"
    args: tuple = ()
    if user_id:
        q += " AND user_id=?"
        args = (user_id,)
    for r in conn.execute(q, args).fetchall():
        for key in (r["indicators"] or "").split(","):
            if key:
                counts[key] = counts.get(key, 0) + 1
    return counts

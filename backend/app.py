"""
PhantomGuard - API server.

FastAPI app that exposes the three detection layers, the SEPS fusion engine,
the 24/7 protection agent and the continuous-learning loop, and serves the
dashboard.

Access model
------------
  * Public       : the landing page, sign-in, engine availability, health.
  * Signed in    : everything that touches data — scanning, history, stats,
                   feedback, the learning loop.
  * Consent-gated: the 24/7 watchers. The agent will not start until an account
                   has explicitly granted permission, naming each watcher.

Every scan is written with the user_id of whoever ran it, and every read is
filtered by that id, so one account can never see another's material.

Run:  python run.py            (from the project root)
"""
from __future__ import annotations

import asyncio
import json
import os
import queue
import re
import sys
import tempfile
import time
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from fastapi import (  # noqa: E402
    Body, Depends, FastAPI, File, Form, Header, HTTPException, Query, Request,
    UploadFile, WebSocket, WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import (  # noqa: E402
    FileResponse, HTMLResponse, JSONResponse, StreamingResponse,
)
from fastapi.staticfiles import StaticFiles  # noqa: E402

from assistant import agent as assistant  # noqa: E402
from assistant import providers as llm  # noqa: E402
from assistant import vault  # noqa: E402
from auth import mailer  # noqa: E402
from auth import service as auth  # noqa: E402
from auth import sms  # noqa: E402
from learning import store, trainer  # noqa: E402
from modules import fusion  # noqa: E402
from modules.text_module import get_detector as text_detector  # noqa: E402
from modules.video_module import get_detector as video_detector  # noqa: E402
from modules.voice_module import get_detector as voice_detector  # noqa: E402
from monitor.agent import DEFAULT_CONFIG, get_agent  # noqa: E402
from monitor.bus import bus  # noqa: E402
from monitor.scanner import scan  # noqa: E402

FRONTEND = os.path.join(ROOT, "frontend")
UPLOADS = os.path.join(ROOT, "uploads")
os.makedirs(UPLOADS, exist_ok=True)

MAX_UPLOAD_MB = float(os.environ.get("PG_MAX_UPLOAD_MB", "200"))
DEV_ECHO = auth.dev_code_echo_enabled()
# Where Folder Guard looks when the user grants folder permission but has not
# named a folder yet. Only the ones that actually exist are used.
DEFAULT_WATCH_FOLDERS = [
    p for p in ("~/Downloads", "~/Desktop")
    if os.path.isdir(os.path.expanduser(p))
] or ["~/Downloads"]

app = FastAPI(
    title="PhantomGuard",
    description="Multi-modal social engineering defence platform",
    version="3.0.0",
)
app.add_middleware(
    CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"]
)


@app.middleware("http")
async def revalidate_frontend(request: Request, call_next):
    """Make the browser revalidate the dashboard's own files.

    StaticFiles sends an ETag but no Cache-Control, so browsers fall back to
    heuristic freshness and serve a stale stylesheet or script for hours
    without asking. That turns an applied fix into a fix nobody can see.
    'no-cache' means revalidate, not don't store: with the ETag already
    present an unchanged file costs one 304.
    """
    response = await call_next(request)
    path = request.url.path
    if path.startswith("/static") or path == "/" or path.endswith(
            (".html", ".css", ".js")):
        response.headers.setdefault("Cache-Control", "no-cache")
    return response


# --------------------------------------------------------------------------
# auth plumbing
# --------------------------------------------------------------------------
def _bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return authorization.strip() or None


async def current_user(authorization: str | None = Header(default=None)) -> dict | None:
    """Resolves the signed-in account, or None. Never raises."""
    return await in_thread(auth.user_for_token, _bearer(authorization))


async def require_user(authorization: str | None = Header(default=None)) -> dict:
    user = await in_thread(auth.user_for_token, _bearer(authorization))
    if user is None:
        raise HTTPException(401, "Sign in to continue.")
    return user


def client_ip(request: Request) -> str:
    return (request.client.host if request.client else "") or "unknown"


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
async def save_upload(upload: UploadFile) -> str:
    """Stream an upload to a temp file, enforcing the size cap."""
    suffix = os.path.splitext(upload.filename or "")[1][:12] or ".bin"
    fd, path = tempfile.mkstemp(dir=UPLOADS, suffix=suffix)
    size = 0
    limit = MAX_UPLOAD_MB * 1e6
    try:
        with os.fdopen(fd, "wb") as out:
            while chunk := await upload.read(1 << 20):
                size += len(chunk)
                if size > limit:
                    raise HTTPException(413, f"File exceeds {MAX_UPLOAD_MB:.0f} MB limit")
                out.write(chunk)
    except HTTPException:
        os.unlink(path)
        raise
    if size == 0:
        os.unlink(path)
        raise HTTPException(400, "Uploaded file is empty")
    return path


def cleanup(path: str | None) -> None:
    if path:
        try:
            os.unlink(path)
        except OSError:
            pass


async def in_thread(fn, *a, **kw):
    return await asyncio.to_thread(fn, *a, **kw)


def owned_scan(scan_id: str, user: dict) -> dict:
    row = store.get_scan(scan_id)
    if row is None:
        raise HTTPException(404, "Scan not found")
    # An unowned scan predates accounts; the device owner may still see it.
    if row.get("user_id") and row["user_id"] != user["id"]:
        raise HTTPException(404, "Scan not found")
    if not row.get("user_id") and not user.get("is_owner"):
        raise HTTPException(404, "Scan not found")
    return row


# --------------------------------------------------------------------------
# lifecycle
# --------------------------------------------------------------------------
@app.on_event("startup")
async def startup() -> None:
    store.connect()
    auth.conn()
    auth.cleanup()
    get_agent().start()
    store.record_event("api", "PhantomGuard API started", severity="info")
    mode = mailer.config_summary()["mode"]
    print(f"\n  PhantomGuard ready  ->  http://127.0.0.1:8000")
    print(f"  sign-in code delivery: {mode}"
          + ("   (set PG_SMTP_* to send real email)" if mode != "smtp" else "") + "\n")


@app.on_event("shutdown")
async def shutdown() -> None:
    get_agent().stop()


# ==========================================================================
# AUTH
# ==========================================================================
def _destination_of(payload: dict) -> tuple[str, str | None]:
    """Pull the sign-in destination out of a request body.

    Accepts {email}, {phone}, or {destination, channel}. The email-only shape
    still works, so anything written against the old API keeps running.
    """
    channel = (payload.get("channel") or "").strip().lower() or None
    if payload.get("phone"):
        return str(payload["phone"]), channel or "sms"
    if payload.get("email"):
        return str(payload["email"]), channel or "email"
    return str(payload.get("destination") or ""), channel


@app.get("/api/auth/config")
async def auth_config():
    """What the sign-in screen needs before anyone types anything."""
    mail = mailer.config_summary()
    text = sms.config_summary()
    return {
        "channels": ["email", "sms"],
        "email_delivery": mail["mode"],
        "smtp_configured": mail["configured"],
        "smtp_missing": mail["missing"],
        "sms_delivery": text["mode"],
        "sms_configured": text["configured"],
        "sms_missing": text["missing"],
        "sms_provider": text["provider"],
        "default_country_code": auth.default_country_code(),
        # The code is echoed per channel, so configuring email does not stop a
        # phone sign-in working on a laptop with no SMS gateway.
        "dev_echo": DEV_ECHO and not (mail["configured"] and text["configured"]),
        "dev_echo_email": DEV_ECHO and not mail["configured"],
        "dev_echo_sms": DEV_ECHO and not text["configured"],
        "code_length": 6,
        "code_ttl_sec": auth.CODE_TTL,
        "resend_after_sec": auth.RESEND_COOLDOWN,
        "accounts_exist": len(await in_thread(auth.list_users)) > 0,
    }


@app.post("/api/auth/request-code")
async def request_code(request: Request, payload: dict = Body(...)):
    ip = client_ip(request)
    raw, channel = _destination_of(payload)
    try:
        code, info = await in_thread(auth.request_code, raw, ip, channel)
    except auth.AuthError as exc:
        raise HTTPException(exc.status, exc.message)

    by_sms = info["channel"] == "sms"
    sender = sms.send_code if by_sms else mailer.send_code
    delivery = await in_thread(sender, info["destination"], code,
                               info["expires_in"])
    body: dict[str, Any] = {
        "ok": True,
        "channel": info["channel"],
        "destination": info["destination"],
        "masked": info["masked"],
        "email": info["email"],              # None for a phone sign-in
        "expires_in": info["expires_in"],
        "resend_after": info["resend_after"],
        "delivery": delivery["mode"],
        "delivered": delivery["delivered"],
        "note": delivery.get("note"),
    }
    # Only echoed when that channel has no real transport — otherwise the code
    # would travel back to whoever typed the address, defeating the point.
    live = sms.is_configured() if by_sms else mailer.is_configured()
    if DEV_ECHO and not live:
        body["dev_code"] = code
    return body


@app.post("/api/auth/verify")
async def verify_code(request: Request, payload: dict = Body(...)):
    ua = request.headers.get("user-agent", "")
    raw, channel = _destination_of(payload)
    try:
        result = await in_thread(auth.verify_code, raw,
                                 payload.get("code", ""), ua, channel)
    except auth.AuthError as exc:
        raise HTTPException(exc.status, exc.message)
    return result


@app.post("/api/auth/link")
async def link_identifier(request: Request, payload: dict = Body(...),
                          user: dict = Depends(require_user)):
    """Add a phone number to an email account, or the reverse.

    The code is verified first, so an account cannot claim a number its owner
    does not control.
    """
    raw, channel = _destination_of(payload)
    code = payload.get("code") or ""
    try:
        dest, chan = await in_thread(auth.normalise_destination, raw, channel)
        if not code:                      # step one: send a code to the new one
            new_code, info = await in_thread(auth.request_code, dest,
                                             client_ip(request), chan)
            sender = sms.send_code if chan == "sms" else mailer.send_code
            delivery = await in_thread(sender, dest, new_code, info["expires_in"])
            out: dict[str, Any] = {"ok": True, "stage": "code_sent",
                                   "channel": chan, "masked": info["masked"],
                                   "delivery": delivery["mode"]}
            live = sms.is_configured() if chan == "sms" else mailer.is_configured()
            if DEV_ECHO and not live:
                out["dev_code"] = new_code
            return out
        await in_thread(auth.consume_code, dest, code)
        fresh = await in_thread(auth.link_identifier, user["id"], dest, chan)
    except auth.AuthError as exc:
        raise HTTPException(exc.status, exc.message)
    return {"ok": True, "stage": "linked", "user": auth.public_user(fresh)}


@app.get("/api/auth/me")
async def me(user: dict = Depends(require_user)):
    return {
        "user": auth.public_user(user),
        "sessions": await in_thread(auth.list_sessions, user["id"]),
    }


@app.post("/api/auth/logout")
async def logout(authorization: str | None = Header(default=None),
                 user: dict = Depends(require_user)):
    await in_thread(auth.revoke_token, _bearer(authorization))
    return {"ok": True}


@app.post("/api/auth/logout-all")
async def logout_all(user: dict = Depends(require_user)):
    n = await in_thread(auth.revoke_all_sessions, user["id"])
    return {"ok": True, "revoked": n}


@app.post("/api/auth/profile")
async def profile(payload: dict = Body(...), user: dict = Depends(require_user)):
    await in_thread(auth.set_display_name, user["id"], payload.get("display_name", ""))
    fresh = await in_thread(auth.get_user, user["id"])
    return {"user": auth.public_user(fresh or user)}


# ==========================================================================
# CONSENT
# ==========================================================================
CONSENT_TERMS = {
    "version": "1",
    "summary": "PhantomGuard only monitors what you explicitly switch on. "
               "Everything is analysed on this device and stored in a local "
               "database. Nothing is uploaded anywhere.",
    "items": [
        {"key": "clipboard", "title": "Clipboard Guard",
         "reads": "Text you copy while the agent is running.",
         "why": "Catches a scam message at the moment you copy it to ask someone "
                "about it — which is exactly when people fall for it.",
         "retained": "Only text long enough to analyse (40+ characters) and only "
                     "when it produces a scan you can see in your history."},
        {"key": "folders", "title": "Folder Guard",
         "reads": "New files appearing in the folders you name.",
         "why": "Call recordings, downloaded attachments and shared clips get "
                "checked the moment they land.",
         "retained": "The verdict and the file name. File contents are read, "
                     "analysed and not copied anywhere."},
        {"key": "inbox", "title": "Inbox Guard",
         "reads": "New mail in the IMAP mailbox you connect.",
         "why": "Phishing is caught as it arrives rather than after you open it.",
         "retained": "Sender, subject and the verdict. Your password is stored "
                     "only in the local database — use an app-specific password."},
        {"key": "learning", "title": "Continuous learning",
         "reads": "The verdicts you confirm on your own scans.",
         "why": "Retrains the detector on this device so it gets better at the "
                "scams you actually receive.",
         "retained": "Your confirmed samples, in the local database only."},
    ],
    "rights": [
        "Every watcher is off until you turn it on.",
        "You can revoke permission at any time, which stops the agent immediately.",
        "Deleting storage/phantomguard.db erases everything the system knows.",
    ],
}


@app.get("/api/consent/terms")
async def consent_terms():
    return CONSENT_TERMS


@app.post("/api/consent")
async def grant_consent(payload: dict = Body(...), user: dict = Depends(require_user)):
    record = await in_thread(auth.set_consent, user["id"], payload or {},
                             CONSENT_TERMS["version"])

    from monitor.agent import load_config
    current = await in_thread(load_config)
    notes: list[str] = []

    if not record["monitoring"]:
        cfg = {"clipboard": {"enabled": False}, "folder": {"enabled": False},
               "email": {"enabled": False}}
    else:
        # The button says "turn on protection", so it turns it on — granting
        # permission and then leaving every watcher idle would be a lie.
        cfg = {
            "clipboard": {"enabled": bool(record["clipboard"])},
            "folder": {"enabled": bool(record["folders"])},
            # Inbox Guard cannot start without a mailbox, so permission is
            # recorded but the watcher waits for credentials in Settings.
            "email": {"enabled": False},
            "learning": {"enabled": bool(record["learning"])},
        }
        if record["folders"] and not (current.get("folder", {}).get("paths")):
            cfg["folder"]["paths"] = DEFAULT_WATCH_FOLDERS
            notes.append("Folder Guard is watching " + ", ".join(DEFAULT_WATCH_FOLDERS)
                         + " — change this in Settings.")
        if record["inbox"]:
            notes.append("Inbox Guard is allowed but needs your IMAP details before "
                         "it can start. Add them in Settings.")

    status = await in_thread(get_agent().apply_config, cfg, user["id"])
    for w in status["watchers"]:
        if w["error"]:
            notes.append(f"{w['label']} could not start: {w['error']}")

    fresh = await in_thread(auth.get_user, user["id"])
    return {"consent": record, "notes": notes, "agent": status,
            "user": auth.public_user(fresh or {**user, "consent": record})}


@app.delete("/api/consent")
async def revoke(user: dict = Depends(require_user)):
    await in_thread(auth.revoke_consent, user["id"])
    await in_thread(get_agent().apply_config, {
        "clipboard": {"enabled": False}, "folder": {"enabled": False},
        "email": {"enabled": False},
    })
    fresh = await in_thread(auth.get_user, user["id"])
    return {"ok": True, "message": "Permission revoked and monitoring stopped.",
            "user": auth.public_user(fresh or {**user, "consent": None})}


def require_consent(user: dict, watcher: str | None = None) -> None:
    c = user.get("consent") or {}
    if not c.get("monitoring"):
        raise HTTPException(403, "Grant monitoring permission before enabling a watcher.")
    if watcher and not c.get(watcher):
        raise HTTPException(403, f"You have not given permission for {watcher} monitoring.")


# ==========================================================================
# SCANNING
# ==========================================================================
@app.post("/api/scan/text")
async def scan_text(payload: dict = Body(...), user: dict = Depends(require_user)):
    text = (payload.get("text") or "").strip()
    if not text:
        raise HTTPException(400, "Field 'text' is required")
    return await in_thread(
        scan, text=text[:50_000], source="manual",
        title=payload.get("title"), user_id=user["id"],
    )


@app.post("/api/scan/voice")
async def scan_voice(
    file: UploadFile = File(...),
    transcribe: bool = Form(True),
    user: dict = Depends(require_user),
):
    path = await save_upload(file)
    try:
        return await in_thread(scan, audio_path=path, source="manual",
                               title=file.filename, transcribe=transcribe,
                               user_id=user["id"])
    finally:
        cleanup(path)


@app.post("/api/scan/video")
async def scan_video(file: UploadFile = File(...), user: dict = Depends(require_user)):
    path = await save_upload(file)
    try:
        return await in_thread(scan, video_path=path, source="manual",
                               title=file.filename, user_id=user["id"])
    finally:
        cleanup(path)


@app.post("/api/scan/multi")
async def scan_multi(
    text: str | None = Form(None),
    audio: UploadFile | None = File(None),
    video: UploadFile | None = File(None),
    title: str | None = Form(None),
    user: dict = Depends(require_user),
):
    """Full multi-modal incident scan — the complete SEPS pipeline."""
    apath = await save_upload(audio) if audio is not None else None
    vpath = await save_upload(video) if video is not None else None
    if not any([text and text.strip(), apath, vpath]):
        cleanup(apath)
        cleanup(vpath)
        raise HTTPException(400, "Supply at least one of text, audio or video")

    # Name the incident after what the user actually supplied — the uploads live
    # at randomised temp paths, which must never surface in the history list.
    if not title:
        names = [n for n in (getattr(audio, "filename", None),
                             getattr(video, "filename", None)) if n]
        if names:
            title = "Incident: " + " + ".join(names)
        elif text:
            snippet = " ".join(text.split())[:60]
            title = "Incident: " + snippet + ("…" if len(text) > 60 else "")

    try:
        return await in_thread(
            scan, text=text, audio_path=apath, video_path=vpath,
            source="manual", title=title, user_id=user["id"],
        )
    finally:
        cleanup(apath)
        cleanup(vpath)


# ==========================================================================
# HISTORY / FEEDBACK / STATS
# ==========================================================================
@app.get("/api/history")
async def history(limit: int = Query(50, le=200), offset: int = 0,
                  level: str | None = None, source: str | None = None,
                  user: dict = Depends(require_user)):
    rows = await in_thread(store.list_scans, limit, offset, level, source, user["id"])
    for r in rows:  # trim heavy blobs out of list responses
        p = r.get("payload") or {}
        for mod in ("voice", "video"):
            if mod in p:
                for k in ("spectrogram", "waveform", "thumbnails", "frame_scores"):
                    p[mod].pop(k, None)
    return {"scans": rows, "count": len(rows)}


@app.get("/api/scan/{scan_id}")
async def get_scan(scan_id: str, user: dict = Depends(require_user)):
    return await in_thread(owned_scan, scan_id, user)


@app.post("/api/feedback")
async def feedback(payload: dict = Body(...), user: dict = Depends(require_user)):
    scan_id = payload.get("scan_id")
    verdict = payload.get("verdict")
    if not scan_id or verdict not in ("scam", "safe"):
        raise HTTPException(400, "scan_id and verdict ('scam'|'safe') are required")
    await in_thread(owned_scan, scan_id, user)
    fid = await in_thread(store.record_feedback, scan_id, verdict,
                          payload.get("note"), user["id"])
    pending = (await in_thread(store.stats, user["id"]))["feedback"]["pending_training"]
    bus.publish("feedback", {"scan_id": scan_id, "verdict": verdict,
                             "pending_training": pending})
    return {"ok": True, "feedback_id": fid, "pending_training": pending,
            "message": "Recorded. This correction feeds the next learning cycle."}


@app.get("/api/stats")
async def stats(scope: str = Query("me", pattern="^(me|device)$"),
                user: dict = Depends(require_user)):
    if scope == "device" and not user.get("is_owner"):
        raise HTTPException(403, "Only the device owner can see device-wide stats.")
    return await in_thread(store.stats, None if scope == "device" else user["id"])


@app.get("/api/events")
async def events(limit: int = Query(100, le=500), since: float | None = None,
                 user: dict = Depends(require_user)):
    return {"events": await in_thread(store.list_events, limit, since)}


# ==========================================================================
# MONITOR AGENT
# ==========================================================================
@app.get("/api/monitor/status")
async def monitor_status(user: dict = Depends(require_user)):
    st = get_agent().status()
    owner = await in_thread(auth.consent_owner)
    st["consent"] = user.get("consent")
    st["authorised_by"] = ((owner.get("email") or owner.get("phone"))
                           if owner else None)
    st["is_authoriser"] = bool(owner and owner["id"] == user["id"])
    return st


@app.get("/api/monitor/config")
async def monitor_config(user: dict = Depends(require_user)):
    from monitor.agent import load_config
    cfg = await in_thread(load_config)
    # The password is never sent to the browser; the mask only tells the UI that
    # one is stored so it can leave the field alone.
    has_pw = bool(await in_thread(vault.imap_password, user["id"]))
    cfg["email"] = {**cfg.get("email", {}), "password": "********" if has_pw else ""}
    return {"config": cfg, "defaults": DEFAULT_CONFIG, "consent": user.get("consent"),
            "encryption": vault.available()}


@app.post("/api/monitor/config")
async def set_monitor_config(payload: dict = Body(...),
                             user: dict = Depends(require_user)):
    # A watcher may only be switched on if this account granted that exact
    # permission — the consent screen is not decoration.
    wanted = {
        "clipboard": (payload.get("clipboard") or {}).get("enabled"),
        "folder": (payload.get("folder") or {}).get("enabled"),
        "email": (payload.get("email") or {}).get("enabled"),
    }
    consent_key = {"clipboard": "clipboard", "folder": "folders", "email": "inbox"}
    for watcher, on in wanted.items():
        if on:
            require_consent(user, consent_key[watcher])
    return await in_thread(get_agent().apply_config, payload, user["id"])


@app.post("/api/monitor/start")
async def monitor_start(user: dict = Depends(require_user)):
    require_consent(user)
    return await in_thread(get_agent().start)


@app.post("/api/monitor/stop")
async def monitor_stop(user: dict = Depends(require_user)):
    return await in_thread(get_agent().stop_watchers)


@app.websocket("/api/live")
async def live(ws: WebSocket, token: str | None = Query(default=None)):
    """Live event stream. The token travels as a query parameter because the
    browser WebSocket API cannot set an Authorization header."""
    user = await asyncio.to_thread(auth.user_for_token, token)
    if user is None:
        await ws.close(code=4401)
        return
    await ws.accept()
    q = bus.subscribe()
    try:
        await ws.send_json({"kind": "hello", "ts": time.time(),
                            "status": get_agent().status(),
                            "history": bus.history(25)})
        while True:
            try:
                event = await asyncio.to_thread(q.get, True, 20)
                # never leak another account's scans over the socket
                if event.get("user_id") and event["user_id"] != user["id"] \
                        and not user.get("is_owner"):
                    continue
                await ws.send_json(event)
            except queue.Empty:
                await ws.send_json({"kind": "ping", "ts": time.time()})
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        bus.unsubscribe(q)


# ==========================================================================
# LEARNING
# ==========================================================================
@app.post("/api/learn/run")
async def learn_run(payload: dict = Body(default={}),
                    user: dict = Depends(require_user)):
    result = await in_thread(trainer.run_cycle, bool(payload.get("force")))
    bus.publish("learning", {"result": result})
    return result


@app.get("/api/learn/runs")
async def learn_runs(limit: int = Query(30, le=100),
                     user: dict = Depends(require_user)):
    return {"runs": await in_thread(store.list_training_runs, limit),
            "scheduler": get_agent().learning.status() if get_agent().learning
            else {"running": False}}


@app.get("/api/learn/weights")
async def learn_weights(user: dict = Depends(require_user)):
    return fusion.get_engine().weights




# ==========================================================================
# API KEYS  (the user's own LLM providers)
# ==========================================================================
@app.get("/api/keys")
async def list_keys(user: dict = Depends(require_user)):
    """Stored keys, never the secrets — only provider, model and a 4-char hint."""
    return {
        "keys": await in_thread(vault.list_keys, user["id"]),
        "providers": llm.describe(),
        "encryption": vault.available(),
    }


@app.post("/api/keys")
async def add_key(payload: dict = Body(...), user: dict = Depends(require_user)):
    secret = payload.get("key") or ""
    secret = secret.strip()
    if not secret:
        raise HTTPException(400, "Enter an API key.")

    provider = (payload.get("provider") or "").strip()
    inferred = llm.inferred_provider(secret)
    if inferred:
        provider = inferred
    candidates = [provider] if provider in llm.PROVIDERS else llm.detect_provider(secret)
    result = None
    for candidate in candidates:
        spec = llm.resolve(candidate)
        if not spec["needs_key"]:
            continue
        tested = await in_thread(llm.test_key, candidate, secret, spec["default_model"])
        if tested["ok"]:
            provider = candidate
            result = tested
            break

    if result is None:
        errors = tested["error"] if 'tested' in locals() else "Key not accepted"
        if inferred:
            label = llm.resolve(inferred)["label"]
            raise HTTPException(400, f"Could not verify the {label} API key. {errors}")
        raise HTTPException(400, f"Could not match this API key to a provider. {errors}")

    spec = llm.resolve(provider)
    model = spec["default_model"]
    if payload.get("verify", True):
        pass

    try:
        saved = await in_thread(
            vault.save_key, user["id"], provider, secret or "local",
            label=spec["label"], model=model or spec["default_model"],
            make_default=bool(payload.get("make_default", True)),
        )
    except vault.VaultError as exc:
        raise HTTPException(400, str(exc))
    return {"ok": True, "key": saved}


@app.post("/api/keys/test")
async def test_key(payload: dict = Body(...), user: dict = Depends(require_user)):
    """Test a key the user has typed but not saved, or a stored one by id."""
    key_id = payload.get("key_id")
    if key_id:
        row = await in_thread(vault.get_key_row, key_id)
        if not row or row["user_id"] != user["id"]:
            raise HTTPException(404, "Key not found")
        secret = await in_thread(vault.reveal, row)
        provider = llm.inferred_provider(secret) or row["provider"]
        return await in_thread(llm.test_key, provider, secret,
                               payload.get("model") or row.get("model"))
    provider = (payload.get("provider") or "").strip()
    secret = (payload.get("key") or "").strip()
    if not secret:
        raise HTTPException(400, "Enter an API key.")
    inferred = llm.inferred_provider(secret)
    if inferred:
        provider = inferred
    candidates = [provider] if provider in llm.PROVIDERS else llm.detect_provider(secret)
    for candidate in candidates:
        spec = llm.resolve(candidate)
        if not spec["needs_key"]:
            continue
        result = await in_thread(llm.test_key, candidate, secret, spec["default_model"])
        if result["ok"]:
            return result
    return result if 'result' in locals() else {
        "ok": False, "provider": "unknown", "model": "automatic",
        "error": "Could not match this API key to a provider.",
    }


@app.patch("/api/keys/{key_id}")
async def update_key(key_id: str, payload: dict = Body(...),
                     user: dict = Depends(require_user)):
    row = await in_thread(vault.get_key_row, key_id)
    if not row or row["user_id"] != user["id"]:
        raise HTTPException(404, "Key not found")
    if payload.get("model"):
        await in_thread(vault.set_model, user["id"], key_id, payload["model"])
    if payload.get("make_default"):
        await in_thread(vault.set_default, user["id"], key_id)
    return {"ok": True, "keys": await in_thread(vault.list_keys, user["id"])}


@app.delete("/api/keys/{key_id}")
async def delete_key(key_id: str, user: dict = Depends(require_user)):
    if not await in_thread(vault.delete_key, user["id"], key_id):
        raise HTTPException(404, "Key not found")
    return {"ok": True, "keys": await in_thread(vault.list_keys, user["id"])}


# ==========================================================================
# ASSISTANT
# ==========================================================================
@app.get("/api/assistant/status")
async def assistant_status(user: dict = Depends(require_user)):
    row = await in_thread(vault.default_key, user["id"])
    environment_keys = await in_thread(llm.environment_keys)
    environment_ready = bool(environment_keys)
    ollama_ready = any(
        key["provider"] == "ollama"
        for key in await in_thread(vault.list_keys, user["id"])
    )
    ready = row is not None or environment_ready or ollama_ready
    if row is None and environment_ready:
        env_provider = next(iter(environment_keys))
        env_spec = llm.resolve(env_provider)
        status_provider = env_provider
        status_model = env_spec["default_model"]
        status_label = env_spec["label"]
    elif row is None and ollama_ready:
        env_provider = "ollama"
        env_spec = llm.resolve(env_provider)
        status_provider = env_provider
        status_model = env_spec["default_model"]
        status_label = env_spec["label"]
    else:
        status_provider = row["provider"] if row else None
        status_model = row.get("model") if row else None
        status_label = row.get("label") if row else None
    return {
        "ready": ready,
        "provider": status_provider,
        "model": status_model,
        "label": status_label,
        "encryption": vault.available(),
        "suggestions": assistant.SUGGESTIONS,
    }


@app.post("/api/assistant/chat")
async def assistant_chat(payload: dict = Body(...), user: dict = Depends(require_user)):
    """Server-sent events. The reply streams token by token; a 'scan' event
    arrives first when PhantomGuard analysed something the user pasted."""
    message = (payload.get("message") or "").strip()
    if not message:
        raise HTTPException(400, "message is required")
    history = payload.get("history") or []
    scan_id = payload.get("scan_id")
    provider = payload.get("provider")

    async def events():
        q: asyncio.Queue = asyncio.Queue()
        loop = asyncio.get_running_loop()

        def produce():
            try:
                for ev in assistant.chat(user, message, history, scan_id, provider):
                    loop.call_soon_threadsafe(q.put_nowait, ev)
            except Exception as exc:  # never hang the stream on an unexpected error
                loop.call_soon_threadsafe(
                    q.put_nowait, {"type": "error", "message": str(exc)})
            finally:
                loop.call_soon_threadsafe(q.put_nowait, None)

        loop.run_in_executor(None, produce)
        while True:
            ev = await q.get()
            if ev is None:
                break
            yield f"data: {json.dumps(ev)}\n\n"

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                      "X-Accel-Buffering": "no"})


# ==========================================================================
# STATUS
# ==========================================================================
@app.get("/api/public/engines")
async def public_engines():
    """Engine availability — safe to show before sign-in."""
    def build() -> dict[str, Any]:
        m = {
            "text": text_detector().status(),
            "voice": voice_detector().status(),
            "video": video_detector().status(),
        }
        return {
            "version": app.version,
            "layers": {
                "text": {"rules": m["text"]["rules"]["techniques"],
                         "statistical": m["text"]["statistical"]["loaded"],
                         "bert": m["text"]["bert"]["loaded"]},
                "voice": {"acoustic": True, "neural": m["voice"]["neural"]["loaded"],
                          "transcriber": m["voice"]["transcriber"]["loaded"]},
                "video": {
                    "forensic": m["video"]["forensic"]["loaded"],
                    "face_detector": m["video"]["forensic"]["face_detector"],
                    "face_detector_note": m["video"]["forensic"]["note"],
                    "neural": m["video"]["neural"]["loaded"],
                },
            },
            "text_metrics": m["text"]["statistical"]["metrics"] or None,
        }
    return await in_thread(build)


@app.get("/api/status")
async def status(user: dict = Depends(require_user)):
    def build() -> dict[str, Any]:
        return {
            "version": app.version,
            "modules": {
                "text": text_detector().status(),
                "voice": voice_detector().status(),
                "video": video_detector().status(),
            },
            "fusion": fusion.get_engine().weights,
            "agent": get_agent().status(),
            "stats": store.stats(user["id"]),
            "device_stats": store.stats() if user.get("is_owner") else None,
            "user": auth.public_user(user),
            "email_delivery": mailer.config_summary()["mode"],
            "db": store.DB_PATH,
        }
    return await in_thread(build)


@app.get("/api/health")
async def health():
    return {"ok": True, "ts": time.time()}


# ==========================================================================
# FRONTEND
# ==========================================================================
_ASSET_REF = re.compile(r'(src|href)="(/static/[^"?#]+)"')


def versioned_index() -> str:
    """index.html with a ?v= fingerprint on every local script and stylesheet.

    Cache-Control alone was not enough. A browser that had already stored a
    copy of a script before that header existed can keep running it for hours:
    the URL never changes, so nothing forces a re-fetch, and a fix that is live
    on the server stays invisible in the page. Stamping the mtime and size into
    the URL means a changed file asks for a URL no cache can answer from an old
    entry, and no one ever has to be told to hard refresh.
    """
    with open(os.path.join(FRONTEND, "index.html"), encoding="utf-8") as fh:
        html = fh.read()

    def stamp(m: re.Match) -> str:
        attr, url = m.group(1), m.group(2)
        try:
            st = os.stat(os.path.join(FRONTEND, url[len("/static/"):]))
        except OSError:
            return m.group(0)        # referenced file missing: leave it alone
        return f'{attr}="{url}?v={int(st.st_mtime)}-{st.st_size}"'

    return _ASSET_REF.sub(stamp, html)


def safe_frontend_file(path: str) -> str | None:
    """Resolve a request path inside the frontend directory, or None.

    Without the containment check, '../' in the URL would let this hand out
    any file the server process can read, including the database.
    """
    if not path:
        return None
    root = os.path.realpath(FRONTEND)
    target = os.path.realpath(os.path.join(root, path))
    if target != root and not target.startswith(root + os.sep):
        return None
    return target if os.path.isfile(target) else None


if os.path.isdir(FRONTEND):
    app.mount("/static", StaticFiles(directory=FRONTEND), name="static")

    @app.get("/")
    async def index():
        return HTMLResponse(versioned_index())

    @app.get("/{path:path}")
    async def spa(path: str):
        candidate = safe_frontend_file(path)
        if candidate:
            return FileResponse(candidate)
        if path.startswith("api/"):
            return JSONResponse({"detail": "Not found"}, status_code=404)
        return HTMLResponse(versioned_index())
